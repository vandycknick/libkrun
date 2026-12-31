use crate::virtio::descriptor_utils::{DescriptorChainSnapshot, Reader, Writer};

use crate::virtio::DeviceQueue;
use crate::virtio::block::device::{CacheType, DiskProperties};
use crate::virtio::lifecycle::ProviderFault;
use crate::virtio::{InterruptTransport, RuntimeGuestMemory};
use crossbeam_channel::{Receiver, Sender, unbounded};
use polly::event_manager::BarrierKey;
use std::collections::TryReserveError;
use std::io::{self, Write};
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
#[cfg(feature = "native-device-probe")]
use std::time::{Duration, Instant};
use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EFD_NONBLOCK;
use utils::eventfd::EventFd;
#[cfg(target_os = "windows")]
use utils::windows::AsRawFd;
use virtio_bindings::virtio_blk::*;
use vm_memory::ByteValued;
use vm_memory::GuestAddress;

#[allow(dead_code)]
#[derive(Debug)]
pub enum RequestError {
    Discarding(io::Error),
    DiscardingToZero(io::Error),
    FlushingToDisk(io::Error),
    InvalidDataLength,
    ReadingFromBackend(io::Error),
    WritingToBackend(io::Error),
    ReadingFromDescriptor(io::Error),
    WritingToDescriptor(io::Error),
    WritingZeroes(io::Error),
    UnknownRequest,
}

/// The request header represents the mandatory fields of each block device request.
///
/// A request header contains the following fields:
///   * request_type: an u32 value mapping to a read, write or flush operation.
///   * reserved: 32 bits are reserved for future extensions of the Virtio Spec.
///   * sector: an u64 value representing the offset where a read/write is to occur.
///
/// The header simplifies reading the request from memory as all request follow
/// the same memory layout.
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct RequestHeader {
    request_type: u32,
    _reserved: u32,
    sector: u64,
}
// Safe because RequestHeader only contains plain data.
unsafe impl ByteValued for RequestHeader {}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct DiscardWriteData {
    sector: u64,
    num_sectors: u32,
    flags: u32,
}
// Safe because DiscardWriteData only contains plain data.
unsafe impl ByteValued for DiscardWriteData {}

#[derive(Debug)]
struct ReadJob {
    head_index: u16,
    sector: u64,
    data_len: usize,
    buffers: Vec<(GuestAddress, u32)>,
    _buffer_permit: ReadBufferPermit,
}

struct ReadCompletion {
    job: ReadJob,
    data: Option<Vec<u8>>,
}

// Aliased guest descriptors can make a read's total length exceed guest RAM and exhaust host memory.
const PARALLEL_READ_BUFFER_BUDGET_BYTES: usize = 64 * 1024 * 1024;

static AVAILABLE_READ_BUFFER_BYTES: Mutex<usize> = Mutex::new(PARALLEL_READ_BUFFER_BUDGET_BYTES);

#[derive(Debug)]
struct ReadBufferPermit(usize);

impl ReadBufferPermit {
    fn try_acquire(bytes: usize) -> Option<Self> {
        let mut available = AVAILABLE_READ_BUFFER_BYTES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *available = available.checked_sub(bytes)?;
        Some(Self(bytes))
    }
}

impl Drop for ReadBufferPermit {
    fn drop(&mut self) {
        *AVAILABLE_READ_BUFFER_BYTES
            .lock()
            .unwrap_or_else(|e| e.into_inner()) += self.0;
    }
}

struct ReadPool {
    jobs: Option<Sender<ReadJob>>,
    completions: Receiver<ReadCompletion>,
    event: EventFd,
    workers: Vec<JoinHandle<()>>,
    pending: usize,
}

impl ReadPool {
    fn new(size: usize, disk: &DiskProperties) -> io::Result<Self> {
        let (jobs, rx) = unbounded::<ReadJob>();
        // Workers must be able to finish while the dispatcher joins them on drop.
        let (tx, completions) = unbounded();
        let event = EventFd::new(EFD_NONBLOCK)?;
        let workers = (0..size)
            .map(|i| {
                let rx = rx.clone();
                let tx = tx.clone();
                let event = event.try_clone()?;
                let disk = disk.file.clone();
                thread::Builder::new()
                    .name(format!("block read worker {i}"))
                    .spawn(move || {
                        while let Ok(job) = rx.recv() {
                            let data = (|| {
                                let mut data =
                                    allocate_read_buffer(job.data_len).map_err(io::Error::other)?;
                                let offset = job
                                    .sector
                                    .checked_mul(512)
                                    .ok_or_else(|| io::Error::other("invalid read sector"))?;
                                disk.read()
                                    .map_err(|_| io::Error::other("block backend lock poisoned"))?
                                    .read(&mut data, offset)?;
                                Ok::<_, io::Error>(data)
                            })();
                            let data = match data {
                                Ok(data) => Some(data),
                                Err(e) => {
                                    error!("error processing read request: {e:?}");
                                    None
                                }
                            };
                            if tx.send(ReadCompletion { job, data }).is_err() {
                                return;
                            }
                            if let Err(e) = event.write(1) {
                                error!("failed to signal read completion: {e:?}");
                            }
                        }
                    })
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            jobs: Some(jobs),
            completions,
            event,
            workers,
            pending: 0,
        })
    }
}

impl Drop for ReadPool {
    fn drop(&mut self) {
        self.jobs.take();
        for worker in self.workers.drain(..) {
            if let Err(e) = worker.join() {
                error!("error waiting for read worker thread: {e:?}");
            }
        }
    }
}

// Keep allocation fallible because the size comes from guest descriptors.
#[allow(clippy::slow_vector_initialization)]
fn allocate_read_buffer(len: usize) -> result::Result<Vec<u8>, TryReserveError> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(len)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

fn write_read_completion(mem: &RuntimeGuestMemory, completion: ReadCompletion) -> (u16, u32) {
    let head_index = completion.job.head_index;
    let mut writer = match Writer::from_guest_buffers(mem, completion.job.buffers.iter().copied()) {
        Ok(writer) => writer,
        Err(e) => {
            error!("invalid read completion descriptor chain: {e:?}");
            return (head_index, 0);
        }
    };
    let mut status_writer = match writer.split_at(completion.job.data_len) {
        Ok(writer) => writer,
        Err(e) => {
            error!("invalid read completion data length: {e:?}");
            return (head_index, 0);
        }
    };

    let (status, len): (u8, usize) = match completion.data {
        Some(data) => match writer.write_all(&data) {
            Ok(()) => (VIRTIO_BLK_S_OK as u8, data.len()),
            Err(e) => {
                error!("failed to copy read data to guest memory: {e:?}");
                (VIRTIO_BLK_S_IOERR as u8, 0)
            }
        },
        None => (VIRTIO_BLK_S_IOERR as u8, 0),
    };

    let status_len = match status_writer.write_obj(status) {
        Ok(()) => 1,
        Err(e) => {
            error!("Failed to write virtio block status: {e:?}");
            0
        }
    };

    (head_index, (len + status_len) as u32)
}

pub(crate) fn resolve_read_pool_size(
    requested: Option<NonZeroUsize>,
    available_parallelism: Option<usize>,
) -> Option<usize> {
    match requested {
        Some(requested) => available_parallelism
            .filter(|available| *available >= requested.get())
            .map(|_| requested.get()),
        None => Some(available_parallelism.map(|n| n.clamp(2, 8)).unwrap_or(4)),
    }
}

#[derive(Default)]
pub(crate) struct WorkerAdmission {
    pub barrier: Option<BarrierKey>,
    #[cfg(feature = "native-device-probe")]
    pub pressure_hold_until: Option<Instant>,
    #[cfg(feature = "native-device-probe")]
    pub pressure_owned_hold_until: Option<Instant>,
    #[cfg(feature = "native-device-probe")]
    pub pressure_unpopped_hold_until: Option<Instant>,
    #[cfg(feature = "native-device-probe")]
    pub pressure_owned_head: Option<u16>,
    #[cfg(feature = "native-device-probe")]
    pub pressure_unpopped: u16,
    #[cfg(feature = "native-device-probe")]
    pub pressure_consumed_kicks: u64,
}

pub struct BlockWorker {
    pub(crate) device_queue: DeviceQueue,
    interrupt: InterruptTransport,
    mem: RuntimeGuestMemory,
    pub(crate) disk: DiskProperties,
    stop_fd: Arc<EventFd>,
    pub(crate) admission: Arc<Mutex<WorkerAdmission>>,
    pub(crate) fault: Option<ProviderFault>,
    backend_failed: bool,
    pub(crate) running: Arc<AtomicBool>,
    chain_snapshot: DescriptorChainSnapshot,
    pub(crate) read_workers: Option<usize>,
    read_pool: Option<ReadPool>,
    #[cfg(test)]
    acquired: Option<(
        crossbeam_channel::Sender<u16>,
        crossbeam_channel::Receiver<()>,
    )>,
}

impl BlockWorker {
    pub(crate) fn new(
        device_queue: DeviceQueue,
        interrupt: InterruptTransport,
        mem: RuntimeGuestMemory,
        disk: DiskProperties,
        stop_fd: Arc<EventFd>,
        admission: Arc<Mutex<WorkerAdmission>>,
        running: Arc<AtomicBool>,
    ) -> Self {
        let chain_snapshot = DescriptorChainSnapshot::new(device_queue.queue.get_max_size());
        Self {
            device_queue,
            interrupt,
            mem,
            disk,
            stop_fd,
            admission,
            fault: None,
            backend_failed: false,
            running,
            chain_snapshot,
            read_pool: None,
            read_workers: None,
            #[cfg(test)]
            acquired: None,
        }
    }

    pub(crate) fn into_parts(self) -> (DeviceQueue, DiskProperties, Option<ProviderFault>) {
        (
            self.device_queue,
            self.disk,
            self.fault
                .or(self.backend_failed.then_some(ProviderFault::Worker)),
        )
    }

    pub(crate) fn work(mut self) -> Self {
        if let Err(fault) = self.work_inner() {
            self.fail(fault);
        }
        // The worker still owns every dispatched head. Publish all completions
        // and join the readers before returning the queue to the provider.
        if let Some(mut pool) = self.read_pool.take() {
            pool.jobs.take();
            while pool.pending != 0 {
                if let Err(fault) = self.complete_read(&mut pool, true) {
                    self.fail(fault);
                    break;
                }
            }
        }
        if let Ok(admission) = self.admission.lock() {
            if let Some(key) = admission.barrier
                && self.device_queue.queue.close_admission(key).is_err()
            {
                self.fault.get_or_insert(ProviderFault::QueueState);
            }
        } else {
            self.fault.get_or_insert(ProviderFault::Worker);
        }
        self
    }

    fn work_inner(&mut self) -> Result<(), ProviderFault> {
        let virtq_ev_fd = self.device_queue.event.as_raw_fd();
        let stop_ev_fd = self.stop_fd.as_raw_fd();
        let mut epoll = Epoll::new().map_err(|_| ProviderFault::Worker)?;
        self.read_pool = self
            .read_workers
            .map(|size| ReadPool::new(size, &self.disk))
            .transpose()
            .map_err(|_| ProviderFault::Worker)?;
        let completion_fd = self.read_pool.as_ref().map(|pool| pool.event.as_raw_fd());
        for fd in [virtq_ev_fd, stop_ev_fd].into_iter().chain(completion_fd) {
            epoll
                .ctl(
                    ControlOperation::Add,
                    fd,
                    &EpollEvent::new(EventSet::IN, fd as u64),
                )
                .map_err(|_| ProviderFault::Worker)?;
        }
        let mut events: [EpollEvent; 3] =
            std::array::from_fn(|_| EpollEvent::new(EventSet::empty(), 0));
        // A consumed kick is not the durable record of available work.
        self.process_virtio_queues();
        if self.fault.is_none() {
            self.running.store(true, Ordering::Release);
        }
        loop {
            #[cfg(feature = "native-device-probe")]
            self.wait_pressure_hold()?;
            if self.fault.is_some()
                || self
                    .admission
                    .lock()
                    .map_err(|_| ProviderFault::Worker)?
                    .barrier
                    .is_some()
            {
                return Ok(());
            }
            let count = match epoll.wait(events.len(), -1, &mut events) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(ProviderFault::Worker),
            };
            // A stop/quiesce wake wins over cached queue-ready events.
            if events[..count].iter().any(|event| event.fd() == stop_ev_fd) {
                #[cfg(feature = "native-device-probe")]
                self.wait_pressure_hold()?;
                let _ = self.stop_fd.read();
                return Ok(());
            }
            for event in &events[..count] {
                if Some(event.fd()) == completion_fd {
                    self.process_read_completions()?;
                }
                if event.fd() == virtq_ev_fd {
                    self.process_queue_event();
                }
            }
        }
    }

    #[cfg(feature = "native-device-probe")]
    fn wait_pressure_hold(&self) -> Result<(), ProviderFault> {
        loop {
            let held = self
                .admission
                .lock()
                .map_err(|_| ProviderFault::Worker)?
                .pressure_hold_until
                .is_some_and(|until| Instant::now() < until);
            if !held {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn fail(&mut self, fault: ProviderFault) {
        self.fault.get_or_insert(fault);
        self.device_queue.queue.record_processing_failure();
    }

    fn process_queue_event(&mut self) {
        match self.device_queue.event.read() {
            Ok(_) => {
                #[cfg(feature = "native-device-probe")]
                {
                    let failed = self
                        .admission
                        .lock()
                        .map(|mut admission| {
                            admission.pressure_consumed_kicks =
                                admission.pressure_consumed_kicks.saturating_add(1);
                        })
                        .is_err();
                    if failed {
                        self.fail(ProviderFault::Worker);
                        return;
                    }
                }
                self.process_virtio_queues();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => self.fail(ProviderFault::Worker),
        }
    }

    fn process_virtio_queues(&mut self) {
        let mem = self.mem.clone();
        loop {
            if self.fault.is_some() {
                return;
            }
            if self.device_queue.queue.disable_notification(&mem).is_err() {
                self.fail(ProviderFault::Notification);
                return;
            }
            self.process_queue(&mem);
            if self.fault.is_some() {
                return;
            }
            match self.device_queue.queue.enable_notification(&mem) {
                Ok(false) => return,
                Ok(true) => {}
                Err(_) => {
                    self.fail(ProviderFault::Notification);
                    return;
                }
            }
            match self.admission.lock() {
                Ok(admission) if admission.barrier.is_some() => return,
                Ok(_) => {}
                Err(_) => {
                    self.fault.get_or_insert(ProviderFault::Worker);
                    return;
                }
            }
        }
    }

    fn complete_read(&mut self, pool: &mut ReadPool, wait: bool) -> Result<bool, ProviderFault> {
        let completion = if wait {
            pool.completions.recv().map_err(|_| ProviderFault::Worker)?
        } else {
            match pool.completions.try_recv() {
                Ok(completion) => completion,
                Err(crossbeam_channel::TryRecvError::Empty) => return Ok(false),
                Err(_) => return Err(ProviderFault::Worker),
            }
        };
        pool.pending -= 1;
        let failed = completion.data.is_none();
        self.backend_failed |= failed;
        let expected = completion.data.as_ref().map_or(0, Vec::len) + 1;
        let (head, len) = write_read_completion(&self.mem, completion);
        if len as usize != expected {
            return Err(ProviderFault::QueueState);
        }
        // A failed read wrote only the trailing status, no data prefix.
        self.publish(head, if failed { 0 } else { len })?;
        Ok(true)
    }

    fn process_read_completions(&mut self) -> Result<(), ProviderFault> {
        let Some(mut pool) = self.read_pool.take() else {
            return Ok(());
        };
        let result = (|| {
            match pool.event.read() {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(ProviderFault::Worker),
            }
            while pool.pending != 0 && self.complete_read(&mut pool, false)? {}
            Ok(())
        })();
        self.read_pool = Some(pool);
        result
    }

    fn publish(&mut self, head: u16, length: u32) -> Result<(), ProviderFault> {
        let queue = &mut self.device_queue.queue;
        queue
            .add_used(&self.mem, head, length)
            .map_err(|_| ProviderFault::QueueState)?;
        if queue
            .needs_notification(&self.mem)
            .map_err(|_| ProviderFault::Notification)?
        {
            self.interrupt
                .try_signal_used_queue()
                .map_err(|_| ProviderFault::Notification)?;
        }
        Ok(())
    }

    fn process_queue(&mut self, mem: &RuntimeGuestMemory) {
        loop {
            #[cfg(feature = "native-device-probe")]
            if self.wait_request_pressure(None, mem).is_err() {
                self.fail(ProviderFault::Worker);
                return;
            }
            // The provider closes this same boundary, never a check-then-pop flag.
            let head = {
                let admission = match self.admission.lock() {
                    Ok(admission) => admission,
                    Err(_) => {
                        self.fault.get_or_insert(ProviderFault::Worker);
                        return;
                    }
                };
                if admission.barrier.is_some() || self.fault.is_some() {
                    return;
                }
                self.device_queue.queue.pop(mem)
            };
            let Some(head) = head else {
                if self.device_queue.queue.ownership_fault().is_some() {
                    self.fail(ProviderFault::QueueState);
                }
                return;
            };
            #[cfg(feature = "native-device-probe")]
            if self.wait_request_pressure(Some(head.index), mem).is_err() {
                self.fail(ProviderFault::Worker);
                return;
            }
            #[cfg(test)]
            if let Some((acquired, proceed)) = &self.acquired
                && (acquired.send(head.index).is_err() || proceed.recv().is_err())
            {
                self.fail(ProviderFault::Worker);
                return;
            }
            let head_index = head.index;
            let chain = match self.chain_snapshot.read(head) {
                Ok(chain) => chain,
                Err(_) => {
                    self.fail(ProviderFault::QueueState);
                    return;
                }
            };
            let mut reader = match Reader::from_validated(mem, &chain) {
                Ok(reader) => reader,
                Err(_) => {
                    self.fail(ProviderFault::QueueState);
                    return;
                }
            };
            let mut writer = match Writer::from_validated(mem, &chain) {
                Ok(writer) => writer,
                Err(_) => {
                    self.fail(ProviderFault::QueueState);
                    return;
                }
            };
            let Some(data_length) = writer.available_bytes().checked_sub(1) else {
                self.fail(ProviderFault::QueueState);
                return;
            };
            let mut status_writer = match writer.split_at(data_length) {
                Ok(writer) => writer,
                Err(_) => {
                    self.fail(ProviderFault::QueueState);
                    return;
                }
            };
            let header: RequestHeader = match reader.read_obj() {
                Ok(header) => header,
                Err(_) => {
                    self.fail(ProviderFault::QueueState);
                    return;
                }
            };
            if header.request_type == VIRTIO_BLK_T_IN
                && self.read_pool.is_some()
                && data_length.is_multiple_of(512)
                && self.disk.checked_range(header.sector, data_length).is_ok()
                && let Some(permit) = ReadBufferPermit::try_acquire(data_length)
                && let Some(mut pool) = self.read_pool.take()
            {
                let job = ReadJob {
                    head_index,
                    sector: header.sector,
                    data_len: data_length,
                    buffers: chain
                        .descriptors()
                        .iter()
                        .filter(|desc| desc.flags & crate::virtio::queue::VIRTQ_DESC_F_WRITE != 0)
                        .map(|desc| (GuestAddress(desc.addr), desc.len))
                        .collect(),
                    _buffer_permit: permit,
                };
                let result = (|| {
                    while pool.pending != 0 {
                        let at_capacity = pool.pending == pool.workers.len();
                        if !self.complete_read(&mut pool, at_capacity)? {
                            break;
                        }
                    }
                    pool.jobs
                        .as_ref()
                        .ok_or(ProviderFault::Worker)?
                        .send(job)
                        .map_err(|_| ProviderFault::Worker)?;
                    pool.pending += 1;
                    Ok(())
                })();
                self.read_pool = Some(pool);
                if let Err(fault) = result {
                    self.fail(fault);
                    return;
                }
                continue;
            }
            let mut failed_backend_read = false;
            let status = match self.process_request(header, &mut reader, &mut writer) {
                Ok(_) => VIRTIO_BLK_S_OK as u8,
                Err(RequestError::UnknownRequest) => VIRTIO_BLK_S_UNSUPP as u8,
                Err(RequestError::InvalidDataLength) => {
                    self.fail(ProviderFault::Worker);
                    VIRTIO_BLK_S_IOERR as u8
                }
                Err(error) => {
                    log::error!("block request failed: {error:?}");
                    if self.disk.file.is_poisoned()
                        || matches!(
                            error,
                            RequestError::ReadingFromDescriptor(_)
                                | RequestError::WritingToDescriptor(_)
                        )
                    {
                        self.fail(ProviderFault::Worker);
                        return;
                    }
                    self.backend_failed = true;
                    failed_backend_read = matches!(error, RequestError::ReadingFromBackend(_));
                    VIRTIO_BLK_S_IOERR as u8
                }
            };
            if status_writer.write_obj(status).is_err() {
                self.fail(ProviderFault::QueueState);
                return;
            }
            // imago does not report partial read DMA on failure. The used-ring
            // contract permits an underestimate, but not an unwritten prefix.
            let written = if failed_backend_read {
                0
            } else {
                writer.bytes_written() + 1
            };
            let length = match u32::try_from(written) {
                Ok(length) => length,
                Err(_) => {
                    self.fail(ProviderFault::QueueState);
                    return;
                }
            };
            if let Err(fault) = self.publish(head_index, length) {
                self.fail(fault);
                return;
            }
            #[cfg(feature = "native-device-probe")]
            {
                let failed = self
                    .admission
                    .lock()
                    .map(|mut admission| {
                        admission.pressure_owned_head = None;
                        admission.pressure_unpopped = 0;
                    })
                    .is_err();
                if failed {
                    self.fail(ProviderFault::Worker);
                    return;
                }
            }
        }
    }

    #[cfg(feature = "native-device-probe")]
    fn wait_request_pressure(
        &self,
        owned: Option<u16>,
        memory: &RuntimeGuestMemory,
    ) -> Result<(), ProviderFault> {
        loop {
            let held = {
                let mut admission = self.admission.lock().map_err(|_| ProviderFault::Worker)?;
                let deadline = if let Some(head) = owned {
                    admission.pressure_owned_head = Some(head);
                    admission.pressure_owned_hold_until
                } else {
                    admission.pressure_unpopped = self.device_queue.queue.len(memory);
                    admission.pressure_unpopped_hold_until
                };
                deadline.is_some_and(|until| Instant::now() < until)
                    && (owned.is_some() || admission.pressure_unpopped != 0)
            };
            if !held {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn process_request(
        &mut self,
        request_header: RequestHeader,
        reader: &mut Reader,
        writer: &mut Writer,
    ) -> result::Result<usize, RequestError> {
        match request_header.request_type {
            VIRTIO_BLK_T_IN => {
                let data_len = writer.available_bytes();
                if !data_len.is_multiple_of(512) {
                    Err(RequestError::InvalidDataLength)
                } else {
                    let mut offset = self.disk.checked_range(request_header.sector, data_len)?;
                    let mut remaining = data_len;
                    while remaining != 0 {
                        match writer.write_from_at(&self.disk, remaining, offset) {
                            Ok(0) => {
                                return Err(RequestError::ReadingFromBackend(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            Ok(count) => {
                                remaining -= count;
                                offset = offset
                                    .checked_add(count as u64)
                                    .ok_or(RequestError::InvalidDataLength)?;
                            }
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            Err(error) => return Err(RequestError::ReadingFromBackend(error)),
                        }
                    }
                    Ok(data_len)
                }
            }
            VIRTIO_BLK_T_OUT => {
                let data_len = reader.available_bytes();
                if !data_len.is_multiple_of(512) {
                    Err(RequestError::InvalidDataLength)
                } else {
                    let mut offset = self.disk.checked_range(request_header.sector, data_len)?;
                    self.disk
                        .mark_dirty(offset, data_len as u64)
                        .map_err(RequestError::WritingToBackend)?;
                    let mut remaining = data_len;
                    while remaining != 0 {
                        match reader.read_to_at(&self.disk, remaining, offset) {
                            Ok(0) => {
                                return Err(RequestError::WritingToBackend(io::Error::from(
                                    io::ErrorKind::WriteZero,
                                )));
                            }
                            Ok(count) => {
                                remaining -= count;
                                offset = offset
                                    .checked_add(count as u64)
                                    .ok_or(RequestError::InvalidDataLength)?;
                            }
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            Err(error) => return Err(RequestError::WritingToBackend(error)),
                        }
                    }
                    Ok(data_len)
                }
            }
            VIRTIO_BLK_T_FLUSH => match self.disk.cache_type() {
                CacheType::Writeback => {
                    self.disk
                        .checked_sync()
                        .map_err(RequestError::FlushingToDisk)?;
                    Ok(0)
                }
                CacheType::Unsafe => Ok(0),
            },
            VIRTIO_BLK_T_GET_ID => {
                let data_len = writer.available_bytes();
                let disk_id = self.disk.image_id();
                if data_len < disk_id.len() {
                    Err(RequestError::InvalidDataLength)
                } else {
                    writer
                        .write_all(disk_id)
                        .map_err(RequestError::WritingToDescriptor)?;
                    Ok(disk_id.len())
                }
            }
            VIRTIO_BLK_T_DISCARD => {
                let discard_write_data: DiscardWriteData = reader
                    .read_obj()
                    .map_err(RequestError::ReadingFromDescriptor)?;
                let length = u64::from(discard_write_data.num_sectors) * 512;
                let length =
                    usize::try_from(length).map_err(|_| RequestError::InvalidDataLength)?;
                let offset = self.disk.checked_range(discard_write_data.sector, length)?;
                if discard_write_data.flags != 0 || reader.available_bytes() != 0 {
                    return Err(RequestError::InvalidDataLength);
                }
                self.disk
                    .mark_dirty(offset, length as u64)
                    .map_err(RequestError::Discarding)?;
                self.disk
                    .file
                    .write()
                    .map_err(|_| {
                        RequestError::Discarding(io::Error::other("block backend lock poisoned"))
                    })?
                    .discard_to_zero(offset, length as u64)
                    .map_err(RequestError::Discarding)?;
                Ok(0)
            }
            VIRTIO_BLK_T_WRITE_ZEROES => {
                let discard_write_data: DiscardWriteData = reader
                    .read_obj()
                    .map_err(RequestError::ReadingFromDescriptor)?;
                let length = u64::from(discard_write_data.num_sectors) * 512;
                let length =
                    usize::try_from(length).map_err(|_| RequestError::InvalidDataLength)?;
                let offset = self.disk.checked_range(discard_write_data.sector, length)?;
                if discard_write_data.flags & !VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP != 0
                    || reader.available_bytes() != 0
                {
                    return Err(RequestError::InvalidDataLength);
                }
                self.disk
                    .mark_dirty(offset, length as u64)
                    .map_err(RequestError::WritingZeroes)?;
                let mut disk = self.disk.file.write().map_err(|_| {
                    RequestError::WritingZeroes(io::Error::other("block backend lock poisoned"))
                })?;
                if discard_write_data.flags & VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP != 0 {
                    disk.discard_to_zero(offset, length as u64)
                        .map_err(RequestError::DiscardingToZero)?;
                } else {
                    disk.write_zeroes(offset, length as u64)
                        .map_err(RequestError::WritingZeroes)?;
                }
                Ok(0)
            }
            _ => Err(RequestError::UnknownRequest),
        }
    }
}

impl DiskProperties {
    fn checked_range(&self, sector: u64, length: usize) -> Result<u64, RequestError> {
        let offset = sector
            .checked_mul(512)
            .ok_or(RequestError::InvalidDataLength)?;
        let end = offset
            .checked_add(length as u64)
            .ok_or(RequestError::InvalidDataLength)?;
        if end > self.nsectors().saturating_mul(512) {
            return Err(RequestError::InvalidDataLength);
        }
        Ok(offset)
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use std::fs;
    use std::os::fd::{AsRawFd, BorrowedFd};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use imago::{
        DynStorage, FormatAccess, Storage, StorageOpenOptions, file::File as ImagoFile, raw::Raw,
    };
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use utils::eventfd::{EFD_NONBLOCK, EventFd};
    use utils::tempfile::TempFile;
    use virtio_bindings::virtio_blk::{
        VIRTIO_BLK_S_OK, VIRTIO_BLK_T_DISCARD, VIRTIO_BLK_T_WRITE_ZEROES,
        VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP,
    };
    use vm_memory::GuestAddress;

    use crate::legacy::{IrqChipDevice, KvmIoapic};
    use crate::virtio::block::device::{CacheType, DiskProperties};
    use crate::virtio::block::worker::{BlockWorker, DiscardWriteData, RequestHeader};
    use crate::virtio::queue::tests::VirtQueue;
    use crate::virtio::{DeviceQueue, InterruptTransport, RuntimeGuestMemory};

    fn tracked_request(
        disk: DiskProperties,
        request_type: u32,
        offset: u64,
        length: usize,
        flags: u32,
    ) -> (crate::virtio::block::DiskTrackingReceipt, u8) {
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_GET_ID, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT};
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        let range = matches!(
            request_type,
            VIRTIO_BLK_T_DISCARD | VIRTIO_BLK_T_WRITE_ZEROES
        );
        let data_length = if range { 16 } else { length as u32 };
        ring.dtable[0].set(0x1000, 16, 1, 1);
        ring.dtable[1].set(
            0x2000,
            data_length,
            if matches!(request_type, VIRTIO_BLK_T_IN | VIRTIO_BLK_T_GET_ID) {
                3
            } else {
                1
            },
            2,
        );
        ring.dtable[2].set(0xf000, 1, 2, 0);
        memory
            .write_obj(
                RequestHeader {
                    request_type,
                    _reserved: 0,
                    sector: offset / 512,
                },
                GuestAddress(0x1000),
            )
            .unwrap();
        if range {
            memory
                .write_obj(
                    DiscardWriteData {
                        sector: offset / 512,
                        num_sectors: (length / 512) as u32,
                        flags,
                    },
                    GuestAddress(0x2000),
                )
                .unwrap();
        } else if request_type == VIRTIO_BLK_T_OUT {
            memory
                .write_slice(&vec![0xa7; length], GuestAddress(0x2000))
                .unwrap();
        }
        memory.write_obj(0xffu8, GuestAddress(0xf000)).unwrap();
        ring.avail.ring[0].set(0);
        ring.avail.idx.set(1);
        let (mut worker, _) = request_worker(&memory, &ring, disk);
        worker.device_queue.event.write(1).unwrap();
        worker.process_queue_event();
        assert_eq!(ring.used.idx.get(), 1);
        let status = memory.read_obj(GuestAddress(0xf000)).unwrap();
        let receipt = worker
            .disk
            .tracking
            .lock()
            .unwrap()
            .freeze([1; 16], 1)
            .unwrap();
        (receipt, status)
    }

    #[test]
    fn disk_tracking_every_opcode_marks_boundaries_tail_and_empty_ranges() {
        use crate::virtio::block::{DISK_IDENTITY_CHUNK_SIZE, DiskDirtyRun};
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT};
        let chunk = DISK_IDENTITY_CHUNK_SIZE;
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_GET_ID;
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(2 * chunk + 512).unwrap();
        for (request_type, flags) in [
            (VIRTIO_BLK_T_OUT, 0),
            (VIRTIO_BLK_T_DISCARD, 0),
            (VIRTIO_BLK_T_WRITE_ZEROES, 0),
            (
                VIRTIO_BLK_T_WRITE_ZEROES,
                VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP,
            ),
        ] {
            for (offset, length, expected) in [
                (
                    0,
                    512,
                    vec![DiskDirtyRun {
                        first_chunk: 0,
                        chunk_count: 1,
                    }],
                ),
                (
                    chunk,
                    512,
                    vec![DiskDirtyRun {
                        first_chunk: 1,
                        chunk_count: 1,
                    }],
                ),
                (
                    chunk - 512,
                    1024,
                    vec![DiskDirtyRun {
                        first_chunk: 0,
                        chunk_count: 2,
                    }],
                ),
                (
                    2 * chunk,
                    512,
                    vec![DiskDirtyRun {
                        first_chunk: 2,
                        chunk_count: 1,
                    }],
                ),
                (2 * chunk + 512, 0, vec![]),
            ] {
                let (disk, _) = open_raw(backing.as_path());
                let (receipt, status) = tracked_request(disk, request_type, offset, length, flags);
                assert_eq!(
                    u32::from(status),
                    VIRTIO_BLK_S_OK,
                    "opcode {request_type}, range {offset}+{length}"
                );
                assert_eq!(receipt.runs, expected);
                assert_eq!(receipt.total_chunks, 3);
            }
        }
        for (opcode, length) in [
            (VIRTIO_BLK_T_IN, 512),
            (VIRTIO_BLK_T_FLUSH, 0),
            (VIRTIO_BLK_T_GET_ID, 20),
        ] {
            let (disk, _) = open_raw(backing.as_path());
            let (receipt, status) = tracked_request(disk, opcode, 0, length, 0);
            assert_eq!(u32::from(status), VIRTIO_BLK_S_OK);
            assert!(receipt.runs.is_empty());
        }
    }

    #[test]
    fn disk_tracking_invalid_requests_have_no_backend_effect_or_dirties() {
        use crate::virtio::block::DISK_IDENTITY_CHUNK_SIZE;
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT;
        let backing = TempFile::new().unwrap();
        backing
            .as_file()
            .set_len(DISK_IDENTITY_CHUNK_SIZE + 512)
            .unwrap();
        for (opcode, offset, length, flags) in [
            (VIRTIO_BLK_T_OUT, 0, 513, 0),
            (VIRTIO_BLK_T_OUT, DISK_IDENTITY_CHUNK_SIZE, 1024, 0),
            (VIRTIO_BLK_T_DISCARD, 0, 512, 1),
            (VIRTIO_BLK_T_WRITE_ZEROES, 0, 512, 2),
            (VIRTIO_BLK_T_DISCARD, u64::MAX - 511, 512, 0),
        ] {
            let (disk, _) = open_raw(backing.as_path());
            let (receipt, status) = tracked_request(disk, opcode, offset, length, flags);
            assert_ne!(u32::from(status), VIRTIO_BLK_S_OK);
            assert!(receipt.runs.is_empty());
        }
    }

    #[test]
    fn disk_tracking_failed_real_backend_requests_remain_dirty() {
        use crate::virtio::block::DiskDirtyRun;
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT;
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        for opcode in [
            VIRTIO_BLK_T_OUT,
            VIRTIO_BLK_T_DISCARD,
            VIRTIO_BLK_T_WRITE_ZEROES,
        ] {
            let file = ImagoFile::try_from(fs::File::open(backing.as_path()).unwrap()).unwrap();
            let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(file), true).unwrap();
            let disk = DiskProperties::new(
                Arc::new(std::sync::RwLock::new(FormatAccess::new(raw))),
                b"read-only-fd".to_vec(),
                CacheType::Writeback,
            )
            .unwrap();
            let (receipt, status) = tracked_request(disk, opcode, 0, 512, 0);
            assert_ne!(u32::from(status), VIRTIO_BLK_S_OK);
            assert_eq!(
                receipt.runs,
                vec![DiskDirtyRun {
                    first_chunk: 0,
                    chunk_count: 1
                }]
            );
        }
    }

    #[test]
    fn disk_tracking_partial_real_out_keeps_entire_attempted_range() {
        use crate::virtio::block::{DISK_IDENTITY_CHUNK_SIZE, DiskDirtyRun};
        use std::os::unix::fs::FileExt;
        use std::process::Command;
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT;
        if let Some(path) = std::env::var_os("SILO_TRACKING_PARTIAL_BACKING") {
            let path = Path::new(&path);
            let (disk, _) = open_raw(path);
            let (receipt, status) = tracked_request(
                disk,
                VIRTIO_BLK_T_OUT,
                DISK_IDENTITY_CHUNK_SIZE - 512,
                1024,
                0,
            );
            assert_ne!(u32::from(status), VIRTIO_BLK_S_OK);
            assert_eq!(
                receipt.runs,
                vec![DiskDirtyRun {
                    first_chunk: 0,
                    chunk_count: 2
                }]
            );
            let file = fs::File::open(path).unwrap();
            let mut bytes = [0; 1024];
            file.read_exact_at(&mut bytes, DISK_IDENTITY_CHUNK_SIZE - 512)
                .unwrap();
            assert_eq!(&bytes[..512], &[0xa7; 512]);
            assert_eq!(&bytes[512..], &[0; 512]);
            return;
        }
        let backing = TempFile::new().unwrap();
        backing
            .as_file()
            .set_len(2 * DISK_IDENTITY_CHUNK_SIZE)
            .unwrap();
        let child = Command::new("prlimit")
            .arg(format!("--fsize={}:{}", DISK_IDENTITY_CHUNK_SIZE, DISK_IDENTITY_CHUNK_SIZE))
            .args(["--", "sh", "-c", "trap '' XFSZ; exec \"$@\"", "tracking-partial"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "virtio::block::worker::tests::disk_tracking_partial_real_out_keeps_entire_attempted_range", "--nocapture"])
            .env("SILO_TRACKING_PARTIAL_BACKING", backing.as_path()).output();
        match child {
            Ok(output) => assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("SKIP partial backend test: util-linux prlimit is unavailable")
            }
            Err(error) => panic!("launch real quota-limited backend test: {error}"),
        }
    }

    #[test]
    fn disk_tracking_reflink_discard_and_zeroes_preserve_clone() {
        use std::os::unix::fs::FileExt;
        use std::process::Command;
        let directory = std::env::var_os("SILO_TEST_COPY_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let backing = TempFile::new_in(&directory).unwrap();
        backing.as_file().set_len(16 << 20).unwrap();
        backing.as_file().write_all_at(&[0x69; 4096], 0).unwrap();
        for (opcode, flags) in [
            (VIRTIO_BLK_T_DISCARD, 0),
            (VIRTIO_BLK_T_WRITE_ZEROES, 0),
            (
                VIRTIO_BLK_T_WRITE_ZEROES,
                VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP,
            ),
        ] {
            let clone = TempFile::new_in(&directory).unwrap();
            let output = Command::new("cp")
                .args(["--reflink=always", "--"])
                .arg(backing.as_path())
                .arg(clone.as_path())
                .output()
                .unwrap();
            if !output.status.success() {
                let error = String::from_utf8_lossy(&output.stderr);
                if error.contains("Operation not supported") || error.contains("Invalid argument") {
                    eprintln!("SKIP reflink tracking test: {error}");
                    return;
                }
                panic!("reflink clone: {error}");
            }
            let (disk, _) = open_raw(clone.as_path());
            let (receipt, status) = tracked_request(disk, opcode, 0, 4096, flags);
            assert_eq!(u32::from(status), VIRTIO_BLK_S_OK);
            assert_eq!(receipt.dirty_chunks, 1);
            let mut bytes = [0; 4096];
            backing.as_file().read_exact_at(&mut bytes, 0).unwrap();
            assert_eq!(bytes, [0x69; 4096]);
            fs::File::open(clone.as_path())
                .unwrap()
                .read_exact_at(&mut bytes, 0)
                .unwrap();
            assert_eq!(bytes, [0; 4096]);
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum ZeroRange {
        MiddleSector,
        MiddleEdges,
        MiddleAligned,
        Tail,
        Whole,
    }

    fn open_raw(path: &Path) -> (DiskProperties, usize) {
        let file = ImagoFile::open(StorageOpenOptions::new().filename(path).write(true))
            .expect("open real writable backing");
        let alignment = file.discard_align();
        let storage: Box<dyn DynStorage> = Box::new(file);
        let raw = Raw::open_image(storage, true).expect("open Raw image");
        let disk = DiskProperties::new(
            Arc::new(std::sync::RwLock::new(FormatAccess::new(raw))),
            b"discard-regression".to_vec(),
            CacheType::Writeback,
        )
        .expect("derive Raw capacity");
        (disk, alignment)
    }

    fn assert_zero_range(request_type: u32, flags: u32, range: ZeroRange) {
        let backing = TempFile::new().expect("private backing");
        backing
            .as_file()
            .set_len(4096)
            .expect("initial backing length");
        let (disk, alignment) = open_raw(backing.as_path());
        assert!(alignment.is_power_of_two() && alignment >= 4096);
        drop(disk);

        let length = 8 * alignment + 512;
        let mut expected = (0..length)
            .map(|index| (index % 251 + 1) as u8)
            .collect::<Vec<_>>();
        fs::write(backing.as_path(), &expected).expect("populate every backing byte");
        let (offset, count) = match range {
            ZeroRange::MiddleSector => (512, 512),
            ZeroRange::MiddleEdges => (512, 2 * alignment),
            ZeroRange::MiddleAligned => (alignment, alignment),
            ZeroRange::Tail => (alignment + 512, length - alignment - 512),
            ZeroRange::Whole => (0, length),
        };
        assert_eq!(offset % 512, 0);
        assert_eq!(count % 512, 0);
        expected[offset..offset + count].fill(0);

        let (disk, _) = open_raw(backing.as_path());
        assert_eq!(disk.nsectors(), length as u64 / 512);
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x2000)])
            .expect("real guest memory");
        let queue = VirtQueue::new(GuestAddress(0), &memory, 8);
        queue.dtable[0].set(0x1000, 16, 1, 1);
        queue.dtable[1].set(0x1100, 16, 1, 2);
        queue.dtable[2].set(0x1200, 1, 2, 0);
        queue.avail.ring[0].set(0);
        queue.avail.idx.set(1);
        memory
            .write_obj(
                RequestHeader {
                    request_type,
                    _reserved: 0,
                    sector: 0,
                },
                GuestAddress(0x1000),
            )
            .expect("request header");
        memory
            .write_obj(
                DiscardWriteData {
                    sector: offset as u64 / 512,
                    num_sectors: u32::try_from(count / 512).expect("bounded request"),
                    flags,
                },
                GuestAddress(0x1100),
            )
            .expect("request range");
        memory
            .write_obj(0xff_u8, GuestAddress(0x1200))
            .expect("initial status");

        // This production IRQ implementation only writes eventfd for used-queue
        // notifications; no VM or in-kernel IRQ setup is needed to exercise it.
        let irqchip = Arc::new(Mutex::new(IrqChipDevice::new(Box::new(KvmIoapic {}))));
        let interrupt = InterruptTransport::new(irqchip, "block-zero-range".into())
            .expect("eventfd interrupt transport");
        let completion = interrupt
            .mmio()
            .unwrap()
            .event()
            .try_clone()
            .expect("completion event");
        let event = Arc::new(EventFd::new(EFD_NONBLOCK).expect("queue event"));
        let mut worker = BlockWorker::new(
            DeviceQueue::new(queue.create_queue(), event.clone()),
            interrupt,
            memory.clone(),
            disk,
            Arc::new(EventFd::new(EFD_NONBLOCK).expect("stop event")),
            Arc::new(Mutex::new(
                crate::virtio::block::worker::WorkerAdmission::default(),
            )),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        event.write(1).expect("submit request");
        worker.process_queue_event();
        // SAFETY: completion owns this fd and remains alive through poll and
        // the readiness check; the borrowed descriptor never escapes.
        let completion_fd = unsafe { BorrowedFd::borrow_raw(completion.as_raw_fd()) };
        let mut ready = [PollFd::new(completion_fd, PollFlags::POLLIN)];
        assert_eq!(
            poll(&mut ready, PollTimeout::ZERO).expect("completion readiness"),
            1
        );
        assert_eq!(completion.read().expect("real completion notification"), 1);
        assert_eq!(queue.used.idx.get(), 1);
        let status: u8 = memory
            .read_obj(GuestAddress(0x1200))
            .expect("request status");
        assert_eq!(u32::from(status), VIRTIO_BLK_S_OK, "{range:?}");
        {
            let file = worker.disk.file.write().expect("disk lock");
            file.flush().expect("flush backing");
            file.sync().expect("sync backing");
        }
        assert_eq!(worker.disk.nsectors(), length as u64 / 512);
        assert_eq!(
            backing
                .as_file()
                .metadata()
                .expect("backing metadata")
                .len(),
            length as u64
        );
        drop(worker);

        let (reopened, _) = open_raw(backing.as_path());
        assert_eq!(
            reopened.nsectors(),
            length as u64 / 512,
            "{range:?} reopened capacity"
        );
        drop(reopened);
        let observed = fs::read(backing.as_path()).expect("read reopened backing");
        assert_eq!(observed.len(), length, "{range:?} reopened length");
        if let Some(index) = observed
            .iter()
            .zip(&expected)
            .position(|(actual, expected)| actual != expected)
        {
            panic!(
                "{range:?} request_type={request_type} flags={flags} host_alignment={alignment} \
                 range={offset}..{} byte={index}: observed={} expected={}",
                offset + count,
                observed[index],
                expected[index],
            );
        }
    }

    #[test]
    fn discard_zero_range_middle_sector_preserves_bytes_and_reopened_capacity() {
        assert_zero_range(VIRTIO_BLK_T_DISCARD, 0, ZeroRange::MiddleSector);
    }

    #[test]
    fn discard_zero_range_middle_edges_preserves_bytes_and_reopened_capacity() {
        assert_zero_range(VIRTIO_BLK_T_DISCARD, 0, ZeroRange::MiddleEdges);
    }

    #[test]
    fn discard_zero_range_aligned_middle_preserves_bytes_and_reopened_capacity() {
        assert_zero_range(VIRTIO_BLK_T_DISCARD, 0, ZeroRange::MiddleAligned);
    }

    #[test]
    fn discard_zero_range_tail_preserves_bytes_and_reopened_capacity() {
        assert_zero_range(VIRTIO_BLK_T_DISCARD, 0, ZeroRange::Tail);
    }

    #[test]
    fn discard_zero_range_whole_preserves_reopened_capacity() {
        assert_zero_range(VIRTIO_BLK_T_DISCARD, 0, ZeroRange::Whole);
    }

    #[test]
    fn write_zeroes_zero_range_preserves_bytes_and_reopened_capacity() {
        for flags in [0, VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP] {
            for range in [
                ZeroRange::MiddleSector,
                ZeroRange::MiddleEdges,
                ZeroRange::MiddleAligned,
                ZeroRange::Tail,
                ZeroRange::Whole,
            ] {
                assert_zero_range(VIRTIO_BLK_T_WRITE_ZEROES, flags, range);
            }
        }
    }

    fn write_request(memory: &RuntimeGuestMemory, ring: &VirtQueue<'_>, slot: usize, byte: u8) {
        let head = slot * 3;
        let base = 0x1000 + slot as u64 * 0x1000;
        ring.dtable[head].set(base, 16, 1, (head + 1) as u16);
        ring.dtable[head + 1].set(base + 0x100, 512, 1, (head + 2) as u16);
        ring.dtable[head + 2].set(base + 0x300, 1, 2, 0);
        memory
            .write_obj(
                RequestHeader {
                    request_type: virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT,
                    _reserved: 0,
                    sector: slot as u64,
                },
                GuestAddress(base),
            )
            .unwrap();
        memory
            .write_slice(&[byte; 512], GuestAddress(base + 0x100))
            .unwrap();
        memory
            .write_obj(0xff_u8, GuestAddress(base + 0x300))
            .unwrap();
        ring.avail.ring[slot].set(head as u16);
        ring.avail.idx.set((slot + 1) as u16);
    }

    fn request_worker(
        memory: &RuntimeGuestMemory,
        ring: &VirtQueue<'_>,
        disk: DiskProperties,
    ) -> (BlockWorker, EventFd) {
        let irqchip = Arc::new(Mutex::new(IrqChipDevice::new(Box::new(KvmIoapic {}))));
        let interrupt = crate::virtio::MmioInterrupt::with_event(
            irqchip,
            "block-provider".into(),
            Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
        )
        .device_interrupt();
        let completion = interrupt.mmio().unwrap().event().try_clone().unwrap();
        let worker = BlockWorker::new(
            DeviceQueue::new(
                ring.create_queue(),
                Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
            ),
            interrupt,
            memory.clone(),
            disk,
            Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
            Arc::new(Mutex::new(
                crate::virtio::block::worker::WorkerAdmission::default(),
            )),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        (worker, completion)
    }

    #[test]
    fn block_provider_sized_unready_queue_cannot_scan_dma_or_store_notification() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x46);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.device_queue.queue.ready = false;
        let mut before = [0; 0x4000];
        memory.read_slice(&mut before, GuestAddress(0)).unwrap();
        worker.process_virtio_queues();
        let mut after = [0; 0x4000];
        memory.read_slice(&mut after, GuestAddress(0)).unwrap();
        assert_eq!(before, after);
        assert_eq!(worker.fault, None);
        assert_eq!(
            worker
                .device_queue
                .queue
                .capture_state()
                .unwrap()
                .next_avail,
            0
        );
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0; 512]);
        assert!(completion.read().is_err());
    }

    #[test]
    fn block_provider_write_read_flush_status_used_and_irq_are_actual() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x6000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 16);
        write_request(&memory, &ring, 0, 0x37);
        ring.dtable[3].set(0x2000, 16, 1, 4);
        ring.dtable[4].set(0x2100, 512, 3, 5);
        ring.dtable[5].set(0x2300, 1, 2, 0);
        memory
            .write_obj(
                RequestHeader {
                    request_type: virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN,
                    _reserved: 0,
                    sector: 0,
                },
                GuestAddress(0x2000),
            )
            .unwrap();
        ring.avail.ring[1].set(3);
        ring.dtable[6].set(0x3000, 16, 1, 7);
        ring.dtable[7].set(0x3300, 1, 2, 0);
        memory
            .write_obj(
                RequestHeader {
                    request_type: virtio_bindings::virtio_blk::VIRTIO_BLK_T_FLUSH,
                    _reserved: 0,
                    sector: 0,
                },
                GuestAddress(0x3000),
            )
            .unwrap();
        ring.avail.ring[2].set(6);
        ring.avail.idx.set(3);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.process_virtio_queues();
        assert_eq!(worker.fault, None);
        assert_eq!(ring.used.idx.get(), 3);
        assert_eq!(ring.used.ring[0].get().len, 1);
        assert_eq!(ring.used.ring[1].get().len, 513);
        assert_eq!(ring.used.ring[2].get().len, 1);
        for status in [0x1300, 0x2300, 0x3300] {
            assert_eq!(
                memory.read_obj::<u8>(GuestAddress(status)).unwrap(),
                VIRTIO_BLK_S_OK as u8
            );
        }
        let mut readback = [0; 512];
        memory
            .read_slice(&mut readback, GuestAddress(0x2100))
            .unwrap();
        assert_eq!(readback, [0x37; 512]);
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0x37; 512]);
        assert_eq!(completion.read().unwrap(), 3);
        assert_eq!(
            worker.device_queue.queue.capture_state().unwrap().next_used,
            3
        );
    }

    fn assert_scattered_request_crosses_view_batch(read_from_disk: bool) {
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT};

        const SPANS: usize = 65;
        const SPAN_LENGTH: usize = 512;
        const DISK_OFFSET: usize = 3 * SPAN_LENGTH;
        let payload: Vec<u8> = (0..SPANS * SPAN_LENGTH)
            .map(|index| (index % 251 + 1) as u8)
            .collect();
        let backing = TempFile::new().unwrap();
        let mut expected_disk = vec![0x99; 0x20000];
        if read_from_disk {
            expected_disk[DISK_OFFSET..DISK_OFFSET + payload.len()].copy_from_slice(&payload);
        }
        fs::write(backing.as_path(), &expected_disk).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x60000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 128);
        ring.dtable[0].set(0x8000, 16, 1, 1);
        memory
            .write_obj(
                RequestHeader {
                    request_type: if read_from_disk {
                        VIRTIO_BLK_T_IN
                    } else {
                        VIRTIO_BLK_T_OUT
                    },
                    _reserved: 0,
                    sector: (DISK_OFFSET / SPAN_LENGTH) as u64,
                },
                GuestAddress(0x8000),
            )
            .unwrap();
        for span in 0..SPANS {
            let address = GuestAddress(0x10000 + span as u64 * 0x1000);
            ring.dtable[span + 1].set(
                address.0,
                SPAN_LENGTH as u32,
                if read_from_disk { 3 } else { 1 },
                (span + 2) as u16,
            );
            let initial = if read_from_disk {
                &[0xcc; SPAN_LENGTH][..]
            } else {
                &payload[span * SPAN_LENGTH..(span + 1) * SPAN_LENGTH]
            };
            memory.write_slice(initial, address).unwrap();
        }
        ring.dtable[SPANS + 1].set(0x9000, 1, 2, 0);
        memory.write_obj(0xff_u8, GuestAddress(0x9000)).unwrap();
        ring.avail.ring[0].set(0);
        ring.avail.idx.set(1);

        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.process_virtio_queues();
        assert_eq!(worker.fault, None);
        assert!(!worker.backend_failed);
        assert_eq!(ring.used.idx.get(), 1);
        assert_eq!(ring.used.ring[0].get().id, 0);
        assert_eq!(
            ring.used.ring[0].get().len,
            if read_from_disk {
                payload.len() as u32 + 1
            } else {
                1
            }
        );
        assert_eq!(
            memory.read_obj::<u8>(GuestAddress(0x9000)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        assert_eq!(completion.read().unwrap(), 1);
        assert!(worker.device_queue.queue.capture_state().is_ok());
        for span in 0..SPANS {
            let mut actual = [0; SPAN_LENGTH];
            memory
                .read_slice(&mut actual, GuestAddress(0x10000 + span as u64 * 0x1000))
                .unwrap();
            assert_eq!(
                &actual,
                &payload[span * SPAN_LENGTH..(span + 1) * SPAN_LENGTH],
                "scatter span {span}"
            );
        }
        if !read_from_disk {
            expected_disk[DISK_OFFSET..DISK_OFFSET + payload.len()].copy_from_slice(&payload);
        }
        assert_eq!(fs::read(backing.as_path()).unwrap(), expected_disk);
    }

    #[test]
    fn block_provider_scattered_read_completes_across_descriptor_view_batches() {
        assert_scattered_request_crosses_view_batch(true);
    }

    #[test]
    fn block_provider_scattered_write_completes_across_descriptor_view_batches() {
        assert_scattered_request_crosses_view_batch(false);
    }

    #[test]
    fn block_provider_read_data_and_status_share_one_writable_descriptor() {
        let backing = TempFile::new().unwrap();
        let mut bytes = [0; 4096];
        bytes[..512].fill(0x4b);
        fs::write(backing.as_path(), bytes).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        ring.dtable[0].set(0x1000, 16, 1, 1);
        ring.dtable[1].set(0x1100, 513, 2, 0);
        memory
            .write_obj(
                RequestHeader {
                    request_type: virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN,
                    _reserved: 0,
                    sector: 0,
                },
                GuestAddress(0x1000),
            )
            .unwrap();
        memory
            .write_slice(&[0x7f; 513], GuestAddress(0x1100))
            .unwrap();
        ring.avail.ring[0].set(0);
        ring.avail.idx.set(1);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.process_virtio_queues();
        assert_eq!(worker.fault, None);
        let mut data = [0; 512];
        memory.read_slice(&mut data, GuestAddress(0x1100)).unwrap();
        assert_eq!(data, [0x4b; 512]);
        assert_eq!(
            memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        assert_eq!(ring.used.idx.get(), 1);
        assert_eq!(ring.used.ring[0].get().len, 513);
        assert_eq!(completion.read().unwrap(), 1);
    }

    #[test]
    fn block_provider_used_failure_retains_performed_write_without_replay() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x46);
        let (mut worker, _) = request_worker(&memory, &ring, disk);
        // Notification suppression touches the mapped flags, then used-element
        // publication crosses the actual mapping boundary after the disk write.
        worker.device_queue.queue.used_ring = GuestAddress(0x3ffc);
        worker.process_virtio_queues();
        assert_eq!(
            worker.fault,
            Some(crate::virtio::lifecycle::ProviderFault::QueueState)
        );
        assert_eq!(ring.used.idx.get(), 0);
        assert_eq!(
            memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0x46; 512]);
        memory
            .write_slice(&[0x99; 512], GuestAddress(0x1100))
            .unwrap();
        worker.process_virtio_queues();
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0x46; 512]);
        assert!(worker.device_queue.queue.capture_state().is_err());
    }

    #[test]
    fn block_provider_real_irq_backpressure_is_sticky_after_used_publication() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x52);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        completion.write(u64::MAX - 1).unwrap();
        worker.process_virtio_queues();
        assert_eq!(ring.used.idx.get(), 1);
        assert_eq!(
            worker.fault,
            Some(crate::virtio::lifecycle::ProviderFault::Notification)
        );
        assert_eq!(completion.read().unwrap(), u64::MAX - 1);
        assert!(worker.device_queue.queue.capture_state().is_err());
        memory
            .write_slice(&[0x99; 512], GuestAddress(0x1100))
            .unwrap();
        worker.process_virtio_queues();
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0x52; 512]);
    }

    #[test]
    fn block_provider_real_backend_errors_complete_and_keep_serving() {
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_S_IOERR, VIRTIO_BLK_T_IN};

        for (failed_read, parallel) in [(true, false), (true, true), (false, false)] {
            let backing = TempFile::new().unwrap();
            let original = vec![0x27; 128 * 1024];
            fs::write(backing.as_path(), &original).unwrap();
            // Actual descriptor access modes cause preadv/pwritev to return
            // EBADF; no injected errno or synthetic backend is involved.
            let file = fs::OpenOptions::new()
                .read(!failed_read)
                .write(failed_read)
                .open(backing.as_path())
                .unwrap();
            let file = ImagoFile::try_from(file).unwrap();
            let alignment = file.req_align().max(file.mem_align()).max(512);
            assert!(alignment <= original.len());
            let storage: Box<dyn DynStorage> = Box::new(file);
            let raw = Raw::open_image(storage, true).unwrap();
            let disk = DiskProperties::new(
                Arc::new(std::sync::RwLock::new(FormatAccess::new(raw))),
                b"real-backend-error".to_vec(),
                CacheType::Writeback,
            )
            .unwrap();
            let memory =
                RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x10000 + alignment)]).unwrap();
            let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
            write_request(&memory, &ring, 0, 0x46);
            if failed_read {
                memory
                    .write_obj(VIRTIO_BLK_T_IN, GuestAddress(0x1000))
                    .unwrap();
                ring.dtable[1].set(0x1100, 512, 3, 2);
            }
            let (mut worker, completion) = request_worker(&memory, &ring, disk);
            if parallel {
                let mut pool =
                    crate::virtio::block::worker::ReadPool::new(2, &worker.disk).unwrap();
                worker.read_pool = Some(pool);
                worker.process_virtio_queues();
                pool = worker.read_pool.take().unwrap();
                assert_eq!(pool.pending, 1);
                worker.complete_read(&mut pool, true).unwrap();
            } else {
                worker.process_virtio_queues();
            }
            assert_eq!(worker.fault, None);
            assert!(worker.backend_failed);
            assert_eq!(ring.used.idx.get(), 1);
            assert_eq!(ring.used.ring[0].get().id, 0);
            assert_eq!(ring.used.ring[0].get().len, if failed_read { 0 } else { 1 });
            assert_eq!(
                memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
                VIRTIO_BLK_S_IOERR as u8
            );
            assert_eq!(completion.read().unwrap(), 1);
            assert!(worker.device_queue.queue.capture_state().is_ok());

            // A fresh kick after the error must still execute real I/O.
            // The write-only fd cannot satisfy imago's alignment probe or
            // read-modify-write padding. Use its actual alignment for both
            // offset and length so this operation needs no backend reads.
            write_request(&memory, &ring, 1, 0x58);
            memory
                .write_obj(
                    RequestHeader {
                        request_type: if failed_read {
                            virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT
                        } else {
                            VIRTIO_BLK_T_IN
                        },
                        _reserved: 0,
                        sector: 0,
                    },
                    GuestAddress(0x2000),
                )
                .unwrap();
            ring.dtable[4].set(
                0x10000,
                u32::try_from(alignment).unwrap(),
                if failed_read { 1 } else { 3 },
                5,
            );
            memory
                .write_slice(&vec![0x58; alignment], GuestAddress(0x10000))
                .unwrap();
            worker.device_queue.event.write(1).unwrap();
            worker.process_queue_event();
            assert_eq!(worker.fault, None);
            assert_eq!(ring.used.idx.get(), 2);
            assert_eq!(ring.used.ring[1].get().id, 3);
            assert_eq!(
                ring.used.ring[1].get().len,
                if failed_read {
                    1
                } else {
                    u32::try_from(alignment + 1).unwrap()
                }
            );
            assert_eq!(
                memory.read_obj::<u8>(GuestAddress(0x2300)).unwrap(),
                VIRTIO_BLK_S_OK as u8
            );
            assert_eq!(completion.read().unwrap(), 1);
            if failed_read {
                assert_eq!(
                    &fs::read(backing.as_path()).unwrap()[..alignment],
                    &vec![0x58; alignment]
                );
            } else {
                let mut data = vec![0; alignment];
                memory.read_slice(&mut data, GuestAddress(0x10000)).unwrap();
                assert_eq!(data, vec![0x27; alignment]);
                assert_eq!(fs::read(backing.as_path()).unwrap(), original);
            }
            // Even a successful real flush cannot erase the earlier backend
            // failure when the owner is handed back for capture/terminal drain.
            worker.disk.checked_sync().unwrap();
            let (queue, _, fault) = worker.into_parts();
            assert_eq!(fault, Some(crate::virtio::lifecycle::ProviderFault::Worker));
            let state = queue.queue.capture_state().unwrap();
            assert_eq!((state.next_avail, state.next_used), (2, 2));
        }
    }

    #[test]
    fn block_provider_malformed_header_keeps_owned_head_without_backend_effects() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x46);
        ring.dtable[0].set(0x1000, 8, 1, 2);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.process_virtio_queues();
        assert_eq!(
            worker.fault,
            Some(crate::virtio::lifecycle::ProviderFault::QueueState)
        );
        assert_eq!(ring.used.idx.get(), 0);
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0; 512]);
        assert!(completion.read().is_err());
        assert!(worker.device_queue.queue.capture_state().is_err());
    }

    #[test]
    fn block_provider_full_chain_rejects_malformed_tail_cycle_flags_and_direction_before_effects() {
        for malformed in 0..4 {
            let backing = TempFile::new().unwrap();
            backing.as_file().set_len(4096).unwrap();
            let (disk, _) = open_raw(backing.as_path());
            let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
            let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
            write_request(&memory, &ring, 0, 0x46);
            match malformed {
                0 => {
                    // The valid status prefix must not hide an invalid NEXT tail.
                    ring.dtable[2].set(0x1300, 1, 3, 3);
                    ring.dtable[3].set(0x1310, 1, 3, 8);
                }
                1 => {
                    // Zero-sized cyclic tails formerly truncated into a valid prefix.
                    ring.dtable[2].set(0x1300, 1, 3, 3);
                    ring.dtable[3].set(0x1310, 0, 3, 3);
                }
                2 => ring.dtable[2].set(0x1300, 1, 6, 0),
                3 => {
                    ring.dtable[2].set(0x1300, 1, 3, 3);
                    ring.dtable[3].set(0x1310, 0, 0, 0);
                }
                _ => unreachable!("bounded cases"),
            }
            let (mut worker, completion) = request_worker(&memory, &ring, disk);
            worker.process_virtio_queues();
            assert_eq!(
                worker.fault,
                Some(crate::virtio::lifecycle::ProviderFault::QueueState),
                "case {malformed}"
            );
            assert_eq!(ring.used.idx.get(), 0, "case {malformed}");
            assert_eq!(
                memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
                0xff,
                "case {malformed}"
            );
            assert_eq!(
                &fs::read(backing.as_path()).unwrap()[..512],
                &[0; 512],
                "case {malformed}"
            );
            assert!(completion.read().is_err(), "case {malformed}");
            assert!(
                worker.device_queue.queue.capture_state().is_err(),
                "case {malformed}"
            );
            ring.dtable[2].set(0x1300, 1, 2, 0);
            worker.process_virtio_queues();
            assert_eq!(
                &fs::read(backing.as_path()).unwrap()[..512],
                &[0; 512],
                "case {malformed} replay"
            );
        }
    }

    #[test]
    fn block_provider_overflowing_sector_is_ioerr_without_wrapped_disk_write() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x46);
        memory.write_obj(u64::MAX, GuestAddress(0x1008)).unwrap();
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.process_virtio_queues();
        assert_eq!(
            worker.fault,
            Some(crate::virtio::lifecycle::ProviderFault::Worker)
        );
        assert_eq!(ring.used.idx.get(), 1);
        assert_eq!(
            memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
            virtio_bindings::virtio_blk::VIRTIO_BLK_S_IOERR as u8
        );
        assert_eq!(ring.used.ring[0].get().len, 1);
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0; 512]);
        assert_eq!(completion.read().unwrap(), 1);
        assert!(worker.device_queue.queue.capture_state().is_err());
    }

    #[test]
    fn block_provider_missing_status_retains_owned_head_and_does_not_write_disk() {
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(4096).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x46);
        ring.dtable[1].set(0x1100, 512, 0, 0);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.process_virtio_queues();
        assert_eq!(
            worker.fault,
            Some(crate::virtio::lifecycle::ProviderFault::QueueState)
        );
        assert_eq!(ring.used.idx.get(), 0);
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..512], &[0; 512]);
        assert!(completion.read().is_err());
        assert!(worker.device_queue.queue.capture_state().is_err());
    }

    #[test]
    fn parallel_read_finishes_before_queue_handoff_and_leaves_next_head_available() {
        use polly::event_manager::{BarrierGeneration, BarrierKey, OperationId};
        use std::time::Duration;
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;

        let backing = TempFile::new().unwrap();
        fs::write(backing.as_path(), [0x72; 4096]).unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0);
        memory
            .write_obj(VIRTIO_BLK_T_IN, GuestAddress(0x1000))
            .unwrap();
        ring.dtable[1].set(0x1100, 512, 3, 2);
        write_request(&memory, &ring, 1, 0x43);
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        worker.read_workers = Some(2);
        let (owned_tx, owned_rx) = crossbeam_channel::bounded(1);
        let (proceed_tx, proceed_rx) = crossbeam_channel::bounded(1);
        worker.acquired = Some((owned_tx, proceed_rx));
        let admission = worker.admission.clone();
        let thread = std::thread::spawn(move || worker.work());
        assert_eq!(owned_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        let key = BarrierKey {
            operation: OperationId(20),
            generation: BarrierGeneration(8),
        };
        admission.lock().unwrap().barrier = Some(key);
        proceed_tx.send(()).unwrap();
        drop(proceed_tx);
        let mut worker = thread.join().unwrap();
        assert_eq!(worker.fault, None);
        assert!(worker.read_pool.is_none());
        let state = worker.device_queue.queue.capture_state().unwrap();
        assert_eq!((state.next_avail, state.next_used), (1, 1));
        assert_eq!(ring.used.ring[0].get().len, 513);
        assert_eq!(completion.read().unwrap(), 1);
        let mut data = [0; 512];
        memory.read_slice(&mut data, GuestAddress(0x1100)).unwrap();
        assert_eq!(data, [0x72; 512]);
        assert_eq!(
            memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        assert_eq!(memory.read_obj::<u8>(GuestAddress(0x2300)).unwrap(), 0xff);
        worker.acquired = None;
        worker.device_queue.queue.reopen_admission(key).unwrap();
        admission.lock().unwrap().barrier = None;
        worker.process_virtio_queues();
        assert_eq!(ring.used.idx.get(), 2);
        assert_eq!(
            &fs::read(backing.as_path()).unwrap()[512..1024],
            &[0x43; 512]
        );
    }

    #[test]
    fn block_provider_closure_finishes_owned_write_and_leaves_next_head_unpopped() {
        use crate::virtio::block::{
            DISK_IDENTITY_CHUNK_SIZE, DiskDirtyRun, DiskGenerationSettlement,
        };
        use polly::event_manager::{BarrierGeneration, BarrierKey, OperationId};
        use std::time::Duration;

        let backing = TempFile::new().unwrap();
        backing
            .as_file()
            .set_len(2 * DISK_IDENTITY_CHUNK_SIZE)
            .unwrap();
        let (disk, _) = open_raw(backing.as_path());
        let memory = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &memory, 8);
        write_request(&memory, &ring, 0, 0x61);
        write_request(&memory, &ring, 1, 0x62);
        memory
            .write_obj(DISK_IDENTITY_CHUNK_SIZE / 512, GuestAddress(0x2008))
            .unwrap();
        let (mut worker, completion) = request_worker(&memory, &ring, disk);
        let (owned_tx, owned_rx) = crossbeam_channel::bounded(1);
        let (proceed_tx, proceed_rx) = crossbeam_channel::bounded(1);
        worker.acquired = Some((owned_tx, proceed_rx));
        let admission = worker.admission.clone();
        let thread = std::thread::spawn(move || worker.work());
        assert_eq!(owned_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        let key = BarrierKey {
            operation: OperationId(19),
            generation: BarrierGeneration(7),
        };
        admission.lock().expect("actual acquisition gate").barrier = Some(key);
        assert!(!thread.is_finished());
        assert_eq!(ring.used.idx.get(), 0);
        assert_eq!(&fs::read(backing.as_path()).unwrap()[..1024], &[0; 1024]);
        proceed_tx.send(()).unwrap();
        let mut worker = thread.join().unwrap();
        assert_eq!(worker.fault, None);
        let state = worker.device_queue.queue.capture_state().unwrap();
        assert_eq!((state.next_avail, state.next_used), (1, 1));
        assert_eq!(ring.used.idx.get(), 1);
        assert_eq!(completion.read().unwrap(), 1);
        assert_eq!(
            memory.read_obj::<u8>(GuestAddress(0x1300)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        assert_eq!(memory.read_obj::<u8>(GuestAddress(0x2300)).unwrap(), 0xff);
        let bytes = fs::read(backing.as_path()).unwrap();
        assert_eq!(&bytes[..512], &[0x61; 512]);
        assert_eq!(&bytes[512..1024], &[0; 512]);
        let tracking = worker.disk.tracking.clone();
        let first = tracking
            .lock()
            .unwrap()
            .freeze([1; 16], key.generation.0)
            .unwrap();
        assert_eq!(
            first.runs,
            vec![DiskDirtyRun {
                first_chunk: 0,
                chunk_count: 1
            }]
        );
        worker.acquired = None;
        worker.device_queue.queue.reopen_admission(key).unwrap();
        admission.lock().unwrap().barrier = None;
        let resumed_memory = memory.clone();
        let resumed = std::thread::spawn(move || {
            worker.process_queue(&resumed_memory);
            worker
        });
        tracking
            .lock()
            .unwrap()
            .settle(
                first.token,
                DiskGenerationSettlement::Commit { baseline: [2; 32] },
            )
            .unwrap();
        let worker = resumed.join().unwrap();
        assert_eq!(worker.fault, None);
        assert_eq!(ring.used.idx.get(), 2);
        let second = tracking.lock().unwrap().freeze([2; 16], 8).unwrap();
        assert_eq!(
            second.runs,
            vec![DiskDirtyRun {
                first_chunk: 1,
                chunk_count: 1
            }]
        );
        assert_eq!(second.seed.baseline, Some([2; 32]));
    }
}

#[cfg(test)]
mod parallel_tests {
    use crate::legacy::DummyIrqChip;
    use crate::virtio::block::worker::*;
    use crate::virtio::descriptor_utils::{DescriptorType, create_descriptor_chain};
    use crate::virtio::queue::tests::VirtQueue;
    use imago::{DynStorage, FormatAccess, Storage, StorageOpenOptions, file::File, raw::Raw};
    use std::sync::{Arc, RwLock};
    use tempfile::NamedTempFile;

    fn test_disk(direct_io: bool) -> DiskProperties {
        let mut backing = NamedTempFile::new().unwrap();
        backing.write_all(&[0x11; 512]).unwrap();
        backing.write_all(&[0x22; 512]).unwrap();
        let file = File::open(
            StorageOpenOptions::new()
                .filename(backing.path())
                .write(true)
                .direct(direct_io),
        )
        .unwrap();
        let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(file), true).unwrap();
        DiskProperties::new(
            Arc::new(RwLock::new(FormatAccess::new(raw))),
            Vec::new(),
            CacheType::Unsafe,
        )
        .unwrap()
    }

    fn wait_for_completion(pool: &ReadPool) {
        let mut epoll = Epoll::new().unwrap();
        epoll
            .ctl(
                ControlOperation::Add,
                pool.event.as_raw_fd(),
                &EpollEvent::new(EventSet::IN, 0),
            )
            .unwrap();
        let mut events = [EpollEvent::new(EventSet::empty(), 0)];
        assert_eq!(epoll.wait(1, 1000, &mut events).unwrap(), 1);
    }

    #[test]
    fn serialized_and_fallback_reads_keep_status_outside_data() {
        for (parallel, data_len, sector, status, used_len) in [
            (false, 512, 0, VIRTIO_BLK_S_OK, 513),
            (false, 512, u64::MAX, VIRTIO_BLK_S_IOERR, 1),
            (true, 512, 0, VIRTIO_BLK_S_OK, 513),
            (true, 512, u64::MAX, VIRTIO_BLK_S_IOERR, 1),
            (
                true,
                PARALLEL_READ_BUFFER_BUDGET_BYTES + 512,
                u64::MAX,
                VIRTIO_BLK_S_IOERR,
                1,
            ),
            (true, 511, 0, VIRTIO_BLK_S_IOERR, 1),
        ] {
            let mem =
                RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), data_len + 0x2000)]).unwrap();
            let queue = VirtQueue::new(GuestAddress(0), &mem, 16);
            let head = create_descriptor_chain(
                &mem,
                GuestAddress(0),
                GuestAddress(0x1000),
                vec![
                    (DescriptorType::Readable, 16),
                    (DescriptorType::Writable, (data_len + 1) as u32),
                ],
                0,
            )
            .unwrap();
            mem.write_obj(
                RequestHeader {
                    request_type: VIRTIO_BLK_T_IN,
                    sector,
                    ..Default::default()
                },
                GuestAddress(0x1000),
            )
            .unwrap();
            let data_addr = GuestAddress(0x1010);
            let status_addr = GuestAddress(0x1010 + data_len as u64);
            mem.write_obj(0xaa_u8, data_addr).unwrap();
            mem.write_obj(0xff_u8, status_addr).unwrap();
            let mut worker = BlockWorker::new(
                DeviceQueue::new(
                    queue.create_queue(),
                    Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
                ),
                InterruptTransport::new(DummyIrqChip::new().into(), "block test".into()).unwrap(),
                mem.clone(),
                test_disk(false),
                Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
                Arc::new(Mutex::new(WorkerAdmission::default())),
                Arc::new(AtomicBool::new(false)),
            );
            worker.read_pool = parallel.then(|| ReadPool::new(2, &worker.disk).unwrap());
            queue.avail.ring[0].set(head.index);
            queue.avail.idx.set(1);
            worker.process_virtio_queues();
            if let Some(pool) = &worker.read_pool
                && pool.pending != 0
            {
                assert_eq!(mem.read_obj::<u8>(status_addr).unwrap(), 0xff);
                mem.write_slice(&[0; 32], GuestAddress(0)).unwrap();
                wait_for_completion(pool);
                worker.process_read_completions().unwrap();
            }

            assert_eq!(mem.read_obj::<u8>(status_addr).unwrap(), status as u8);
            assert_eq!(queue.used.idx.get(), 1);
            assert_eq!(queue.used.ring[0].get().len, used_len);
            assert_eq!(
                mem.read_obj::<u8>(data_addr).unwrap(),
                if status == VIRTIO_BLK_S_OK {
                    0x11
                } else {
                    0xaa
                }
            );
            assert!(
                worker
                    .read_pool
                    .as_ref()
                    .is_none_or(|pool| pool.pending == 0)
            );
        }
    }

    #[test]
    fn read_pool_wakes_dispatcher_and_drains_overlapping_reads_on_drop() {
        for direct_io in [false, true] {
            let disk = test_disk(direct_io);
            let mem = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
            mem.write_slice(&[0xff; 513], GuestAddress(0x100)).unwrap();
            let mut pool = ReadPool::new(2, &disk).unwrap();
            let completions = pool.completions.clone();
            for sector in 0..2 {
                pool.jobs
                    .as_ref()
                    .unwrap()
                    .send(ReadJob {
                        head_index: sector as u16,
                        sector,
                        data_len: 512,
                        buffers: vec![(GuestAddress(0x100), 513)],
                        _buffer_permit: ReadBufferPermit::try_acquire(512).unwrap(),
                    })
                    .unwrap();
            }
            wait_for_completion(&pool);
            pool.jobs.take();
            drop(pool);

            let mut data = [0; 513];
            mem.read_slice(&mut data, GuestAddress(0x100)).unwrap();
            assert_eq!(data, [0xff; 513]);
            let mut completed = 0;
            for completion in completions.try_iter() {
                let head = completion.job.head_index;
                assert_eq!(write_read_completion(&mem, completion), (head, 513));
                mem.read_slice(&mut data, GuestAddress(0x100)).unwrap();
                assert_eq!(&data[..512], &[if head == 0 { 0x11 } else { 0x22 }; 512]);
                assert_eq!(data[512], VIRTIO_BLK_S_OK as u8);
                completed += 1;
            }
            assert_eq!(completed, 2);
            assert!(completions.recv().is_err());
        }
    }

    #[test]
    fn read_buffer_budget_rejects_oversized_parallel_reads() {
        assert!(ReadBufferPermit::try_acquire(PARALLEL_READ_BUFFER_BUDGET_BYTES + 1).is_none());
        let permit = ReadBufferPermit::try_acquire(63 * 1024 * 1024).unwrap();
        assert!(ReadBufferPermit::try_acquire(2 * 1024 * 1024).is_none());
        drop(permit);
        assert!(ReadBufferPermit::try_acquire(2 * 1024 * 1024).is_some());
    }

    #[test]
    fn explicit_read_pool_size_requires_enough_available_parallelism() {
        assert_eq!(
            resolve_read_pool_size(NonZeroUsize::new(4), Some(4)),
            Some(4)
        );
        assert_eq!(resolve_read_pool_size(NonZeroUsize::new(5), Some(4)), None);
        assert_eq!(resolve_read_pool_size(NonZeroUsize::new(4), None), None);
    }

    #[test]
    fn automatic_read_pool_size_uses_existing_sizing() {
        assert_eq!(resolve_read_pool_size(None, Some(1)), Some(2));
        assert_eq!(resolve_read_pool_size(None, Some(16)), Some(8));
        assert_eq!(resolve_read_pool_size(None, None), Some(4));
    }

    #[test]
    fn read_completion_uses_snapshot_and_copies_data_before_status() {
        let mem = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let permit = ReadBufferPermit::try_acquire(4).unwrap();
        let chain = create_descriptor_chain(
            &mem,
            GuestAddress(0),
            GuestAddress(0x100),
            vec![(DescriptorType::Readable, 8), (DescriptorType::Writable, 5)],
            0,
        )
        .unwrap();
        let buffers: Vec<_> = chain
            .into_iter()
            .writable()
            .map(|desc| (desc.addr, desc.len))
            .collect();
        mem.write_slice(&[0; 32], GuestAddress(0)).unwrap();

        let used = write_read_completion(
            &mem,
            ReadCompletion {
                job: ReadJob {
                    head_index: 0,
                    sector: 0,
                    data_len: 4,
                    buffers,
                    _buffer_permit: permit,
                },
                data: Some(vec![0x11, 0x22, 0x33, 0x44]),
            },
        );

        assert_eq!(used, (0, 5));
        let mut data = [0; 4];
        let mut status = [0; 1];
        mem.read_slice(&mut data, GuestAddress(0x108)).unwrap();
        mem.read_slice(&mut status, GuestAddress(0x10c)).unwrap();
        assert_eq!(data, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(status, [VIRTIO_BLK_S_OK as u8]);
    }

    #[test]
    fn failed_read_completion_writes_status_after_data_region() {
        let mem = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let chain = create_descriptor_chain(
            &mem,
            GuestAddress(0),
            GuestAddress(0x100),
            vec![
                (DescriptorType::Readable, 8),
                (DescriptorType::Writable, 4),
                (DescriptorType::Writable, 1),
            ],
            0,
        )
        .unwrap();
        let buffers: Vec<_> = chain
            .into_iter()
            .writable()
            .map(|desc| (desc.addr, desc.len))
            .collect();

        let used = write_read_completion(
            &mem,
            ReadCompletion {
                job: ReadJob {
                    head_index: 0,
                    sector: 0,
                    data_len: 4,
                    buffers,
                    _buffer_permit: ReadBufferPermit::try_acquire(4).unwrap(),
                },
                data: None,
            },
        );

        assert_eq!(used, (0, 1));
        let mut status = [0; 1];
        mem.read_slice(&mut status, GuestAddress(0x10c)).unwrap();
        assert_eq!(status, [VIRTIO_BLK_S_IOERR as u8]);
    }

    #[test]
    fn sector_offset_overflow_is_rejected() {
        // 2^55 * 512 wraps to 0.
        let range = DiscardWriteData {
            sector: 1 << 55,
            num_sectors: 1,
            flags: 0,
        };
        for (request_type, sector, body) in [
            (VIRTIO_BLK_T_OUT, 1 << 55, vec![0xaa; 512]),
            (VIRTIO_BLK_T_WRITE_ZEROES, 0, range.as_slice().to_vec()),
            (VIRTIO_BLK_T_DISCARD, 0, range.as_slice().to_vec()),
        ] {
            let mem = RuntimeGuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
            mem.write_slice(&body, GuestAddress(0x100)).unwrap();
            let chain = create_descriptor_chain(
                &mem,
                GuestAddress(0),
                GuestAddress(0x100),
                vec![
                    (DescriptorType::Readable, body.len() as u32),
                    (DescriptorType::Writable, 1),
                ],
                0,
            )
            .unwrap();
            let mut reader = Reader::new(&mem, chain.clone()).unwrap();
            let mut writer = Writer::new(&mem, chain).unwrap();
            let disk = test_disk(false);
            let header = RequestHeader {
                request_type,
                sector,
                ..Default::default()
            };

            let mut worker = BlockWorker::new(
                DeviceQueue::new(
                    crate::virtio::Queue::new(8),
                    Arc::new(EventFd::new(0).unwrap()),
                ),
                InterruptTransport::new(DummyIrqChip::new().into(), "block".into()).unwrap(),
                mem.clone(),
                disk,
                Arc::new(EventFd::new(0).unwrap()),
                Arc::new(Mutex::new(WorkerAdmission::default())),
                Arc::new(AtomicBool::new(false)),
            );
            assert!(
                worker
                    .process_request(header, &mut reader, &mut writer)
                    .is_err()
            );
            let mut data = [0u8; 512];
            worker
                .disk
                .file
                .read()
                .unwrap()
                .read(&mut data[..], 0)
                .unwrap();
            assert_eq!(data, [0x11; 512]);
        }
    }
}
