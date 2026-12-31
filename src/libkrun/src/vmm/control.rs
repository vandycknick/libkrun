//! Correlated native control. Accepted work belongs to the VM, never to a waiting caller.
#[cfg(all(
    feature = "native-device-probe",
    feature = "blk",
    feature = "net",
    target_os = "linux",
    target_arch = "x86_64",
    not(any(feature = "tee", feature = "aws-nitro"))
))]
pub(crate) mod irq_probe;
pub(crate) mod live;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Instant;

use crossbeam_channel::{Sender, bounded};
use devices::virtio::generation::{
    GenerationAttempt, GenerationFailure, GenerationObservation, GenerationRequest,
    GenerationSnapshot,
};
pub use polly::event_manager::{BarrierGeneration, BarrierKey, BarrierRequest, OperationId};
#[cfg(any(test, not(feature = "tee")))]
use utils::pollable_channel::pollable_channel;
use utils::pollable_channel::{PollableChannelReciever, PollableChannelSender};

use crate::vmm::execution::{CpuExecutionInput, CpuExecutionState};
use crate::vmm::vstate::VcpuHandle;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestId(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuCommandKind {
    Park,
    PrepareResume {
        paused_ticks: u64,
    },
    CaptureExecution,
    InstallExecution,
    PrepareExecutionTime,
    #[cfg(all(
        feature = "native-device-probe",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    InitializeDeviceWitness,
    Release,
    Stop,
}

#[derive(Clone, Debug)]
pub struct CpuCommand {
    pub request: RequestId,
    pub barrier: BarrierRequest,
    pub kind: CpuCommandKind,
    pub execution: Option<Arc<CpuExecutionInput>>,
    pub native_effects: Option<Arc<arch::guest_memory::NativeEffectsPermit>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuAckKind {
    Parked,
    Prepared,
    Captured,
    Installed,
    TimePrepared,
    #[cfg(all(
        feature = "native-device-probe",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    DeviceWitnessInitialized,
    Released,
    Stopped,
}

impl CpuCommandKind {
    fn acknowledgement(self) -> CpuAckKind {
        match self {
            Self::Park => CpuAckKind::Parked,
            Self::PrepareResume { .. } => CpuAckKind::Prepared,
            Self::CaptureExecution => CpuAckKind::Captured,
            Self::InstallExecution => CpuAckKind::Installed,
            Self::PrepareExecutionTime => CpuAckKind::TimePrepared,
            #[cfg(all(
                feature = "native-device-probe",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            Self::InitializeDeviceWitness => CpuAckKind::DeviceWitnessInitialized,
            Self::Release => CpuAckKind::Released,
            Self::Stop => CpuAckKind::Stopped,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CpuAck {
    pub request: RequestId,
    pub key: BarrierKey,
    pub cpu_id: u8,
    pub kind: CpuAckKind,
    pub result: Result<(), String>,
    pub execution: Option<Arc<CpuExecutionState>>,
}

#[derive(Debug)]
pub enum CpuSubmission {
    Accepted { kick_error: Option<String> },
    Rejected(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlFailure {
    Deadline,
    CallerTimeout,
    OwnerUnavailable,
    WakeUnknown(String),
    Busy,
    InvalidToken,
    InvalidOperation,
    Exhausted,
    Unsupported(String),
    Participant(String),
    Memory(arch::guest_memory::MemoryError),
    DirtyMemory(arch::guest_memory::DirtyFailure),
    FailedFenced,
}

impl std::fmt::Display for ControlFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native control: {self:?}")
    }
}

impl std::error::Error for ControlFailure {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PauseOwner {
    User,
    Capture,
}

#[derive(Clone, Debug)]
pub struct PauseToken {
    run: Arc<()>,
    generation: BarrierGeneration,
    owner: PauseOwner,
}

impl PartialEq for PauseToken {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.run, &other.run)
            && self.generation == other.generation
            && self.owner == other.owner
    }
}
impl Eq for PauseToken {}
impl PauseToken {
    pub fn generation(&self) -> BarrierGeneration {
        self.generation
    }
    pub fn owner(&self) -> PauseOwner {
        self.owner
    }
}

#[derive(Clone, Debug)]
pub struct RestoreToken {
    run: Arc<()>,
    pub(crate) key: BarrierKey,
}

#[derive(Clone, Debug)]
pub struct GenerationTicket {
    run: Arc<()>,
    stopped: BarrierKey,
    attempt: GenerationAttempt,
}

impl GenerationTicket {
    pub(crate) fn observe(&self, now: Instant) -> GenerationObservation {
        self.attempt.observe(now)
    }
    pub fn deadline(&self) -> Instant {
        self.attempt.deadline()
    }
    pub fn request(&self) -> devices::virtio::generation::GenerationTuple {
        self.attempt.request()
    }
}

#[derive(Clone, Debug)]
pub(crate) enum GenerationAuthority {
    Pause(PauseToken),
    #[cfg(any(test, native_device_driver))]
    Restore(BarrierKey),
    RestoreToken(RestoreToken),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum GenerationMode {
    Fresh,
    ClockOnly,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlState {
    Running,
    Pausing { key: BarrierKey, failed: bool },
    Paused(PauseToken),
    RestorePrepared { key: BarrierKey },
    Resuming { key: BarrierKey },
    RollingBack { key: BarrierKey },
    FailedFenced,
    Stopping,
    Stopped,
}

#[derive(Clone, Debug)]
pub enum ControlReply {
    Paused(PauseToken),
    State(ControlState),
    Complete,
    Generation(GenerationTicket),
    GenerationSnapshot(GenerationSnapshot),
    Live(Result<live::LiveReply, crate::api::live::LiveError>),
}

#[derive(Debug)]
pub(crate) enum RequestKind {
    Pause(PauseOwner),
    Resume(PauseToken),
    #[cfg(native_device_driver)]
    ReleaseRestore,
    CancelPause(OperationId),
    Status,
    Stop,
    #[cfg(any(test, not(any(feature = "tee", feature = "aws-nitro"))))]
    CleanupRestore,
    PrepareGeneration {
        authority: GenerationAuthority,
        mode: GenerationMode,
        deadline: Instant,
    },
    ResumeGeneration(PauseToken, GenerationTicket),
    #[cfg(native_device_driver)]
    ReleaseRestoreGeneration(GenerationTicket),
    GenerationSnapshot,
    Live(live::LiveRequest),
    ResumeRestored(RestoreToken, GenerationTicket),
}

impl RequestKind {
    fn is_restore_cleanup(&self) -> bool {
        #[cfg(any(test, not(any(feature = "tee", feature = "aws-nitro"))))]
        if matches!(self, Self::CleanupRestore) {
            return true;
        }
        false
    }

    fn is_stop(&self) -> bool {
        matches!(self, Self::Stop) || self.is_restore_cleanup()
    }
}

#[derive(Debug)]
pub(crate) struct ControlRequest {
    pub id: RequestId,
    pub operation: OperationId,
    pub deadline: Instant,
    pub kind: RequestKind,
    pub reply: Sender<Result<ControlReply, ControlFailure>>,
}

#[derive(Clone)]
pub(crate) struct ControlClient {
    tx: PollableChannelSender<ControlRequest>,
    next_request: Arc<AtomicU64>,
}

impl ControlClient {
    #[cfg(any(test, not(feature = "tee")))]
    pub fn channel() -> std::io::Result<(Self, PollableChannelReciever<ControlRequest>)> {
        let (tx, rx) = pollable_channel()?;
        Ok((
            Self {
                tx,
                next_request: Arc::new(AtomicU64::new(1)),
            },
            rx,
        ))
    }
    fn request_id(&self) -> Result<RequestId, ControlFailure> {
        self.next_request
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map(RequestId)
            .map_err(|_| ControlFailure::Exhausted)
    }

    #[cfg(any(test, not(any(feature = "tee", feature = "aws-nitro"))))]
    pub(crate) fn begin_restore_cleanup(&self, deadline: Instant) -> Result<(), ControlFailure> {
        if Instant::now() >= deadline {
            return Err(ControlFailure::Deadline);
        }
        let id = self.request_id()?;
        let (reply, _) = bounded(1);
        self.tx
            .send(ControlRequest {
                id,
                operation: OperationId(0),
                deadline,
                kind: RequestKind::CleanupRestore,
                reply,
            })
            .map_err(|error| ControlFailure::WakeUnknown(error.to_string()))
    }

    pub fn call(
        &self,
        operation: OperationId,
        deadline: Instant,
        kind: RequestKind,
    ) -> Result<ControlReply, ControlFailure> {
        if Instant::now() >= deadline {
            return Err(ControlFailure::Deadline);
        }
        let id = self.request_id()?;
        let (reply, receiver) = bounded(1);
        // The pollable channel enqueues before waking. A wake error is an unknown
        // outcome, not permission to discard or implicitly cancel the request.
        self.tx
            .send(ControlRequest {
                id,
                operation,
                deadline,
                kind,
                reply,
            })
            .map_err(|error| ControlFailure::WakeUnknown(error.to_string()))?;
        receiver
            .recv_deadline(deadline)
            .map_err(|error| match error {
                crossbeam_channel::RecvTimeoutError::Timeout => ControlFailure::CallerTimeout,
                crossbeam_channel::RecvTimeoutError::Disconnected => {
                    ControlFailure::OwnerUnavailable
                }
            })?
    }
}

#[derive(Default)]
struct CpuSlot {
    accepted: bool,
    acknowledgement: Option<Result<(), String>>,
    execution: Option<Arc<CpuExecutionState>>,
}

struct CpuBatch {
    command: CpuCommand,
    slots: Vec<CpuSlot>,
}

/// The actual backend mailbox journal, also used by the diagnostic native probe.
/// This is a CPU sub-barrier and cannot mint a whole-machine pause token.
pub(crate) struct CpuController {
    count: usize,
    batches: Vec<CpuBatch>,
    released_any: bool,
}

impl CpuController {
    pub fn release_may_have_run(&self) -> bool {
        self.released_any
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub fn capture_complete(&self, request: RequestId, key: BarrierKey) -> bool {
        self.batches.last().is_some_and(|batch| {
            batch.command.request == request
                && batch.command.barrier.key == key
                && batch.command.kind == CpuCommandKind::CaptureExecution
                && batch.slots.iter().all(|slot| {
                    slot.accepted
                        && matches!(slot.acknowledgement, Some(Ok(())))
                        && slot.execution.is_some()
                })
        })
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub fn constructed_cpu(&mut self) {
        self.count += 1;
    }

    pub fn new(cpu_count: usize) -> Self {
        Self {
            count: cpu_count,
            batches: Vec::with_capacity(3),
            released_any: false,
        }
    }

    #[cfg(any(native_device_driver, feature = "native-execution-probe"))]
    pub fn active_request(&self) -> Option<(RequestId, BarrierRequest, CpuCommandKind)> {
        self.batches.last().map(|batch| {
            (
                batch.command.request,
                batch.command.barrier,
                batch.command.kind,
            )
        })
    }

    pub fn reconciled(&self) -> bool {
        self.batches.iter().all(|batch| {
            batch
                .slots
                .iter()
                .all(|slot| !slot.accepted || slot.acknowledgement.is_some())
        })
    }

    #[cfg(all(
        feature = "native-control-probe",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn all_refused_release(&self) -> bool {
        self.batches.last().is_some_and(|batch| {
            batch.command.kind == CpuCommandKind::Release
                && batch.slots.len() == self.count
                && batch
                    .slots
                    .iter()
                    .all(|slot| slot.accepted && matches!(slot.acknowledgement, Some(Err(_))))
        })
    }

    pub fn begin(
        &mut self,
        request: RequestId,
        barrier: BarrierRequest,
        kind: CpuCommandKind,
        handles: &[VcpuHandle],
    ) -> Result<(), ControlFailure> {
        self.begin_execution(request, barrier, kind, &[], handles, None)
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub fn begin_native(
        &mut self,
        request: RequestId,
        barrier: BarrierRequest,
        kind: CpuCommandKind,
        handles: &[VcpuHandle],
        permit: Arc<arch::guest_memory::NativeEffectsPermit>,
    ) -> Result<(), ControlFailure> {
        self.begin_execution(request, barrier, kind, &[], handles, Some(permit))
    }

    pub fn begin_execution(
        &mut self,
        request: RequestId,
        barrier: BarrierRequest,
        kind: CpuCommandKind,
        inputs: &[Option<Arc<CpuExecutionInput>>],
        handles: &[VcpuHandle],
        native_effects: Option<Arc<arch::guest_memory::NativeEffectsPermit>>,
    ) -> Result<(), ControlFailure> {
        if matches!(
            kind,
            CpuCommandKind::CaptureExecution
                | CpuCommandKind::InstallExecution
                | CpuCommandKind::PrepareExecutionTime
        ) && native_effects.is_none()
        {
            return Err(ControlFailure::InvalidOperation);
        }
        let typed = matches!(
            kind,
            CpuCommandKind::InstallExecution | CpuCommandKind::PrepareExecutionTime
        );
        #[cfg(all(
            feature = "native-device-probe",
            target_os = "linux",
            target_arch = "x86_64"
        ))]
        let typed = typed || kind == CpuCommandKind::InitializeDeviceWitness;
        if (typed && inputs.len() != self.count)
            || (!typed && !inputs.is_empty())
            || inputs
                .iter()
                .enumerate()
                .any(|(index, input)| match (kind, input.as_deref()) {
                    (CpuCommandKind::InstallExecution, Some(CpuExecutionInput::Install(state))) => {
                        usize::from(state.id()) != index
                    }
                    (
                        CpuCommandKind::PrepareExecutionTime,
                        Some(CpuExecutionInput::PrepareTime(_)),
                    ) => false,
                    #[cfg(all(
                        feature = "native-device-probe",
                        target_os = "linux",
                        target_arch = "x86_64"
                    ))]
                    (
                        CpuCommandKind::InitializeDeviceWitness,
                        Some(CpuExecutionInput::InitializeDeviceWitness(_)),
                    ) => self.count != 4 || index != 2,
                    #[cfg(all(
                        feature = "native-device-probe",
                        target_os = "linux",
                        target_arch = "x86_64"
                    ))]
                    (CpuCommandKind::InitializeDeviceWitness, None) => {
                        self.count != 4 || index == 2
                    }
                    _ => true,
                })
        {
            return Err(ControlFailure::InvalidOperation);
        }
        if handles.len() != self.count || self.count == 0 {
            return Err(ControlFailure::Unsupported(
                "empty or changed CPU topology".into(),
            ));
        }
        if self.reconciled() {
            self.batches.clear();
        } else if kind != CpuCommandKind::Stop
            && !self.batches.last().is_some_and(|batch| {
                kind == CpuCommandKind::Park
                    && batch.command.kind == CpuCommandKind::Park
                    && batch.command.barrier.key == barrier.key
            })
        {
            return Err(ControlFailure::Busy);
        }
        let command = CpuCommand {
            request,
            barrier,
            kind,
            execution: None,
            native_effects,
        };
        let mut batch = CpuBatch {
            command: command.clone(),
            slots: (0..self.count).map(|_| CpuSlot::default()).collect(),
        };
        let mut failure = None;
        for (index, handle) in handles.iter().enumerate() {
            #[cfg(all(
                feature = "native-device-probe",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            if kind == CpuCommandKind::InitializeDeviceWitness && index != 2 {
                continue;
            }
            let mut command = command.clone();
            command.execution = inputs.get(index).cloned().flatten();
            match handle.send_control(command) {
                CpuSubmission::Accepted { kick_error } => {
                    batch.slots[index].accepted = true;
                    if kind == CpuCommandKind::Release {
                        self.released_any = true;
                    }
                    if let Some(error) = kick_error {
                        failure.get_or_insert(ControlFailure::Participant(error));
                    }
                }
                CpuSubmission::Rejected(error) => {
                    failure.get_or_insert(ControlFailure::Participant(error));
                }
            }
        }
        if batch.slots.iter().all(|slot| !slot.accepted) {
            batch.command.native_effects = None;
        }
        self.batches.push(batch);
        failure.map_or(Ok(()), Err)
    }

    fn acknowledge(&mut self, source: usize, ack: CpuAck) {
        if usize::from(ack.cpu_id) != source {
            return;
        }
        for batch in &mut self.batches {
            if batch.command.request == ack.request
                && batch.command.barrier.key == ack.key
                && batch.command.kind.acknowledgement() == ack.kind
            {
                if let Some(slot) = batch.slots.get_mut(source)
                    && slot.accepted
                    && slot.acknowledgement.is_none()
                {
                    let payload_valid = if ack.kind == CpuAckKind::Captured && ack.result.is_ok() {
                        ack.execution.as_ref().is_some_and(|state| {
                            state.id() == ack.cpu_id && state.validate().is_ok()
                        })
                    } else {
                        ack.execution.is_none()
                    };
                    if payload_valid {
                        slot.execution = ack.execution;
                        slot.acknowledgement = Some(ack.result);
                    } else {
                        slot.acknowledgement = Some(Err("CPU reply payload/phase mismatch".into()));
                    }
                }
                if batch
                    .slots
                    .iter()
                    .all(|slot| !slot.accepted || slot.acknowledgement.is_some())
                {
                    batch.command.native_effects = None;
                }
                return;
            }
        }
    }

    pub fn poll(&mut self, handles: &mut [VcpuHandle]) -> Poll<Result<(), ControlFailure>> {
        for (index, handle) in handles.iter().enumerate() {
            loop {
                match handle.try_control_ack() {
                    Ok(Some(ack)) => self.acknowledge(index, ack),
                    Ok(None) => break,
                    Err(error) => {
                        if self.batches.last().is_some_and(|batch| {
                            batch.command.kind != CpuCommandKind::Stop
                                && batch.slots[index].acknowledgement.is_none()
                        }) {
                            return Poll::Ready(Err(ControlFailure::Participant(error)));
                        }
                        break;
                    }
                }
            }
        }
        let Some(batch) = self.batches.last() else {
            return Poll::Ready(Ok(()));
        };
        if batch.command.kind == CpuCommandKind::Stop {
            let mut pending = false;
            for handle in handles {
                match handle.reap() {
                    Ok(true) => {}
                    Ok(false) => pending = true,
                    Err(error) => return Poll::Ready(Err(ControlFailure::Participant(error))),
                }
            }
            if !pending {
                return Poll::Ready(Ok(()));
            }
        } else {
            #[cfg(all(
                feature = "native-device-probe",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            let slots = if batch.command.kind == CpuCommandKind::InitializeDeviceWitness {
                &batch.slots[2..3]
            } else {
                &batch.slots[..]
            };
            #[cfg(not(all(
                feature = "native-device-probe",
                target_os = "linux",
                target_arch = "x86_64"
            )))]
            let slots = &batch.slots;
            for slot in slots {
                if !slot.accepted {
                    return Poll::Ready(Err(ControlFailure::Participant(
                        "CPU command was not accepted".into(),
                    )));
                }
                if let Some(Err(error)) = &slot.acknowledgement {
                    return Poll::Ready(Err(ControlFailure::Participant(error.clone())));
                }
            }
            if self.reconciled() {
                return Poll::Ready(Ok(()));
            }
        }
        if Instant::now() >= batch.command.barrier.deadline {
            Poll::Ready(Err(ControlFailure::Deadline))
        } else {
            Poll::Pending
        }
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub fn captured(&self) -> Result<Vec<Arc<CpuExecutionState>>, ControlFailure> {
        let batch = self
            .batches
            .last()
            .ok_or(ControlFailure::InvalidOperation)?;
        if batch.command.kind != CpuCommandKind::CaptureExecution {
            return Err(ControlFailure::InvalidOperation);
        }
        batch
            .slots
            .iter()
            .map(|slot| {
                if !slot.accepted || !matches!(slot.acknowledgement, Some(Ok(()))) {
                    return Err(ControlFailure::Busy);
                }
                slot.execution.clone().ok_or_else(|| {
                    ControlFailure::Participant("missing captured CPU payload".into())
                })
            })
            .collect()
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub fn parked(&self, key: BarrierKey) -> bool {
        self.batches.last().is_some_and(|batch| {
            batch.command.kind == CpuCommandKind::Park
                && batch.command.barrier.key == key
                && batch
                    .slots
                    .iter()
                    .all(|slot| slot.accepted && matches!(slot.acknowledgement, Some(Ok(()))))
        })
    }

    pub(crate) fn capture_owned(&self, key: BarrierKey) -> bool {
        self.batches.last().is_some_and(|batch| {
            batch.command.kind == CpuCommandKind::CaptureExecution
                && batch.command.barrier.key == key
                && batch.slots.iter().any(|slot| slot.accepted)
        })
    }
    #[cfg(any(test, not(feature = "tee")))]
    pub(crate) fn captured_at(&self, key: BarrierKey) -> bool {
        self.batches.last().is_some_and(|batch| {
            batch.command.kind == CpuCommandKind::CaptureExecution
                && batch.command.barrier.key == key
                && !batch.slots.is_empty()
                && batch.slots.iter().all(|slot| {
                    slot.accepted
                        && matches!(slot.acknowledgement, Some(Ok(())))
                        && slot.execution.is_some()
                })
        })
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub(crate) fn poll_capture_for_rollback(
        &mut self,
        handles: &mut [VcpuHandle],
        fenced: BarrierKey,
        rollback: BarrierRequest,
    ) -> Poll<Result<(), ControlFailure>> {
        if rollback.key.generation != fenced.generation
            || rollback.key.operation == fenced.operation
            || !self.capture_owned(fenced)
        {
            return Poll::Ready(Err(ControlFailure::InvalidOperation));
        }
        if Instant::now() >= rollback.deadline {
            return Poll::Ready(Err(ControlFailure::Deadline));
        }
        match self.poll(handles) {
            Poll::Ready(Err(ControlFailure::Deadline)) if !self.reconciled() => Poll::Pending,
            result => result,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    /// At a poll boundary, no ingress fence or CPU command has been accepted.
    Admission,
    Park,
    Devices,
    Maintenance,
    Routes,
    MemoryDrain,
    Cut,
    RecoverCut,
    PrepareTime,
    CpuRefence,
    CpuPrepare,
    Prepared,
    CancelCapture,
    CancelPark,
    CancelDevices,
    Rearm,
    ResumeDevices,
    Prepare,
    Release,
    Stop,
}

pub(crate) struct ActiveControl {
    pub request: ControlRequest,
    pub barrier: BarrierRequest,
    pub original: BarrierKey,
    pub owner: PauseOwner,
    pub phase: Phase,
    pub failed: bool,
    pub devices_begun: bool,
    pub routes_begun: bool,
    pub maintenance_closed: bool,
    pub cpu_parked_at: Option<u64>,
}

impl ActiveControl {
    fn begin_ingress(
        &mut self,
        events: &mut polly::event_manager::EventManager,
    ) -> Result<(), ControlFailure> {
        if self.phase != Phase::Admission {
            return Err(ControlFailure::FailedFenced);
        }
        let result = events.begin_ingress_fence(self.barrier);
        // A deadline can reject before installation, or fail after installation.
        // Only the actual fence distinguishes those cases; no CPU was sent yet.
        if result.is_ok() || events.dispatch_fence().is_some() {
            self.phase = Phase::Park;
        }
        result.map_err(|error| match error {
            polly::event_manager::Error::Deadline(_) => ControlFailure::Deadline,
            error => ControlFailure::Participant(format!("{error:?}")),
        })
    }
}

pub(crate) struct ControlOwner {
    pub client: ControlClient,
    pub receiver: PollableChannelReciever<ControlRequest>,
    pub state: ControlState,
    pub active: Option<ActiveControl>,
    pub cpus: CpuController,
    run: Arc<()>,
    generation: u64,
    last_operation: u64,
    generation_ticket: Option<GenerationTicket>,
    release_generation: Option<GenerationTicket>,
    restore_key: Option<BarrierKey>,
    pub(crate) live: live::LiveOwner,
}

impl ControlOwner {
    #[cfg(any(test, not(feature = "tee")))]
    pub fn new(generation: BarrierGeneration) -> std::io::Result<Self> {
        let (client, receiver) = ControlClient::channel()?;
        Ok(Self {
            client,
            receiver,
            state: ControlState::Running,
            active: None,
            cpus: CpuController::new(0),
            run: Arc::new(()),
            generation: generation.0,
            last_operation: 0,
            generation_ticket: None,
            release_generation: None,
            restore_key: None,
            live: live::LiveOwner::default(),
        })
    }

    pub fn reserve(&mut self, operation: OperationId) -> Result<(), ControlFailure> {
        if operation.0 <= self.last_operation {
            return Err(ControlFailure::InvalidOperation);
        }
        self.last_operation = operation.0;
        Ok(())
    }

    pub fn next_key(&mut self, operation: OperationId) -> Result<BarrierKey, ControlFailure> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(ControlFailure::Exhausted)?;
        Ok(BarrierKey {
            operation,
            generation: BarrierGeneration(self.generation),
        })
    }
    fn restore_cleanup_key(&self, request: RequestId) -> BarrierKey {
        // Generation zero is forbidden in portable restore/capture bindings.
        // Disposal stays available even after either caller counter is exhausted.
        BarrierKey {
            operation: OperationId(request.0),
            generation: BarrierGeneration(0),
        }
    }

    pub fn token(&self, key: BarrierKey, owner: PauseOwner) -> PauseToken {
        PauseToken {
            run: self.run.clone(),
            generation: key.generation,
            owner,
        }
    }

    pub fn validate_token(&self, token: &PauseToken) -> bool {
        matches!(&self.state, ControlState::Paused(current) if current == token)
    }
    #[cfg(any(
        test,
        all(
            not(any(feature = "tee", feature = "aws-nitro")),
            any(
                all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ),
                all(target_os = "macos", target_arch = "aarch64")
            )
        )
    ))]
    pub(crate) fn restore_token(&mut self) -> Result<RestoreToken, ControlFailure> {
        let ControlState::RestorePrepared { key } = self.state else {
            return Err(ControlFailure::InvalidToken);
        };
        if self.restore_key.is_some_and(|previous| previous != key) {
            return Err(ControlFailure::InvalidToken);
        }
        self.restore_key = Some(key);
        Ok(RestoreToken {
            run: self.run.clone(),
            key,
        })
    }
    pub(crate) fn validate_restore_token(
        &self,
        token: &RestoreToken,
    ) -> Result<(), ControlFailure> {
        if Arc::ptr_eq(&token.run, &self.run) && self.restore_key == Some(token.key) {
            Ok(())
        } else {
            Err(ControlFailure::InvalidToken)
        }
    }
    pub(crate) fn validate_memory_resume(
        &self,
        token: &PauseToken,
        unresolved_memory: bool,
    ) -> Result<(), ControlFailure> {
        if !self.validate_token(token) {
            return Err(ControlFailure::InvalidToken);
        }
        if unresolved_memory {
            return Err(ControlFailure::Busy);
        }
        Ok(())
    }
    pub(crate) fn restore_release_key(
        &self,
        unresolved_memory: bool,
    ) -> Result<BarrierKey, ControlFailure> {
        let ControlState::RestorePrepared { key } = self.state else {
            return Err(ControlFailure::Busy);
        };
        if unresolved_memory {
            return Err(ControlFailure::Busy);
        }
        Ok(key)
    }

    fn generation_authority(
        &self,
        authority: &GenerationAuthority,
        unresolved_memory: bool,
    ) -> Result<BarrierKey, ControlFailure> {
        if unresolved_memory {
            return Err(ControlFailure::Busy);
        }
        match authority {
            GenerationAuthority::Pause(token) if self.validate_token(token) => self
                .active
                .as_ref()
                .map(|active| active.original)
                .ok_or(ControlFailure::InvalidToken),
            #[cfg(any(test, native_device_driver))]
            GenerationAuthority::Restore(key) if matches!(self.state, ControlState::RestorePrepared { key: current } if current == *key) => {
                Ok(*key)
            }
            GenerationAuthority::RestoreToken(token) => {
                self.validate_restore_token(token)?;
                if !matches!(self.state, ControlState::RestorePrepared { key } if key == token.key)
                {
                    return Err(ControlFailure::InvalidToken);
                }
                Ok(token.key)
            }
            _ => Err(ControlFailure::InvalidToken),
        }
    }

    fn retire_admission(&mut self, failure: ControlFailure) -> Result<(), ControlFailure> {
        let Some(active) = self
            .active
            .take_if(|active| active.phase == Phase::Admission)
        else {
            return Err(failure);
        };
        self.state = ControlState::Running;
        let _ = active.request.reply.try_send(Err(failure));
        Ok(())
    }
}

impl crate::vmm::managed::ManagedVmm {
    fn generation_authority(
        &self,
        authority: &GenerationAuthority,
    ) -> Result<BarrierKey, ControlFailure> {
        self.control.generation_authority(
            authority,
            self.memory.has_attempt() || self.control.live.unresolved(),
        )
    }

    fn prepare_generation_at(
        &mut self,
        key: BarrierKey,
        mode: GenerationMode,
        deadline: Instant,
    ) -> Result<GenerationTicket, ControlFailure> {
        if Instant::now() >= deadline {
            return Err(ControlFailure::Deadline);
        }
        let binding = self
            .generation_binding
            .as_ref()
            .ok_or_else(|| ControlFailure::Unsupported("generation device absent".into()))?;
        let request = match mode {
            GenerationMode::Fresh => GenerationRequest::FreshIdentity(
                devices::virtio::generation::fresh_identity().map_err(|error| {
                    ControlFailure::Participant(format!("generation entropy: {error}"))
                })?,
            ),
            GenerationMode::ClockOnly => GenerationRequest::ClockOnly,
        };
        let attempt = binding
            .with(|device| {
                device
                    .prepare(key, request, deadline)
                    .map_err(|error| format!("{error:?}"))
            })
            .map_err(ControlFailure::Participant)?;
        let ticket = GenerationTicket {
            run: self.control.run.clone(),
            stopped: key,
            attempt,
        };
        self.control.generation_ticket = Some(ticket.clone());
        Ok(ticket)
    }

    fn validate_generation_ticket(&self, ticket: &GenerationTicket) -> Result<(), ControlFailure> {
        if !Arc::ptr_eq(&ticket.run, &self.control.run)
            || self
                .control
                .generation_ticket
                .as_ref()
                .is_none_or(|current| !current.attempt.same_attempt(&ticket.attempt))
        {
            return Err(ControlFailure::InvalidToken);
        }
        match ticket.observe(Instant::now()) {
            GenerationObservation::Failed(error) => Err(ControlFailure::Participant(format!(
                "generation: {error:?}"
            ))),
            _ => Ok(()),
        }
    }

    fn notify_generation_before_release(&mut self) -> Result<(), ControlFailure> {
        let Some(ticket) = self.control.release_generation.take() else {
            return Ok(());
        };
        self.validate_generation_ticket(&ticket)?;
        self.generation_binding
            .as_ref()
            .ok_or(ControlFailure::InvalidToken)?
            .with(|device| {
                device
                    .notify(&ticket.attempt)
                    .map_err(|error| format!("{error:?}"))
            })
            .map_err(ControlFailure::Participant)
    }

    pub(crate) fn fail_generation(&mut self, failure: GenerationFailure) {
        if let Some(binding) = &self.generation_binding {
            binding.fail(failure);
        }
        self.control.release_generation = None;
    }
    #[cfg(any(test, not(feature = "tee")))]
    pub(crate) fn register_control_roles(
        &self,
        events: &mut polly::event_manager::EventManager,
    ) -> Result<(), polly::event_manager::Error> {
        use polly::event_manager::DispatchRole;
        use std::os::fd::AsRawFd;
        events.set_dispatch_role(self.control.receiver.as_raw_fd(), DispatchRole::Control)?;
        #[cfg(target_arch = "x86_64")]
        events.set_dispatch_role(self.core.reset_evt.as_raw_fd(), DispatchRole::Exit)?;
        events.set_dispatch_role(self.core.exit_evt.as_raw_fd(), DispatchRole::Exit)
    }

    pub(crate) fn control_pending(&self) -> bool {
        (self.control.active.is_some() && !matches!(self.control.state, ControlState::Paused(_)))
            || self.control.live.pending()
            || self
                .control
                .generation_ticket
                .as_ref()
                .is_some_and(|ticket| {
                    matches!(
                        ticket.observe(Instant::now()),
                        GenerationObservation::Pending
                    )
                })
    }

    pub(crate) fn service_control(&mut self, events: &mut polly::event_manager::EventManager) {
        self.poll_live();
        while let Ok(Some(request)) = self.control.receiver.try_recv() {
            let reply = request.reply.clone();
            if let Err(error) = self.accept_control(request, events) {
                let _ = reply.try_send(Err(error));
            }
        }
        self.poll_control(events);
        self.poll_live();
        if let Some(ticket) = &self.control.generation_ticket {
            let _ = ticket.observe(Instant::now());
        }
    }

    fn pause_admission(&self) -> Result<Poll<()>, ControlFailure> {
        use crate::vmm::device_manager::quiescence::ManagerFault;
        use std::sync::TryLockError;

        if self.core.vcpus_handles.is_empty() {
            return Err(ControlFailure::Unsupported("empty CPU topology".into()));
        }
        if cfg!(feature = "tee") {
            return Err(ControlFailure::Unsupported(
                "execution controller profile".into(),
            ));
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.execution.profile.is_none() {
            return Err(ControlFailure::Unsupported(
                "execution clock/PIT profile not admitted".into(),
            ));
        }
        let mut pending = false;
        match self.core.mmio_device_manager.preflight_quiesce() {
            Ok(()) => {}
            Err(error) if matches!(error.fault, ManagerFault::LockBusy) => pending = true,
            Err(error) => return Err(ControlFailure::Unsupported(error.to_string())),
        }
        if self.memory_domain.tracking_mode() != Some(arch::guest_memory::TrackingMode::Capture) {
            return Err(ControlFailure::Unsupported(
                "runtime memory was excluded at construction".into(),
            ));
        }
        match self.execution_controller.try_lock() {
            Ok(controller) => {
                if !controller.execution_state_supported() {
                    return Err(ControlFailure::Unsupported(
                        "execution controller profile".into(),
                    ));
                }
            }
            Err(TryLockError::WouldBlock) => pending = true,
            Err(TryLockError::Poisoned(_)) => {
                return Err(ControlFailure::Unsupported(
                    "interrupt controller lock poisoned".into(),
                ));
            }
        }
        Ok(if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        })
    }

    fn begin_pause_parking(
        &mut self,
        active: &mut ActiveControl,
        events: &mut polly::event_manager::EventManager,
    ) -> Result<(), ControlFailure> {
        active.begin_ingress(events)?;
        self.control.cpus.begin(
            active.request.id,
            active.barrier,
            CpuCommandKind::Park,
            &self.core.vcpus_handles,
        )
    }

    fn accept_control(
        &mut self,
        request: ControlRequest,
        events: &mut polly::event_manager::EventManager,
    ) -> Result<(), ControlFailure> {
        if matches!(&request.kind, RequestKind::Live(_)) {
            let ControlRequest {
                id,
                operation,
                deadline,
                kind,
                reply,
            } = request;
            if let RequestKind::Live(live) = kind {
                self.accept_live(live, id, operation, deadline, reply);
            }
            return Ok(());
        }
        if let RequestKind::ResumeRestored(token, _) = &request.kind {
            self.control.validate_restore_token(token)?;
            if !matches!(self.control.state, ControlState::RestorePrepared { key } if key == token.key)
            {
                return Err(ControlFailure::InvalidToken);
            }
        }
        if matches!(request.kind, RequestKind::Status) {
            let _ = request
                .reply
                .try_send(Ok(ControlReply::State(self.control.state.clone())));
            return Ok(());
        }
        if !request.kind.is_restore_cleanup() && Instant::now() >= request.deadline {
            return Err(ControlFailure::Deadline);
        }
        #[cfg(all(
            feature = "native-device-probe",
            feature = "blk",
            feature = "net",
            target_os = "linux",
            target_arch = "x86_64",
            not(any(feature = "tee", feature = "aws-nitro"))
        ))]
        if self
            .control
            .live
            .irq_probe
            .as_ref()
            .is_some_and(|probe| probe.pending())
            && !request.kind.is_stop()
        {
            return Err(ControlFailure::Busy);
        }
        if request.kind.is_stop() {
            // Failed-owner cleanup cannot be blocked by caller operation-ID exhaustion.
            if !request.kind.is_restore_cleanup() {
                self.control.reserve(request.operation)?;
            }
            if request.kind.is_restore_cleanup()
                && self
                    .control
                    .active
                    .as_ref()
                    .is_some_and(|active| active.request.kind.is_restore_cleanup())
            {
                return Err(ControlFailure::Busy);
            }
            let key = if request.kind.is_restore_cleanup() {
                self.control.restore_cleanup_key(request.id)
            } else {
                BarrierKey {
                    operation: request.operation,
                    generation: BarrierGeneration(self.control.generation),
                }
            };
            self.fail_generation(GenerationFailure::Stopped);
            if let Some(previous) = self.control.active.take() {
                let _ = previous
                    .request
                    .reply
                    .try_send(Err(ControlFailure::FailedFenced));
            }
            let barrier = BarrierRequest {
                key,
                deadline: request.deadline,
            };
            self.control.state = ControlState::Stopping;
            self.control.active = Some(ActiveControl {
                request,
                barrier,
                original: barrier.key,
                owner: PauseOwner::User,
                phase: Phase::Stop,
                failed: false,
                devices_begun: false,
                routes_begun: false,
                maintenance_closed: false,
                cpu_parked_at: None,
            });
            let active = self
                .control
                .active
                .as_ref()
                .ok_or(ControlFailure::FailedFenced)?;
            // Even rejection cannot release the remaining accepted stop commands.
            let _ = self.control.cpus.begin(
                active.request.id,
                barrier,
                CpuCommandKind::Stop,
                &self.core.vcpus_handles,
            );
            return Ok(());
        }
        match &request.kind {
            RequestKind::PrepareGeneration {
                authority,
                mode,
                deadline,
            } => {
                if matches!(authority, GenerationAuthority::RestoreToken(_))
                    && !matches!(mode, GenerationMode::Fresh)
                {
                    return Err(ControlFailure::InvalidToken);
                }
                let key = self.generation_authority(authority)?;
                self.control.reserve(request.operation)?;
                let ticket = self.prepare_generation_at(key, *mode, *deadline)?;
                let _ = request.reply.try_send(Ok(ControlReply::Generation(ticket)));
                Ok(())
            }
            RequestKind::GenerationSnapshot => {
                let snapshot = self
                    .generation_binding
                    .as_ref()
                    .ok_or_else(|| ControlFailure::Unsupported("generation device absent".into()))?
                    .with(|device| Ok(device.snapshot()))
                    .map_err(ControlFailure::Participant)?;
                let _ = request
                    .reply
                    .try_send(Ok(ControlReply::GenerationSnapshot(snapshot)));
                Ok(())
            }
            RequestKind::Pause(owner) => {
                if self.control.state != ControlState::Running {
                    return Err(ControlFailure::Busy);
                }
                let admission = self.pause_admission()?;
                if Instant::now() >= request.deadline {
                    return Err(ControlFailure::Deadline);
                }
                self.control.reserve(request.operation)?;
                let barrier = BarrierRequest {
                    key: self.control.next_key(request.operation)?,
                    deadline: request.deadline,
                };
                let owner = *owner;
                self.control.state = ControlState::Pausing {
                    key: barrier.key,
                    failed: false,
                };
                let mut active = ActiveControl {
                    request,
                    barrier,
                    original: barrier.key,
                    owner,
                    phase: Phase::Admission,
                    failed: false,
                    devices_begun: false,
                    routes_begun: false,
                    maintenance_closed: false,
                    cpu_parked_at: None,
                };
                if admission.is_pending() {
                    self.control.active = Some(active);
                    return Ok(());
                }
                let result = self.begin_pause_parking(&mut active, events);
                self.control.active = Some(active);
                if let Err(error) = result {
                    self.fail_control(error);
                }
                Ok(())
            }
            RequestKind::Resume(token) | RequestKind::ResumeGeneration(token, _) => {
                if self.control.restore_key.is_some() && !self.control.live.activation_released {
                    return Err(ControlFailure::InvalidToken);
                }
                self.control.validate_memory_resume(
                    token,
                    self.memory.has_attempt() || self.control.live.unresolved(),
                )?;
                self.control.reserve(request.operation)?;
                let original = self
                    .control
                    .active
                    .as_ref()
                    .ok_or(ControlFailure::InvalidToken)?
                    .original;
                let ticket = if let RequestKind::ResumeGeneration(_, ticket) = &request.kind {
                    self.validate_generation_ticket(ticket)?;
                    Some(ticket.clone())
                } else if self.generation_binding.is_some() {
                    Some(self.prepare_generation_at(
                        original,
                        GenerationMode::ClockOnly,
                        request.deadline,
                    )?)
                } else {
                    None
                };
                self.control.release_generation = ticket;
                let mut active = self
                    .control
                    .active
                    .take()
                    .ok_or(ControlFailure::InvalidToken)?;
                active.barrier = BarrierRequest {
                    key: BarrierKey {
                        operation: request.operation,
                        generation: active.original.generation,
                    },
                    deadline: request.deadline,
                };
                active.request = request;
                active.phase = Phase::PrepareTime;
                active.failed = false;
                self.control.state = ControlState::Resuming {
                    key: active.barrier.key,
                };
                self.control.active = Some(active);
                Ok(())
            }
            #[cfg(native_device_driver)]
            RequestKind::ReleaseRestore | RequestKind::ReleaseRestoreGeneration(_) => {
                self.begin_restore_release(request)
            }
            RequestKind::ResumeRestored(_, _) => self.begin_restore_release(request),
            RequestKind::CancelPause(original) => {
                if !matches!(self.control.state, ControlState::Pausing { key, .. } if key.operation == *original)
                {
                    return Err(ControlFailure::InvalidOperation);
                }
                self.control.reserve(request.operation)?;
                if self
                    .control
                    .active
                    .as_ref()
                    .is_some_and(|active| active.phase == Phase::Admission)
                    && self
                        .control
                        .retire_admission(ControlFailure::Participant(
                            "pause explicitly cancelled before admission".into(),
                        ))
                        .is_ok()
                {
                    let _ = request.reply.try_send(Ok(ControlReply::Complete));
                    return Ok(());
                }
                let mut active = self
                    .control
                    .active
                    .take()
                    .ok_or(ControlFailure::InvalidOperation)?;
                let _ = active
                    .request
                    .reply
                    .try_send(Err(ControlFailure::Participant(
                        "pause explicitly cancelled".into(),
                    )));
                active.barrier = BarrierRequest {
                    key: BarrierKey {
                        operation: request.operation,
                        generation: active.original.generation,
                    },
                    deadline: request.deadline,
                };
                active.request = request;
                let capture_owned = self.control.cpus.capture_owned(active.original);
                active.phase = if capture_owned {
                    Phase::CancelCapture
                } else {
                    Phase::CancelPark
                };
                active.failed = false;
                self.control.state = ControlState::RollingBack {
                    key: active.barrier.key,
                };
                let reconcile = BarrierRequest {
                    key: active.original,
                    deadline: active.barrier.deadline,
                };
                let id = active.request.id;
                self.control.active = Some(active);
                if capture_owned {
                    return Ok(());
                }
                if let Err(error) = self.control.cpus.begin(
                    id,
                    reconcile,
                    CpuCommandKind::Park,
                    &self.core.vcpus_handles,
                ) {
                    self.fail_control(error);
                }
                Ok(())
            }
            #[cfg(any(test, not(any(feature = "tee", feature = "aws-nitro"))))]
            RequestKind::CleanupRestore => Err(ControlFailure::InvalidOperation),
            RequestKind::Status | RequestKind::Stop | RequestKind::Live(_) => {
                Err(ControlFailure::InvalidOperation)
            }
        }
    }

    fn begin_restore_release(&mut self, request: ControlRequest) -> Result<(), ControlFailure> {
        let original = self
            .control
            .restore_release_key(self.memory.has_attempt() || self.control.live.unresolved())?;
        if self.execution.failed_install || self.control.cpus.release_may_have_run() {
            return Err(ControlFailure::FailedFenced);
        }
        let ticket = match &request.kind {
            RequestKind::ResumeRestored(_, ticket) => Some(ticket),
            #[cfg(native_device_driver)]
            RequestKind::ReleaseRestoreGeneration(ticket) => Some(ticket),
            #[cfg(native_device_driver)]
            RequestKind::ReleaseRestore => None,
            _ => return Err(ControlFailure::InvalidOperation),
        };
        if self.generation_binding.is_some() != ticket.is_some() {
            return Err(ControlFailure::InvalidToken);
        }
        if let Some(ticket) = ticket {
            self.validate_generation_ticket(ticket)?;
            if ticket.stopped != original || ticket.attempt.request().flags != 1 {
                return Err(ControlFailure::InvalidToken);
            }
        }
        self.control.reserve(request.operation)?;
        self.control.release_generation = ticket.cloned();
        let barrier = BarrierRequest {
            key: BarrierKey {
                operation: request.operation,
                generation: original.generation,
            },
            deadline: request.deadline,
        };
        self.control.state = ControlState::Resuming { key: barrier.key };
        self.control.active = Some(ActiveControl {
            request,
            barrier,
            original,
            owner: PauseOwner::Capture,
            phase: Phase::PrepareTime,
            failed: false,
            devices_begun: true,
            routes_begun: true,
            maintenance_closed: false,
            cpu_parked_at: None,
        });
        Ok(())
    }

    fn fail_control(&mut self, error: ControlFailure) {
        let error = match self.control.retire_admission(error) {
            Ok(()) => return,
            Err(error) => error,
        };
        if let Some(active) = &mut self.control.active {
            active.failed = true;
            self.control.state = match active.phase {
                Phase::Park
                | Phase::Devices
                | Phase::Maintenance
                | Phase::Routes
                | Phase::MemoryDrain
                | Phase::Cut => ControlState::Pausing {
                    key: active.original,
                    failed: true,
                },
                Phase::Stop => ControlState::Stopping,
                _ => ControlState::FailedFenced,
            };
            if self.control.state == ControlState::FailedFenced {
                self.execution.failed_install = true;
            }
            let _ = active.request.reply.try_send(Err(error));
        }
        if self.control.state == ControlState::FailedFenced {
            self.fail_generation(GenerationFailure::Release);
        }
    }

    pub(crate) fn poll_control(&mut self, events: &mut polly::event_manager::EventManager) {
        let Some(mut active) = self.control.active.take() else {
            return;
        };
        let result = self.advance_control(&mut active, events);
        self.control.active = Some(active);
        match result {
            Err(error) => {
                self.fail_control(error);
                if self.control.state == ControlState::FailedFenced {
                    if let Some(active) = &self.control.active
                        && let Err(error) = events.fail_closed(active.barrier)
                    {
                        log::error!("failed native control safety fence: {error:?}");
                    }
                    #[cfg(target_os = "macos")]
                    if let Some(remapper) = self.core.vm.host_memory_remapper() {
                        remapper.close_admission();
                    }
                }
            }
            Ok(false) => {}
            Ok(true) => {
                if matches!(
                    self.control.state,
                    ControlState::Running | ControlState::Stopped
                ) {
                    self.control.active = None;
                }
            }
        }
    }

    fn advance_control(
        &mut self,
        active: &mut ActiveControl,
        events: &mut polly::event_manager::EventManager,
    ) -> Result<bool, ControlFailure> {
        if active.failed && active.phase != Phase::Stop {
            let _ = self.control.cpus.poll(&mut self.core.vcpus_handles);
            if active.devices_begun {
                let _ = self
                    .core
                    .mmio_device_manager
                    .quiescence
                    .poll_quiesce(active.original);
            }
            if active.routes_begun {
                let _ = self
                    .core
                    .mmio_device_manager
                    .poll_irq_routes(active.original);
            }
            return Ok(false);
        }
        if matches!(self.control.state, ControlState::Paused(_)) {
            return Ok(false);
        }
        if Instant::now() >= active.barrier.deadline && active.phase != Phase::Stop {
            return Err(ControlFailure::Deadline);
        }
        match active.phase {
            Phase::Admission => {
                if self.pause_admission()?.is_pending() {
                    return Ok(false);
                }
                if Instant::now() >= active.barrier.deadline {
                    return Err(ControlFailure::Deadline);
                }
                self.begin_pause_parking(active, events)?;
            }
            Phase::Park | Phase::CancelPark => {
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result?,
                }
                if active.cpu_parked_at.is_none() {
                    active.cpu_parked_at = Some(cpu_clock());
                }
                if active.phase == Phase::CancelPark {
                    active.phase = Phase::CancelDevices;
                } else {
                    #[cfg(all(feature = "native-device-probe", not(feature = "tee")))]
                    {
                        if !self.balloon_bindings.is_empty()
                            && (!self.control.cpus.parked(active.barrier.key)
                                || self.core.vcpus_handles.is_empty())
                        {
                            return Err(ControlFailure::Participant(
                                "report witness requires reconciled all-CPU Park".into(),
                            ));
                        }
                        for binding in &self.balloon_bindings {
                            binding
                                .report_parked(active.barrier.key, self.core.vcpus_handles.len())
                                .map_err(ControlFailure::Participant)?;
                        }
                    }
                    let result = self
                        .core
                        .mmio_device_manager
                        .quiescence
                        .begin_quiesce(active.barrier);
                    active.devices_begun = self
                        .core
                        .mmio_device_manager
                        .quiescence
                        .request()
                        .is_some_and(|request| request.key == active.original);
                    match result.map_err(|error| ControlFailure::Participant(error.to_string()))? {
                        Poll::Pending => return Ok(false),
                        Poll::Ready(()) => active.phase = Phase::Devices,
                    }
                }
            }
            Phase::Devices => {
                match self
                    .core
                    .mmio_device_manager
                    .quiescence
                    .poll_quiesce(active.original)
                {
                    Ok(Poll::Pending) => return Ok(false),
                    Ok(Poll::Ready(())) => {}
                    Err(error) => return Err(ControlFailure::Participant(error.to_string())),
                }
                active.phase = Phase::Maintenance;
                #[cfg(target_os = "macos")]
                if let Some(remapper) = self.core.vm.host_memory_remapper() {
                    remapper.close_admission();
                }
                active.maintenance_closed = true;
            }
            Phase::Maintenance => {
                #[cfg(target_os = "macos")]
                if let Some(remapper) = self.core.vm.host_memory_remapper() {
                    if !remapper
                        .poll_quiesced()
                        .map_err(|error| ControlFailure::Participant(error.to_string()))?
                    {
                        return Ok(false);
                    }
                }
                events
                    .park_callbacks(active.original)
                    .map_err(|error| ControlFailure::Participant(format!("{error:?}")))?;
                active.phase = Phase::Routes;
                #[cfg(target_os = "linux")]
                let result = self
                    .core
                    .mmio_device_manager
                    .begin_irq_fence(self.core.vm.fd_owner(), active.barrier);
                #[cfg(target_os = "macos")]
                let result = self
                    .core
                    .mmio_device_manager
                    .begin_irq_fence(active.barrier);
                active.routes_begun =
                    self.core.mmio_device_manager.irq_barrier_key() == Some(active.original);
                result.map_err(|error| ControlFailure::Participant(error.to_string()))?;
            }
            Phase::Routes => {
                match self
                    .core
                    .mmio_device_manager
                    .poll_irq_routes(active.original)
                    .map_err(|error| ControlFailure::Participant(error.to_string()))?
                {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(()) => {}
                }
                if Instant::now() >= active.barrier.deadline {
                    return Err(ControlFailure::Deadline);
                }
                self.memory
                    .begin_close(active.original)
                    .map_err(|error| ControlFailure::Participant(error.to_string()))?;
                active.phase = Phase::MemoryDrain;
            }
            Phase::MemoryDrain => {
                match self.memory.poll_drained() {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => {
                        result.map_err(|error| ControlFailure::Participant(error.to_string()))?
                    }
                }
                self.begin_execution_cut(active.request.id, active.barrier)
                    .map_err(ControlFailure::Participant)?;
                active.phase = Phase::Cut;
            }
            Phase::Cut => {
                match self.poll_execution_cut() {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result.map_err(ControlFailure::Participant)?,
                }
                let token = self.control.token(active.original, active.owner);
                if !self.finish_memory_cut(active.original)? {
                    return Ok(false);
                }
                self.memory
                    .bind_pause(active.original, &token)
                    .map_err(|error| ControlFailure::Participant(error.to_string()))?;
                self.control.state = ControlState::Paused(token.clone());
                let _ = active
                    .request
                    .reply
                    .try_send(Ok(ControlReply::Paused(token)));
                return Ok(true);
            }
            Phase::CancelCapture => {
                match self.poll_execution_cut_for_rollback(active.original, active.barrier) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result.map_err(ControlFailure::Participant)?,
                }
                // Capture owners were already parked. Retain every actual
                // captured payload before any later command retires that batch.
                active.phase = Phase::PrepareTime;
            }
            Phase::CancelDevices => {
                if active.devices_begun {
                    let _ = self
                        .core
                        .mmio_device_manager
                        .quiescence
                        .poll_quiesce(active.original);
                    if !self
                        .core
                        .mmio_device_manager
                        .quiescence
                        .quiescence_settled(active.original)
                        .map_err(|error| ControlFailure::Participant(error.to_string()))?
                    {
                        return Ok(false);
                    }
                }
                if active.routes_begun {
                    let _ = self
                        .core
                        .mmio_device_manager
                        .poll_irq_routes(active.original);
                    #[cfg(target_os = "linux")]
                    if self.core.mmio_device_manager.irq_routes().is_none() {
                        return Ok(false);
                    }
                }
                active.phase = Phase::PrepareTime;
            }
            Phase::RecoverCut => {
                match self.poll_execution_cut() {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result.map_err(ControlFailure::Participant)?,
                }
                active.phase = Phase::PrepareTime;
            }
            Phase::PrepareTime => {
                if self.memory_domain.tracking_mode()
                    == Some(arch::guest_memory::TrackingMode::Capture)
                    && self.memory.has_closing()
                {
                    match self.memory.poll_drained() {
                        Poll::Pending => return Ok(false),
                        Poll::Ready(result) => result
                            .map_err(|error| ControlFailure::Participant(error.to_string()))?,
                    }
                }
                if self.memory_domain.tracking_mode()
                    == Some(arch::guest_memory::TrackingMode::Capture)
                    && (!self.execution.has_cut_work() || self.execution.retained.is_some())
                    && !self.reopen_memory_for_resume(active.original)?
                {
                    return Ok(false);
                }
                if self.execution.has_cut_work() {
                    if self.execution.retained.is_none() {
                        self.begin_execution_cut(
                            active.request.id,
                            BarrierRequest {
                                key: active.original,
                                deadline: active.barrier.deadline,
                            },
                        )
                        .map_err(ControlFailure::Participant)?;
                        active.phase = Phase::RecoverCut;
                    } else {
                        self.begin_execution_refence(active.request.id, active.barrier)
                            .map_err(ControlFailure::Participant)?;
                        active.phase = Phase::CpuRefence;
                    }
                } else {
                    let paused_ticks = cpu_clock()
                        .checked_sub(active.cpu_parked_at.unwrap_or_else(cpu_clock))
                        .ok_or(ControlFailure::Exhausted)?;
                    self.control.cpus.begin(
                        active.request.id,
                        active.barrier,
                        CpuCommandKind::PrepareResume { paused_ticks },
                        &self.core.vcpus_handles,
                    )?;
                    active.phase = Phase::Prepared;
                }
            }
            Phase::CpuRefence => {
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result?,
                }
                self.begin_execution_time(active.request.id, active.barrier)
                    .map_err(ControlFailure::Participant)?;
                active.phase = Phase::CpuPrepare;
            }
            Phase::CpuPrepare => {
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result?,
                }
                self.control.cpus.begin(
                    active.request.id,
                    active.barrier,
                    CpuCommandKind::PrepareResume { paused_ticks: 0 },
                    &self.core.vcpus_handles,
                )?;
                active.phase = Phase::Prepared;
            }
            Phase::Prepared => {
                match self.core.mmio_device_manager.quiescence.preflight_legacy() {
                    Ok(()) => {}
                    Err(error)
                        if matches!(
                            error.fault,
                            crate::vmm::device_manager::quiescence::ManagerFault::LockBusy
                        ) =>
                    {
                        return Ok(false);
                    }
                    Err(error) => return Err(ControlFailure::Participant(error.to_string())),
                }
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result?,
                }
                if active.routes_begun {
                    #[cfg(target_os = "linux")]
                    let result = self.core.mmio_device_manager.begin_irq_rearm(
                        self.core.vm.fd_owner(),
                        active.original,
                        active.barrier,
                    );
                    #[cfg(target_os = "macos")]
                    let result = self
                        .core
                        .mmio_device_manager
                        .begin_irq_rearm(active.original, active.barrier);
                    result.map_err(|error| ControlFailure::Participant(error.to_string()))?;
                    active.phase = Phase::Rearm;
                } else {
                    active.phase = Phase::ResumeDevices;
                }
            }
            Phase::Rearm => {
                match self
                    .core
                    .mmio_device_manager
                    .poll_irq_routes(active.barrier.key)
                    .map_err(|error| ControlFailure::Participant(error.to_string()))?
                {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(()) => active.phase = Phase::ResumeDevices,
                }
            }
            Phase::ResumeDevices => {
                self.memory.retire_native();
                if active.devices_begun {
                    match self
                        .core
                        .mmio_device_manager
                        .quiescence
                        .begin_resume(active.original, active.barrier)
                        .map_err(|error| ControlFailure::Participant(error.to_string()))?
                    {
                        Poll::Pending => return Ok(false),
                        Poll::Ready(()) => {}
                    }
                }
                active.phase = Phase::Prepare;
            }
            Phase::Prepare => {
                if active.devices_begun {
                    match self
                        .core
                        .mmio_device_manager
                        .quiescence
                        .poll_resume(active.barrier.key)
                        .map_err(|error| ControlFailure::Participant(error.to_string()))?
                    {
                        Poll::Pending => return Ok(false),
                        Poll::Ready(()) => {}
                    }
                }
                self.notify_generation_before_release()?;
                #[cfg(target_os = "macos")]
                if active.maintenance_closed {
                    if let Some(remapper) = self.core.vm.host_memory_remapper() {
                        remapper.reopen_admission();
                    }
                }
                events
                    .reopen_ingress(active.original, active.barrier)
                    .map_err(|error| ControlFailure::Participant(format!("{error:?}")))?;
                self.control.cpus.begin(
                    active.request.id,
                    active.barrier,
                    CpuCommandKind::Release,
                    &self.core.vcpus_handles,
                )?;
                active.phase = Phase::Release;
            }
            Phase::Release => {
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => result?,
                }
                self.finish_execution_release();
                self.control.state = ControlState::Running;
                let _ = active.request.reply.try_send(Ok(ControlReply::Complete));
                return Ok(true);
            }
            Phase::Stop => {
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(ControlFailure::Deadline)) => {
                        let _ = active.request.reply.try_send(Err(ControlFailure::Deadline));
                        return Ok(false);
                    }
                    Poll::Ready(result) => result?,
                }
                let stopped = if active.request.kind.is_restore_cleanup() {
                    self.core
                        .mmio_device_manager
                        .quiescence
                        .poll_cleanup(active.barrier)
                } else {
                    self.core
                        .mmio_device_manager
                        .quiescence
                        .poll_stop(active.barrier)
                };
                match stopped.map_err(|error| ControlFailure::Participant(error.to_string()))? {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(()) => {}
                }
                // IRQ workers retain their own VM fd and route owners. Reclaim
                // them before allowing the outer VM resources to be dropped.
                if !self.core.mmio_device_manager.poll_irq_cleanup() {
                    return Ok(false);
                }
                if active.request.kind.is_restore_cleanup() {
                    self.control.state = ControlState::Stopped;
                    let _ = active.request.reply.try_send(Ok(ControlReply::Complete));
                    return Ok(true);
                }
                self.stop(i32::from(crate::vmm::FC_EXIT_CODE_OK));
            }
        }
        Ok(false)
    }
}

fn cpu_clock() -> u64 {
    #[cfg(target_os = "macos")]
    {
        unsafe { hvf::mach_absolute_time() }
    }
    #[cfg(not(target_os = "macos"))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use crate::vmm::control::{
        ControlOwner, ControlState, CpuAck, CpuAckKind, CpuBatch, CpuCommand, CpuCommandKind,
        CpuController, CpuSlot, PauseOwner, RequestId,
    };
    use polly::event_manager::{BarrierGeneration, BarrierKey, BarrierRequest, OperationId};
    use std::time::{Duration, Instant};

    fn key() -> BarrierKey {
        BarrierKey {
            operation: OperationId(1),
            generation: BarrierGeneration(1),
        }
    }

    #[test]
    fn retained_cleanup_identity_does_not_allocate_public_operation_or_generation() {
        let mut owner = ControlOwner::new(BarrierGeneration(u64::MAX)).unwrap();
        owner.last_operation = u64::MAX;
        let cleanup = owner.restore_cleanup_key(RequestId(7));
        assert_eq!(cleanup.operation, OperationId(7));
        assert_eq!(cleanup.generation, BarrierGeneration(0));
        assert_ne!(
            cleanup,
            BarrierKey {
                operation: OperationId(0),
                generation: BarrierGeneration(u64::MAX)
            }
        );
        assert_eq!(owner.generation, u64::MAX);
        assert_eq!(owner.last_operation, u64::MAX);
        assert_ne!(owner.restore_cleanup_key(RequestId(8)), cleanup);
    }

    #[test]
    fn generation_restore_authority_requires_exact_cut_and_resolved_memory() {
        use crate::vmm::control::{ControlFailure, GenerationAuthority};
        let mut owner = ControlOwner::new(BarrierGeneration(1)).unwrap();
        let authority = GenerationAuthority::Restore(key());
        assert_eq!(
            owner.generation_authority(&authority, false),
            Err(ControlFailure::InvalidToken)
        );
        owner.state = ControlState::RestorePrepared { key: key() };
        assert_eq!(owner.generation_authority(&authority, false), Ok(key()));
        assert_eq!(
            owner.generation_authority(&authority, true),
            Err(ControlFailure::Busy)
        );
        for foreign in [
            BarrierKey {
                operation: OperationId(99),
                ..key()
            },
            BarrierKey {
                generation: BarrierGeneration(99),
                ..key()
            },
        ] {
            assert_eq!(
                owner.generation_authority(&GenerationAuthority::Restore(foreign), false),
                Err(ControlFailure::InvalidToken)
            );
        }
        owner.state = ControlState::Running;
        assert_eq!(
            owner.generation_authority(&authority, false),
            Err(ControlFailure::InvalidToken)
        );
    }

    #[test]
    fn generation_pause_authority_is_run_owner_cut_and_memory_bound() {
        use crate::vmm::control::{
            ActiveControl, ControlFailure, ControlRequest, GenerationAuthority, Phase, RequestKind,
        };
        let mut owner = ControlOwner::new(BarrierGeneration(1)).unwrap();
        let foreign = ControlOwner::new(BarrierGeneration(1)).unwrap();
        let token = owner.token(key(), PauseOwner::User);
        let barrier = BarrierRequest {
            key: key(),
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let (reply, _waiting) = crossbeam_channel::bounded(1);
        owner.active = Some(ActiveControl {
            request: ControlRequest {
                id: RequestId(1),
                operation: key().operation,
                deadline: barrier.deadline,
                kind: RequestKind::Pause(PauseOwner::User),
                reply,
            },
            barrier,
            original: key(),
            owner: PauseOwner::User,
            phase: Phase::Cut,
            failed: false,
            devices_begun: true,
            routes_begun: true,
            maintenance_closed: false,
            cpu_parked_at: None,
        });
        owner.state = ControlState::Paused(token.clone());
        let authority = GenerationAuthority::Pause(token);
        assert_eq!(owner.generation_authority(&authority, false), Ok(key()));
        assert_eq!(
            owner.generation_authority(&authority, true),
            Err(ControlFailure::Busy)
        );
        for token in [
            foreign.token(key(), PauseOwner::User),
            owner.token(key(), PauseOwner::Capture),
            owner.token(
                BarrierKey {
                    generation: BarrierGeneration(9),
                    ..key()
                },
                PauseOwner::User,
            ),
        ] {
            assert_eq!(
                owner.generation_authority(&GenerationAuthority::Pause(token), false),
                Err(ControlFailure::InvalidToken)
            );
        }
        owner.state = ControlState::Running;
        assert_eq!(
            owner.generation_authority(&authority, false),
            Err(ControlFailure::InvalidToken)
        );
    }

    #[test]
    fn pause_admission_retirement_preserves_operation_and_fence_accounting() {
        use crate::vmm::control::{
            ActiveControl, ControlFailure, ControlRequest, Phase, RequestKind,
        };
        for phase in [Phase::Admission, Phase::Park] {
            for failure in [
                ControlFailure::Deadline,
                ControlFailure::Participant("explicit cancellation".into()),
                ControlFailure::Unsupported("real unsupported provider".into()),
            ] {
                let mut owner = ControlOwner::new(BarrierGeneration(1)).unwrap();
                let operation = OperationId(2);
                owner.reserve(operation).unwrap();
                let barrier = BarrierRequest {
                    key: owner.next_key(operation).unwrap(),
                    deadline: Instant::now() + Duration::from_secs(1),
                };
                let (reply, waiting) = crossbeam_channel::bounded(1);
                owner.state = ControlState::Pausing {
                    key: barrier.key,
                    failed: false,
                };
                owner.active = Some(ActiveControl {
                    request: ControlRequest {
                        id: RequestId(1),
                        operation,
                        deadline: barrier.deadline,
                        kind: RequestKind::Pause(PauseOwner::User),
                        reply,
                    },
                    barrier,
                    original: barrier.key,
                    owner: PauseOwner::User,
                    phase,
                    failed: false,
                    devices_begun: false,
                    routes_begun: false,
                    maintenance_closed: false,
                    cpu_parked_at: None,
                });
                let retired = owner.retire_admission(failure.clone()).is_ok();
                assert_eq!(retired, phase == Phase::Admission);
                assert!(owner.cpus.batches.is_empty());
                assert_eq!(
                    owner.reserve(operation),
                    Err(ControlFailure::InvalidOperation)
                );
                if retired {
                    assert!(owner.active.is_none());
                    assert_eq!(owner.state, ControlState::Running);
                    assert!(matches!(waiting.try_recv(), Ok(Err(error)) if error == failure));
                    assert!(owner.retire_admission(ControlFailure::Deadline).is_err());
                    assert!(waiting.try_recv().is_err());
                    owner.reserve(OperationId(3)).unwrap();
                } else {
                    let active = owner.active.as_ref().unwrap();
                    assert_eq!(active.original, barrier.key);
                    assert_eq!(active.barrier, barrier);
                    assert_eq!(active.phase, Phase::Park);
                    assert!(matches!(owner.state, ControlState::Pausing { .. }));
                    assert!(waiting.try_recv().is_err());
                }
            }
        }
    }

    #[test]
    fn pause_admission_actual_fence_rejection_retires_only_unfenced_request() {
        use crate::vmm::control::{
            ActiveControl, ControlFailure, ControlRequest, Phase, RequestKind,
        };
        for already_fenced in [false, true] {
            let mut owner = ControlOwner::new(BarrierGeneration(1)).unwrap();
            let operation = OperationId(2);
            owner.reserve(operation).unwrap();
            let barrier = BarrierRequest {
                key: owner.next_key(operation).unwrap(),
                deadline: Instant::now(),
            };
            let (reply, waiting) = crossbeam_channel::bounded(1);
            owner.state = ControlState::Pausing {
                key: barrier.key,
                failed: false,
            };
            owner.active = Some(ActiveControl {
                request: ControlRequest {
                    id: RequestId(1),
                    operation,
                    deadline: barrier.deadline,
                    kind: RequestKind::Pause(PauseOwner::User),
                    reply,
                },
                barrier,
                original: barrier.key,
                owner: PauseOwner::User,
                phase: Phase::Admission,
                failed: false,
                devices_begun: false,
                routes_begun: false,
                maintenance_closed: false,
                cpu_parked_at: None,
            });
            let mut events = polly::event_manager::EventManager::new().unwrap();
            if already_fenced {
                events
                    .begin_ingress_fence(BarrierRequest {
                        deadline: Instant::now() + Duration::from_secs(10),
                        ..barrier
                    })
                    .unwrap();
            }
            let failure = owner
                .active
                .as_mut()
                .unwrap()
                .begin_ingress(&mut events)
                .unwrap_err();
            assert!(owner.cpus.batches.is_empty());
            assert_eq!(events.dispatch_fence().is_some(), already_fenced);
            assert_eq!(
                owner.retire_admission(failure.clone()).is_ok(),
                !already_fenced
            );
            if already_fenced {
                assert!(matches!(failure, ControlFailure::Participant(_)));
                assert_eq!(owner.active.as_ref().unwrap().phase, Phase::Park);
                assert!(waiting.try_recv().is_err());
            } else {
                assert_eq!(failure, ControlFailure::Deadline);
                assert_eq!(owner.state, ControlState::Running);
                assert!(owner.active.is_none());
                assert!(matches!(
                    waiting.try_recv(),
                    Ok(Err(ControlFailure::Deadline))
                ));
                assert!(waiting.try_recv().is_err());
            }
        }
    }

    fn journal() -> CpuController {
        CpuController {
            count: 2,
            batches: vec![CpuBatch {
                command: CpuCommand {
                    request: RequestId(7),
                    barrier: BarrierRequest {
                        key: key(),
                        deadline: Instant::now() + Duration::from_secs(1),
                    },
                    kind: CpuCommandKind::Park,
                    execution: None,
                    native_effects: None,
                },
                slots: (0..2)
                    .map(|_| CpuSlot {
                        accepted: true,
                        acknowledgement: None,
                        execution: None,
                    })
                    .collect(),
            }],
            released_any: false,
        }
    }

    fn ack(cpu_id: u8) -> CpuAck {
        CpuAck {
            request: RequestId(7),
            key: key(),
            cpu_id,
            kind: CpuAckKind::Parked,
            result: Ok(()),
            execution: None,
        }
    }

    #[test]
    fn cpu_journal_requires_every_exact_ack() {
        let mut journal = journal();
        let mut wrong = ack(0);
        wrong.request = RequestId(8);
        journal.acknowledge(0, wrong);
        journal.acknowledge(1, ack(0));
        assert!(!journal.reconciled());
        let mut wrong_generation = ack(0);
        wrong_generation.key.generation = BarrierGeneration(2);
        journal.acknowledge(0, wrong_generation);
        let mut wrong_kind = ack(0);
        wrong_kind.kind = CpuAckKind::Released;
        journal.acknowledge(0, wrong_kind);
        journal.acknowledge(0, ack(0));
        journal.acknowledge(0, ack(0));
        assert!(!journal.reconciled());
        journal.acknowledge(1, ack(1));
        assert!(journal.reconciled());
    }

    #[test]
    fn control_client_drop_retains_accepted_request() {
        use crate::vmm::control::{ControlClient, ControlReply, ControlRequest, RequestKind};
        let (client, receiver) = ControlClient::channel().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let (reply, waiting_caller) = crossbeam_channel::bounded(1);
        client
            .tx
            .send(ControlRequest {
                id: RequestId(1),
                operation: OperationId(1),
                deadline,
                kind: RequestKind::Pause(PauseOwner::User),
                reply,
            })
            .unwrap();
        drop(waiting_caller);
        let request = receiver.try_recv().unwrap().unwrap();
        assert_eq!(request.operation, OperationId(1));
        assert_eq!(request.deadline, deadline);
        assert!(request.reply.try_send(Ok(ControlReply::Complete)).is_err());
    }

    #[test]
    fn control_tokens_are_run_bound_and_consumed() {
        let mut owner = ControlOwner::new(BarrierGeneration(0)).unwrap();
        let foreign = ControlOwner::new(BarrierGeneration(0)).unwrap();
        let token = owner.token(key(), PauseOwner::User);
        owner.state = ControlState::Paused(token.clone());
        assert!(owner.validate_token(&token));
        assert!(!owner.validate_token(&foreign.token(key(), PauseOwner::User)));
        assert!(!owner.validate_token(&owner.token(key(), PauseOwner::Capture)));
        assert!(!owner.validate_token(&owner.token(
            BarrierKey {
                generation: BarrierGeneration(2),
                ..key()
            },
            PauseOwner::User
        )));
        owner.state = ControlState::Running;
        assert!(!owner.validate_token(&token));
        owner.generation = u64::MAX;
        assert!(owner.next_key(OperationId(2)).is_err());
    }

    #[test]
    fn cpu_journal_reconciliation_keeps_late_original_ownership() {
        let mut journal = journal();
        let deadline = journal.batches[0].command.barrier.deadline;
        let original = journal.batches[0].command.clone();
        journal.batches.push(CpuBatch {
            command: CpuCommand {
                request: RequestId(8),
                ..original
            },
            slots: (0..2)
                .map(|_| CpuSlot {
                    accepted: true,
                    acknowledgement: None,
                    execution: None,
                })
                .collect(),
        });
        for cpu in 0..2 {
            journal.acknowledge(
                cpu,
                CpuAck {
                    request: RequestId(8),
                    ..ack(cpu as u8)
                },
            );
        }
        assert!(!journal.reconciled());
        assert_eq!(journal.batches[0].command.barrier.deadline, deadline);
        for cpu in 0..2 {
            journal.acknowledge(cpu, ack(cpu as u8));
        }
        assert!(journal.reconciled());
    }

    #[test]
    fn control_operation_ids_never_reuse_authority() {
        let mut owner = ControlOwner::new(BarrierGeneration(0)).unwrap();
        assert!(owner.reserve(OperationId(1)).is_ok());
        assert!(owner.reserve(OperationId(1)).is_err());
        assert!(owner.reserve(OperationId(0)).is_err());
        assert!(owner.reserve(OperationId(2)).is_ok());
    }
    #[test]
    fn cpu_journal_capture_requires_typed_payload_not_generic_success() {
        let mut controller = journal();
        controller.batches[0].command.kind = CpuCommandKind::CaptureExecution;
        let mut reply = ack(0);
        reply.kind = CpuAckKind::Captured;
        controller.acknowledge(0, reply);
        assert!(matches!(
            controller.batches[0].slots[0].acknowledgement,
            Some(Err(_))
        ));
        assert!(controller.captured().is_err());
        assert!(!controller.captured_at(key()));
        assert!(!controller.release_may_have_run());
    }

    #[test]
    fn control_restored_generation_advances_and_refuses_overflow() {
        let installed = BarrierGeneration(41);
        let mut owner = ControlOwner::new(installed).unwrap();
        owner.state = ControlState::RestorePrepared {
            key: BarrierKey {
                operation: OperationId(0),
                generation: installed,
            },
        };
        let next = owner.next_key(OperationId(1)).unwrap();
        assert_eq!(next.generation, BarrierGeneration(42));
        assert!(next.generation.0 > installed.0);
        assert_eq!(
            owner.next_key(OperationId(2)).unwrap().generation,
            BarrierGeneration(43)
        );
        let mut exhausted = ControlOwner::new(BarrierGeneration(u64::MAX)).unwrap();
        assert!(matches!(
            exhausted.next_key(OperationId(1)),
            Err(crate::vmm::control::ControlFailure::Exhausted)
        ));
    }

    #[test]
    fn cpu_capture_rollback_keeps_original_batch_and_bounds_only_late_ack_wait() {
        use crate::vmm::control::ControlFailure;
        let mut cpus = journal();
        cpus.batches[0].command.kind = CpuCommandKind::CaptureExecution;
        cpus.batches[0].command.barrier.deadline = Instant::now();
        let original = cpus.batches[0].command.clone();
        let rollback = BarrierRequest {
            key: BarrierKey {
                operation: OperationId(2),
                ..key()
            },
            deadline: Instant::now() + Duration::from_secs(10),
        };
        assert!(cpus.capture_owned(key()));
        assert!(
            cpus.poll_capture_for_rollback(&mut [], key(), rollback)
                .is_pending()
        );
        assert_eq!(cpus.batches.len(), 1);
        assert_eq!(cpus.batches[0].command.request, original.request);
        assert_eq!(cpus.batches[0].command.barrier, original.barrier);
        assert!(
            cpus.batches[0]
                .slots
                .iter()
                .all(|slot| slot.accepted && slot.acknowledgement.is_none())
        );
        let expired = BarrierRequest {
            deadline: Instant::now(),
            ..rollback
        };
        assert!(matches!(
            cpus.poll_capture_for_rollback(&mut [], key(), expired),
            std::task::Poll::Ready(Err(ControlFailure::Deadline))
        ));
        let foreign = BarrierRequest {
            key: BarrierKey {
                generation: BarrierGeneration(99),
                ..rollback.key
            },
            ..rollback
        };
        assert!(matches!(
            cpus.poll_capture_for_rollback(&mut [], key(), foreign),
            std::task::Poll::Ready(Err(ControlFailure::InvalidOperation))
        ));
        // A terminal owner-error acknowledgement is not the old deadline.
        let mut failed = ack(0);
        failed.kind = CpuAckKind::Captured;
        failed.result = Err("captured owner fault".into());
        cpus.acknowledge(0, failed);
        assert!(
            matches!(cpus.poll_capture_for_rollback(&mut [], key(), rollback),
            std::task::Poll::Ready(Err(ControlFailure::Participant(error)))
                if error == "captured owner fault")
        );
        assert!(!cpus.reconciled());
        assert_eq!(cpus.batches.len(), 1);
        assert_eq!(cpus.batches[0].command.request, original.request);
    }

    #[test]
    fn cpu_capture_rollback_partial_submission_keeps_accepted_original_owner() {
        use crate::vmm::control::ControlFailure;
        let mut cpus = journal();
        cpus.batches[0].command.kind = CpuCommandKind::CaptureExecution;
        cpus.batches[0].slots[1].accepted = false;
        let rollback = BarrierRequest {
            key: BarrierKey {
                operation: OperationId(2),
                ..key()
            },
            deadline: Instant::now() + Duration::from_secs(10),
        };
        assert!(cpus.capture_owned(key()));
        assert!(matches!(
            cpus.poll_capture_for_rollback(&mut [], key(), rollback),
            std::task::Poll::Ready(Err(ControlFailure::Participant(_)))
        ));
        assert!(cpus.batches[0].slots[0].accepted);
        assert!(cpus.batches[0].slots[0].acknowledgement.is_none());
        assert_eq!(
            cpus.batches[0].command.kind,
            CpuCommandKind::CaptureExecution
        );
        assert_eq!(cpus.batches[0].command.request, RequestId(7));
        assert!(!cpus.reconciled());
        assert!(!cpus.capture_owned(rollback.key));
    }
}
