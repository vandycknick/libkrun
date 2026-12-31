// Copyright 2019 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::cmp;
use std::collections::VecDeque;
use std::fmt::{self, Display};
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::mem::{MaybeUninit, size_of};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::ptr::copy_nonoverlapping;
use std::result;

use crate::virtio::queue::{Descriptor, DescriptorChain};
use vm_memory::{
    Address, ByteValued, GuestAddress, GuestMemoryError, Le16, Le32, Le64, VolatileMemoryError,
};

use crate::virtio::file_traits::{FileReadWriteAtVolatile, FileReadWriteVolatile};
use crate::virtio::{HostReadGuard, HostWriteGuard, ReadView, RuntimeGuestMemory, WriteView};

#[derive(Debug)]
pub enum Error {
    DescriptorChainOverflow,
    FindMemoryRegion,
    GuestMemoryError(GuestMemoryError),
    InvalidChain,
    IoError(io::Error),
    SplitOutOfBounds(usize),
    VolatileMemoryError(VolatileMemoryError),
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use self::Error::*;

        match self {
            DescriptorChainOverflow => write!(
                f,
                "the combined length of all the buffers in a `DescriptorChain` would overflow"
            ),
            FindMemoryRegion => write!(f, "no memory region for this address range"),
            GuestMemoryError(e) => write!(f, "descriptor guest memory error: {e}"),
            InvalidChain => write!(f, "invalid descriptor chain"),
            IoError(e) => write!(f, "descriptor I/O error: {e}"),
            SplitOutOfBounds(off) => write!(f, "`DescriptorChain` split is out of bounds: {off}"),
            VolatileMemoryError(e) => write!(f, "volatile memory error: {e}"),
        }
    }
}

pub type Result<T> = result::Result<T, Error>;

impl std::error::Error for Error {}

fn walk_descriptor_chain(
    memory: &RuntimeGuestMemory,
    mut current: DescriptorChain<'_>,
    mut visit: impl FnMut(u16, Descriptor) -> Result<()>,
) -> Result<()> {
    let mut writable = false;
    loop {
        if current.flags & !(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE) != 0 {
            return Err(Error::InvalidChain);
        }
        if current.is_write_only() {
            writable = true;
        } else if writable {
            return Err(Error::InvalidChain);
        }
        memory
            .validate_range(current.addr, current.len as usize)
            .map_err(Error::GuestMemoryError)?;
        visit(current.index, current.descriptor())?;
        if current.flags & VIRTQ_DESC_F_NEXT == 0 {
            return Ok(());
        }
        // has_next() hides TTL exhaustion; a raw NEXT is never a valid end.
        current = current.next_descriptor().ok_or(Error::InvalidChain)?;
    }
}

#[cfg(any(not(feature = "tee"), feature = "blk", test))]
pub(crate) struct DescriptorChainSnapshot {
    descriptors: Vec<Descriptor>,
    seen: Vec<u64>,
    limit: usize,
}

#[cfg(any(not(feature = "tee"), feature = "blk", test))]
pub(crate) struct ValidatedDescriptorChain<'a> {
    descriptors: &'a [Descriptor],
}

#[cfg(any(not(feature = "tee"), feature = "blk", test))]
impl DescriptorChainSnapshot {
    pub(crate) fn new(max_size: u16) -> Self {
        let limit = usize::from(max_size);
        Self {
            descriptors: Vec::with_capacity(limit),
            seen: vec![0; limit.div_ceil(u64::BITS as usize)],
            limit,
        }
    }

    pub(crate) fn read(
        &mut self,
        head: DescriptorChain<'_>,
    ) -> Result<ValidatedDescriptorChain<'_>> {
        self.descriptors.clear();
        self.seen.fill(0);
        walk_descriptor_chain(head.mem, head, |index, descriptor| {
            let index = usize::from(index);
            if index >= self.limit || self.descriptors.len() >= self.limit {
                return Err(Error::InvalidChain);
            }
            let bit = 1_u64 << (index % u64::BITS as usize);
            let word = self
                .seen
                .get_mut(index / u64::BITS as usize)
                .ok_or(Error::InvalidChain)?;
            if *word & bit != 0 {
                return Err(Error::InvalidChain);
            }
            *word |= bit;
            self.descriptors.push(descriptor);
            Ok(())
        })?;
        Ok(ValidatedDescriptorChain {
            descriptors: &self.descriptors,
        })
    }
}

#[cfg(any(not(feature = "tee"), feature = "blk", test))]
impl ValidatedDescriptorChain<'_> {
    pub(crate) fn descriptors(&self) -> &[Descriptor] {
        self.descriptors
    }
}

const VIEW_BATCH_SIZE: usize = 64;

trait DescriptorGuard: Sized + 'static {
    type View<'a>: Copy
    where
        Self: 'a;

    fn acquire(
        memory: &RuntimeGuestMemory,
        address: GuestAddress,
        length: usize,
    ) -> std::result::Result<Option<Self>, GuestMemoryError>;
    fn len(&self) -> usize;
    fn view(
        &self,
        offset: usize,
        length: usize,
    ) -> std::result::Result<Self::View<'_>, GuestMemoryError>;
    fn split_at(self, offset: usize) -> std::result::Result<(Self, Self), GuestMemoryError>;
}

impl DescriptorGuard for HostReadGuard {
    type View<'a> = ReadView<'a>;

    fn acquire(
        memory: &RuntimeGuestMemory,
        address: GuestAddress,
        length: usize,
    ) -> std::result::Result<Option<Self>, GuestMemoryError> {
        memory.read_at_most(address, length)
    }

    fn len(&self) -> usize {
        self.len()
    }

    fn view(
        &self,
        offset: usize,
        length: usize,
    ) -> std::result::Result<ReadView<'_>, GuestMemoryError> {
        self.read_view(offset, length)
    }

    fn split_at(self, offset: usize) -> std::result::Result<(Self, Self), GuestMemoryError> {
        self.split_at(offset)
    }
}

impl DescriptorGuard for HostWriteGuard {
    type View<'a> = WriteView<'a>;

    fn acquire(
        memory: &RuntimeGuestMemory,
        address: GuestAddress,
        length: usize,
    ) -> std::result::Result<Option<Self>, GuestMemoryError> {
        memory.write_at_most(address, length)
    }

    fn len(&self) -> usize {
        self.len()
    }

    fn view(
        &self,
        offset: usize,
        length: usize,
    ) -> std::result::Result<WriteView<'_>, GuestMemoryError> {
        self.write_view(offset, length)
    }

    fn split_at(self, offset: usize) -> std::result::Result<(Self, Self), GuestMemoryError> {
        self.split_at(offset)
    }
}

struct DescriptorBuffer<G> {
    guard: G,
    offset: usize,
}

fn append_descriptor_buffers<G: DescriptorGuard>(
    memory: &RuntimeGuestMemory,
    descriptor: Descriptor,
    buffers: &mut VecDeque<DescriptorBuffer<G>>,
) -> Result<()> {
    let length = descriptor.len as usize;
    let mut completed = 0_usize;
    while completed < length {
        let address = GuestAddress(descriptor.addr)
            .checked_add(completed as u64)
            .ok_or(Error::InvalidChain)?;
        let guard = G::acquire(memory, address, length - completed)
            .map_err(Error::GuestMemoryError)?
            .ok_or(Error::InvalidChain)?;
        if guard.len() == 0 {
            return Err(Error::InvalidChain);
        }
        completed = completed
            .checked_add(guard.len())
            .ok_or(Error::DescriptorChainOverflow)?;
        buffers.push_back(DescriptorBuffer { guard, offset: 0 });
    }
    Ok(())
}

struct DescriptorChainConsumer<G> {
    buffers: VecDeque<DescriptorBuffer<G>>,
    bytes_consumed: usize,
}

impl<G: DescriptorGuard> DescriptorChainConsumer<G> {
    fn available_bytes(&self) -> usize {
        self.buffers
            .iter()
            .map(|buffer| buffer.guard.len() - buffer.offset)
            .sum()
    }

    fn bytes_consumed(&self) -> usize {
        self.bytes_consumed
    }

    /// Borrows at most one bounded batch, clipping the final view to `count`.
    /// Errors retain every guard and leave the cursor unchanged, even if I/O mutated a prefix.
    fn consume<F>(&mut self, count: usize, f: F) -> io::Result<usize>
    where
        F: for<'b> FnOnce(&[G::View<'b>]) -> io::Result<usize>,
    {
        let (bytes_consumed, supplied) = {
            let mut scratch = [const { MaybeUninit::<G::View<'_>>::uninit() }; VIEW_BATCH_SIZE];
            let mut supplied = 0;
            let mut initialized = 0;
            for buffer in self.buffers.iter().take(VIEW_BATCH_SIZE) {
                if supplied == count {
                    break;
                }
                let length = cmp::min(count - supplied, buffer.guard.len() - buffer.offset);
                let view = buffer
                    .guard
                    .view(buffer.offset, length)
                    .map_err(io::Error::other)?;
                scratch[initialized].write(view);
                initialized += 1;
                supplied += length;
            }
            if initialized == 0 {
                return Ok(0);
            }
            // The prefix is initialized, views are Copy, and their guards remain borrowed
            // until the synchronous callback (including the actual syscall) returns.
            let views = unsafe {
                std::slice::from_raw_parts(scratch.as_ptr().cast::<G::View<'_>>(), initialized)
            };
            (f(views)?, supplied)
        };
        if bytes_consumed > supplied {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "I/O completion exceeds supplied memory",
            ));
        }
        let total = self
            .bytes_consumed
            .checked_add(bytes_consumed)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, Error::DescriptorChainOverflow)
            })?;
        let mut remaining = bytes_consumed;
        while remaining != 0 {
            let Some(buffer) = self.buffers.front_mut() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    Error::InvalidChain,
                ));
            };
            let length = buffer.guard.len() - buffer.offset;
            if remaining < length {
                buffer.offset += remaining;
                break;
            }
            remaining -= length;
            self.buffers.pop_front();
        }
        self.bytes_consumed = total;
        Ok(bytes_consumed)
    }

    fn split_at(&mut self, offset: usize) -> Result<Self> {
        if offset > self.available_bytes() {
            return Err(Error::SplitOutOfBounds(offset));
        }
        let mut remaining = offset;
        let position = self.buffers.iter().position(|buffer| {
            let length = buffer.guard.len() - buffer.offset;
            if remaining < length {
                true
            } else {
                remaining -= length;
                false
            }
        });
        let mut other = match position {
            Some(position) => self.buffers.split_off(position),
            None => VecDeque::new(),
        };
        if remaining != 0 {
            let buffer = other.pop_front().ok_or(Error::InvalidChain)?;
            let (prefix, suffix) = buffer
                .guard
                .split_at(buffer.offset + remaining)
                .map_err(Error::GuestMemoryError)?;
            self.buffers.push_back(DescriptorBuffer {
                guard: prefix,
                offset: buffer.offset,
            });
            other.push_front(DescriptorBuffer {
                guard: suffix,
                offset: 0,
            });
        }
        Ok(Self {
            buffers: other,
            bytes_consumed: 0,
        })
    }
}

/// Provides high-level interface over the sequence of memory regions
/// defined by readable descriptors in the descriptor chain.
///
/// Note that virtio spec requires driver to place any device-writable
/// descriptors after any device-readable descriptors (2.6.4.2 in Virtio Spec v1.1).
/// Reader exposes the readable prefix only after validating the complete chain.
pub struct Reader<'a> {
    buffer: DescriptorChainConsumer<HostReadGuard>,
    memory: PhantomData<&'a RuntimeGuestMemory>,
}

impl<'a> Reader<'a> {
    /// Read a header without advancing past the common prefix of an RTC request.
    #[cfg(target_os = "linux")]
    pub(crate) fn peek_obj<T: ByteValued>(&self) -> io::Result<T> {
        let mut value = T::zeroed();
        let mut remaining = value.as_mut_slice();
        for buffer in &self.buffer.buffers {
            let count = remaining.len().min(buffer.guard.len() - buffer.offset);
            let (dst, rest) = remaining.split_at_mut(count);
            buffer
                .guard
                .read_view(buffer.offset, count)
                .map_err(io::Error::other)?
                .read_slice(dst, 0)
                .map_err(io::Error::other)?;
            remaining = rest;
            if remaining.is_empty() {
                return Ok(value);
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }

    /// Construct a new Reader wrapper over `desc_chain`.
    pub fn new(mem: &'a RuntimeGuestMemory, chain: DescriptorChain<'a>) -> Result<Reader<'a>> {
        let mut total_len = 0_usize;
        let mut buffers = VecDeque::new();
        walk_descriptor_chain(mem, chain, |_, descriptor| {
            if descriptor.flags & VIRTQ_DESC_F_WRITE == 0 {
                total_len = total_len
                    .checked_add(descriptor.len as usize)
                    .ok_or(Error::DescriptorChainOverflow)?;
                append_descriptor_buffers(mem, descriptor, &mut buffers)?;
            }
            Ok(())
        })?;
        Ok(Reader {
            memory: PhantomData,
            buffer: DescriptorChainConsumer {
                buffers,
                bytes_consumed: 0,
            },
        })
    }

    #[cfg(any(feature = "blk", test))]
    pub(crate) fn from_validated(
        mem: &'a RuntimeGuestMemory,
        chain: &ValidatedDescriptorChain<'_>,
    ) -> Result<Self> {
        let mut total_len = 0_usize;
        let mut buffers = VecDeque::new();
        for descriptor in chain
            .descriptors()
            .iter()
            .take_while(|descriptor| descriptor.flags & VIRTQ_DESC_F_WRITE == 0)
        {
            total_len = total_len
                .checked_add(descriptor.len as usize)
                .ok_or(Error::DescriptorChainOverflow)?;
            append_descriptor_buffers(mem, *descriptor, &mut buffers)?;
        }
        Ok(Self {
            memory: PhantomData,
            buffer: DescriptorChainConsumer {
                buffers,
                bytes_consumed: 0,
            },
        })
    }

    /// Reads an object from the descriptor chain buffer.
    pub fn read_obj<T: ByteValued>(&mut self) -> io::Result<T> {
        let mut obj = MaybeUninit::<T>::uninit();

        // Safe because `MaybeUninit` guarantees that the pointer is valid for
        // `size_of::<T>()` bytes.
        let buf = unsafe {
            ::std::slice::from_raw_parts_mut(obj.as_mut_ptr() as *mut u8, size_of::<T>())
        };

        self.read_exact(buf)?;

        // Safe because any type that implements `ByteValued` can be considered initialized
        // even if it is filled with random data.
        Ok(unsafe { obj.assume_init() })
    }

    /// Reads data from the descriptor chain buffer into a file descriptor.
    /// Returns the number of bytes read from the descriptor chain buffer.
    /// The number of bytes read can be less than `count` if there isn't
    /// enough data in the descriptor chain buffer.
    pub fn read_to<F: FileReadWriteVolatile>(
        &mut self,
        mut dst: F,
        count: usize,
    ) -> io::Result<usize> {
        self.buffer
            .consume(count, |bufs| dst.write_vectored_volatile(bufs))
    }

    /// Reads data from the descriptor chain buffer into a File at offset `off`.
    /// Returns the number of bytes read from the descriptor chain buffer.
    /// The number of bytes read can be less than `count` if there isn't
    /// enough data in the descriptor chain buffer.
    pub fn read_to_at<F: FileReadWriteAtVolatile>(
        &mut self,
        dst: F,
        count: usize,
        off: u64,
    ) -> io::Result<usize> {
        self.buffer
            .consume(count, |bufs| dst.write_vectored_at_volatile(bufs, off))
    }

    /// Like `read_to_at`, but appends to the end of `dst`.
    #[cfg(target_os = "linux")]
    pub fn append_to(&mut self, dst: &File, count: usize) -> io::Result<usize> {
        self.buffer.consume(count, |bufs| {
            let iovecs: Vec<libc::iovec> = bufs
                .iter()
                .map(|s| libc::iovec {
                    iov_base: s.as_ptr().cast_mut().cast(),
                    iov_len: s.len(),
                })
                .collect();

            // SAFETY: the kernel only accesses the bytes inside the buffers.
            let ret = unsafe {
                libc::pwritev2(
                    dst.as_raw_fd(),
                    iovecs.as_ptr(),
                    iovecs.len() as libc::c_int,
                    0,
                    libc::RWF_APPEND,
                )
            };
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ret as usize)
            }
        })
    }

    /// Like `read_to_at`, but appends to the end of `dst`.
    ///
    /// Enables `O_APPEND` on `dst` so `writev` appends atomically. Positioned
    /// writes on macOS still honor their offsets.
    #[cfg(target_os = "macos")]
    pub fn append_to(&mut self, dst: &File, count: usize) -> io::Result<usize> {
        self.buffer.consume(count, |bufs| {
            let fd = dst.as_raw_fd();
            // A guest can enable O_APPEND after the host opened the file.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if flags & libc::O_APPEND == 0
                && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_APPEND) } < 0
            {
                return Err(io::Error::last_os_error());
            }

            let iovecs: Vec<libc::iovec> = bufs
                .iter()
                .map(|s| libc::iovec {
                    iov_base: s.as_ptr().cast_mut().cast(),
                    iov_len: s.len(),
                })
                .collect();

            // Safe because only bytes inside the buffers are accessed and the kernel is
            // expected to handle arbitrary memory for I/O.
            let ret = unsafe { libc::writev(fd, iovecs.as_ptr(), iovecs.len() as libc::c_int) };
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ret as usize)
            }
        })
    }

    pub fn read_exact_to<F: FileReadWriteVolatile>(
        &mut self,
        mut dst: F,
        mut count: usize,
    ) -> io::Result<()> {
        while count > 0 {
            match self.read_to(&mut dst, count) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                Ok(n) => count -= n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }

        Ok(())
    }

    /// Returns number of bytes available for reading.  May return an error if the combined
    /// lengths of all the buffers in the DescriptorChain would cause an integer overflow.
    pub fn available_bytes(&self) -> usize {
        self.buffer.available_bytes()
    }

    /// Returns number of bytes already read from the descriptor chain buffer.
    pub fn bytes_read(&self) -> usize {
        self.buffer.bytes_consumed()
    }

    /// Splits this `Reader` into two at the given offset in the `DescriptorChain` buffer.
    /// After the split, `self` will be able to read up to `offset` bytes while the returned
    /// `Reader` can read up to `available_bytes() - offset` bytes.  Returns an error if
    /// `offset > self.available_bytes()`.
    pub fn split_at(&mut self, offset: usize) -> Result<Reader<'a>> {
        self.buffer.split_at(offset).map(|buffer| Reader {
            buffer,
            memory: PhantomData,
        })
    }
}

impl io::Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.buffer.consume(buf.len(), |bufs| {
            let mut rem = buf;
            let mut total = 0;
            for vs in bufs {
                let copy_len = cmp::min(rem.len(), vs.len());

                // Safe because we have already verified that `vs` points to valid memory.
                unsafe {
                    copy_nonoverlapping(vs.as_ptr(), rem.as_mut_ptr(), copy_len);
                }
                rem = &mut rem[copy_len..];
                total += copy_len;
            }
            Ok(total)
        })
    }
}

/// Provides high-level interface over the sequence of memory regions
/// defined by writable descriptors in the descriptor chain.
///
/// Note that virtio spec requires driver to place any device-writable
/// descriptors after any device-readable descriptors (2.6.4.2 in Virtio Spec v1.1).
/// Writer exposes the writable suffix only after validating the complete chain.
pub struct Writer<'a> {
    buffer: DescriptorChainConsumer<HostWriteGuard>,
    memory: PhantomData<&'a RuntimeGuestMemory>,
}

impl<'a> Writer<'a> {
    /// Construct a new Writer wrapper over `desc_chain`.
    pub fn new(mem: &'a RuntimeGuestMemory, chain: DescriptorChain<'a>) -> Result<Writer<'a>> {
        let mut total_len = 0_usize;
        let mut buffers = VecDeque::new();
        walk_descriptor_chain(mem, chain, |_, descriptor| {
            if descriptor.flags & VIRTQ_DESC_F_WRITE != 0 {
                total_len = total_len
                    .checked_add(descriptor.len as usize)
                    .ok_or(Error::DescriptorChainOverflow)?;
                append_descriptor_buffers(mem, descriptor, &mut buffers)?;
            }
            Ok(())
        })?;

        Ok(Writer {
            memory: PhantomData,
            buffer: DescriptorChainConsumer {
                buffers,
                bytes_consumed: 0,
            },
        })
    }

    #[cfg(any(feature = "blk", test))]
    pub(crate) fn from_validated(
        mem: &'a RuntimeGuestMemory,
        chain: &ValidatedDescriptorChain<'_>,
    ) -> Result<Self> {
        let mut total_len = 0_usize;
        let mut buffers = VecDeque::new();
        for descriptor in chain
            .descriptors()
            .iter()
            .skip_while(|descriptor| descriptor.flags & VIRTQ_DESC_F_WRITE == 0)
        {
            total_len = total_len
                .checked_add(descriptor.len as usize)
                .ok_or(Error::DescriptorChainOverflow)?;
            append_descriptor_buffers(mem, *descriptor, &mut buffers)?;
        }
        Ok(Self {
            memory: PhantomData,
            buffer: DescriptorChainConsumer {
                buffers,
                bytes_consumed: 0,
            },
        })
    }

    /// Writes an object to the descriptor chain buffer.
    #[cfg(any(feature = "blk", test))]
    pub(crate) fn from_guest_buffers(
        mem: &'a RuntimeGuestMemory,
        buffers: impl IntoIterator<Item = (GuestAddress, u32)>,
    ) -> Result<Self> {
        let mut total_len = 0_usize;
        let mut guarded = VecDeque::new();
        for (addr, len) in buffers {
            total_len = total_len
                .checked_add(len as usize)
                .ok_or(Error::DescriptorChainOverflow)?;
            append_descriptor_buffers(
                mem,
                Descriptor {
                    addr: addr.0,
                    len,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
                &mut guarded,
            )?;
        }
        Ok(Self {
            memory: PhantomData,
            buffer: DescriptorChainConsumer {
                buffers: guarded,
                bytes_consumed: 0,
            },
        })
    }

    pub fn write_obj<T: ByteValued>(&mut self, val: T) -> io::Result<()> {
        self.write_all(val.as_slice())
    }

    /// Returns number of bytes available for writing.  May return an error if the combined
    /// lengths of all the buffers in the DescriptorChain would cause an overflow.
    pub fn available_bytes(&self) -> usize {
        self.buffer.available_bytes()
    }

    /// Writes data to the descriptor chain buffer from a file descriptor.
    /// Returns the number of bytes written to the descriptor chain buffer.
    /// The number of bytes written can be less than `count` if
    /// there isn't enough data in the descriptor chain buffer.
    pub fn write_from<F: FileReadWriteVolatile>(
        &mut self,
        mut src: F,
        count: usize,
    ) -> io::Result<usize> {
        self.buffer
            .consume(count, |bufs| src.read_vectored_volatile(bufs))
    }

    /// Writes data to the descriptor chain buffer from a File at offset `off`.
    /// Returns the number of bytes written to the descriptor chain buffer.
    /// The number of bytes written can be less than `count` if
    /// there isn't enough data in the descriptor chain buffer.
    pub fn write_from_at<F: FileReadWriteAtVolatile>(
        &mut self,
        src: F,
        count: usize,
        off: u64,
    ) -> io::Result<usize> {
        self.buffer
            .consume(count, |bufs| src.read_vectored_at_volatile(bufs, off))
    }

    pub fn write_all_from<F: FileReadWriteVolatile>(
        &mut self,
        mut src: F,
        mut count: usize,
    ) -> io::Result<()> {
        while count > 0 {
            match self.write_from(&mut src, count) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => count -= n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }

        Ok(())
    }

    /// Returns number of bytes already written to the descriptor chain buffer.
    pub fn bytes_written(&self) -> usize {
        self.buffer.bytes_consumed()
    }

    /// Splits this `Writer` into two at the given offset in the `DescriptorChain` buffer.
    /// After the split, `self` will be able to write up to `offset` bytes while the returned
    /// `Writer` can write up to `available_bytes() - offset` bytes.  Returns an error if
    /// `offset > self.available_bytes()`.
    pub fn split_at(&mut self, offset: usize) -> Result<Writer<'a>> {
        self.buffer.split_at(offset).map(|buffer| Writer {
            buffer,
            memory: PhantomData,
        })
    }
}

impl io::Write for Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.consume(buf.len(), |bufs| {
            let mut rem = buf;
            let mut total = 0;
            for vs in bufs {
                let copy_len = cmp::min(rem.len(), vs.len());

                // Safe because we have already verified that `vs` points to valid memory.
                unsafe {
                    copy_nonoverlapping(rem.as_ptr(), vs.as_mut_ptr(), copy_len);
                }
                rem = &rem[copy_len..];
                total += copy_len;
            }
            Ok(total)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        // Nothing to flush since the writes go straight into the buffer.
        Ok(())
    }
}

const VIRTQ_DESC_F_NEXT: u16 = 0x1;
const VIRTQ_DESC_F_WRITE: u16 = 0x2;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum DescriptorType {
    Readable,
    Writable,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
struct virtq_desc {
    addr: Le64,
    len: Le32,
    flags: Le16,
    next: Le16,
}

// Safe because it only has data and has no implicit padding.
unsafe impl ByteValued for virtq_desc {}

/// Test utility function to create a descriptor chain in guest memory.
pub fn create_descriptor_chain(
    memory: &RuntimeGuestMemory,
    descriptor_array_addr: GuestAddress,
    mut buffers_start_addr: GuestAddress,
    descriptors: Vec<(DescriptorType, u32)>,
    spaces_between_regions: u32,
) -> Result<DescriptorChain<'_>> {
    let descriptors_len = descriptors.len();
    for (index, (type_, size)) in descriptors.into_iter().enumerate() {
        let mut flags = 0;
        if let DescriptorType::Writable = type_ {
            flags |= VIRTQ_DESC_F_WRITE;
        }
        if index + 1 < descriptors_len {
            flags |= VIRTQ_DESC_F_NEXT;
        }

        let index = index as u16;
        let desc = virtq_desc {
            addr: buffers_start_addr.raw_value().into(),
            len: size.into(),
            flags: flags.into(),
            next: (index + 1).into(),
        };

        let offset = size + spaces_between_regions;
        buffers_start_addr = buffers_start_addr
            .checked_add(u64::from(offset))
            .ok_or(Error::InvalidChain)?;

        let _ = memory.write_obj(
            desc,
            descriptor_array_addr
                .checked_add(u64::from(index) * std::mem::size_of::<virtq_desc>() as u64)
                .ok_or(Error::InvalidChain)?,
        );
    }

    DescriptorChain::checked_new(memory, descriptor_array_addr, 0x100, 0).ok_or(Error::InvalidChain)
}

#[cfg(test)]
mod tests {
    use crate::virtio::RuntimeGuestMemory as GuestMemoryMmap;
    use crate::virtio::descriptor_utils::*;

    #[test]
    fn reader_test_simple_chain() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 8),
                (Readable, 16),
                (Readable, 18),
                (Readable, 64),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");
        assert_eq!(reader.available_bytes(), 106);
        assert_eq!(reader.bytes_read(), 0);

        let mut buffer = [0_u8; 64];
        if reader.read_exact(&mut buffer).is_err() {
            panic!("read_exact should not fail here");
        }

        assert_eq!(reader.available_bytes(), 42);
        assert_eq!(reader.bytes_read(), 64);

        match reader.read(&mut buffer) {
            Err(_) => panic!("read should not fail here"),
            Ok(length) => assert_eq!(length, 42),
        }

        assert_eq!(reader.available_bytes(), 0);
        assert_eq!(reader.bytes_read(), 106);
    }

    #[test]
    fn writer_test_simple_chain() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Writable, 8),
                (Writable, 16),
                (Writable, 18),
                (Writable, 64),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut writer = Writer::new(&memory, chain).expect("failed to create Writer");
        assert_eq!(writer.available_bytes(), 106);
        assert_eq!(writer.bytes_written(), 0);

        let buffer = [0_u8; 64];
        if writer.write_all(&buffer).is_err() {
            panic!("write_all should not fail here");
        }

        assert_eq!(writer.available_bytes(), 42);
        assert_eq!(writer.bytes_written(), 64);

        match writer.write(&buffer) {
            Err(_) => panic!("write should not fail here"),
            Ok(length) => assert_eq!(length, 42),
        }

        assert_eq!(writer.available_bytes(), 0);
        assert_eq!(writer.bytes_written(), 106);
    }

    #[test]
    fn reader_test_incompatible_chain() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Writable, 8)],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");
        assert_eq!(reader.available_bytes(), 0);
        assert_eq!(reader.bytes_read(), 0);

        assert!(reader.read_obj::<u8>().is_err());

        assert_eq!(reader.available_bytes(), 0);
        assert_eq!(reader.bytes_read(), 0);
    }

    #[test]
    fn writer_test_incompatible_chain() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Readable, 8)],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut writer = Writer::new(&memory, chain).expect("failed to create Writer");
        assert_eq!(writer.available_bytes(), 0);
        assert_eq!(writer.bytes_written(), 0);

        assert!(writer.write_obj(0u8).is_err());

        assert_eq!(writer.available_bytes(), 0);
        assert_eq!(writer.bytes_written(), 0);
    }

    #[test]
    fn reader_writer_shared_chain() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 16),
                (Readable, 16),
                (Readable, 96),
                (Writable, 64),
                (Writable, 1),
                (Writable, 3),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain.clone()).expect("failed to create Reader");
        let mut writer = Writer::new(&memory, chain).expect("failed to create Writer");

        assert_eq!(reader.bytes_read(), 0);
        assert_eq!(writer.bytes_written(), 0);

        let mut buffer = Vec::with_capacity(200);

        assert_eq!(
            reader
                .read_to_end(&mut buffer)
                .expect("read should not fail here"),
            128
        );

        // The writable descriptors are only 68 bytes long.
        writer
            .write_all(&buffer[..68])
            .expect("write should not fail here");

        assert_eq!(reader.available_bytes(), 0);
        assert_eq!(reader.bytes_read(), 128);
        assert_eq!(writer.available_bytes(), 0);
        assert_eq!(writer.bytes_written(), 68);
    }

    #[test]
    fn reader_writer_shattered_object() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let secret: Le32 = 0x12345678.into();

        // Create a descriptor chain with memory regions that are properly separated.
        let chain_writer = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Writable, 1), (Writable, 1), (Writable, 1), (Writable, 1)],
            123,
        )
        .expect("create_descriptor_chain failed");
        let mut writer = Writer::new(&memory, chain_writer).expect("failed to create Writer");
        if writer.write_obj(secret).is_err() {
            panic!("write_obj should not fail here");
        }

        // Now create new descriptor chain pointing to the same memory and try to read it.
        let chain_reader = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Readable, 1), (Readable, 1), (Readable, 1), (Readable, 1)],
            123,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain_reader).expect("failed to create Reader");
        match reader.read_obj::<Le32>() {
            Err(_) => panic!("read_obj should not fail here"),
            Ok(read_secret) => assert_eq!(read_secret, secret),
        }
    }

    #[test]
    fn reader_unexpected_eof() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Readable, 256), (Readable, 256)],
            0,
        )
        .expect("create_descriptor_chain failed");

        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        let mut buf = vec![0; 1024];

        assert_eq!(
            reader
                .read_exact(&mut buf[..])
                .expect_err("read more bytes than available")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn split_border() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 16),
                (Readable, 16),
                (Readable, 96),
                (Writable, 64),
                (Writable, 1),
                (Writable, 3),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        let other = reader.split_at(32).expect("failed to split Reader");
        assert_eq!(reader.available_bytes(), 32);
        assert_eq!(other.available_bytes(), 96);
    }

    #[test]
    fn split_middle() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 16),
                (Readable, 16),
                (Readable, 96),
                (Writable, 64),
                (Writable, 1),
                (Writable, 3),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        let other = reader.split_at(24).expect("failed to split Reader");
        assert_eq!(reader.available_bytes(), 24);
        assert_eq!(other.available_bytes(), 104);
    }

    #[test]
    fn split_end() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 16),
                (Readable, 16),
                (Readable, 96),
                (Writable, 64),
                (Writable, 1),
                (Writable, 3),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        let other = reader.split_at(128).expect("failed to split Reader");
        assert_eq!(reader.available_bytes(), 128);
        assert_eq!(other.available_bytes(), 0);
    }

    #[test]
    fn split_beginning() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 16),
                (Readable, 16),
                (Readable, 96),
                (Writable, 64),
                (Writable, 1),
                (Writable, 3),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        let other = reader.split_at(0).expect("failed to split Reader");
        assert_eq!(reader.available_bytes(), 0);
        assert_eq!(other.available_bytes(), 128);
    }

    #[test]
    fn split_outofbounds() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![
                (Readable, 16),
                (Readable, 16),
                (Readable, 96),
                (Writable, 64),
                (Writable, 1),
                (Writable, 3),
            ],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        if reader.split_at(256).is_ok() {
            panic!("successfully split Reader with out of bounds offset");
        }
    }

    #[test]
    fn read_full() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Readable, 16), (Readable, 16), (Readable, 16)],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut reader = Reader::new(&memory, chain).expect("failed to create Reader");

        let mut buf = [0u8; 64];
        assert_eq!(
            reader.read(&mut buf[..]).expect("failed to read to buffer"),
            48
        );
    }

    #[test]
    fn write_full() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();

        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Writable, 16), (Writable, 16), (Writable, 16)],
            0,
        )
        .expect("create_descriptor_chain failed");
        let mut writer = Writer::new(&memory, chain).expect("failed to create Writer");

        let buf = [0xdeu8; 64];
        assert_eq!(
            writer.write(&buf[..]).expect("failed to write from buffer"),
            48
        );
    }

    fn snapshot_head(memory: &GuestMemoryMmap) -> DescriptorChain<'_> {
        for (index, descriptor) in [
            Descriptor {
                addr: 0x1000,
                len: 4,
                flags: 1,
                next: 1,
            },
            Descriptor {
                addr: 0x1100,
                len: 4,
                flags: 2,
                next: 0,
            },
        ]
        .into_iter()
        .enumerate()
        {
            memory
                .write_obj(descriptor, GuestAddress(index as u64 * 16))
                .unwrap();
        }
        DescriptorChain::checked_new(memory, GuestAddress(0), 8, 0).unwrap()
    }

    #[test]
    fn descriptor_snapshot_retains_one_metadata_cut_for_reader_and_writer() {
        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let head = snapshot_head(&memory);
        memory
            .write_slice(&[1, 2, 3, 4], GuestAddress(0x1000))
            .unwrap();
        let mut scratch = DescriptorChainSnapshot::new(8);
        let allocation = scratch.descriptors.as_ptr();
        {
            let validated = scratch.read(head).unwrap();
            assert_eq!(validated.descriptors().len(), 2);
            memory
                .write_obj(
                    Descriptor {
                        addr: 0x1400,
                        len: 4,
                        flags: 5,
                        next: 7,
                    },
                    GuestAddress(0),
                )
                .unwrap();
            memory
                .write_obj(
                    Descriptor {
                        addr: 0x1500,
                        len: 4,
                        flags: 0,
                        next: 0,
                    },
                    GuestAddress(16),
                )
                .unwrap();
            let mut reader = Reader::from_validated(&memory, &validated).unwrap();
            let mut writer = Writer::from_validated(&memory, &validated).unwrap();
            let mut bytes = [0; 4];
            reader.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, [1, 2, 3, 4]);
            writer.write_all(&[5, 6, 7, 8]).unwrap();
            memory.read_slice(&mut bytes, GuestAddress(0x1100)).unwrap();
            assert_eq!(bytes, [5, 6, 7, 8]);
            memory.read_slice(&mut bytes, GuestAddress(0x1500)).unwrap();
            assert_eq!(bytes, [0; 4]);
        }
        let head = snapshot_head(&memory);
        assert_eq!(scratch.read(head).unwrap().descriptors().len(), 2);
        assert_eq!(scratch.descriptors.as_ptr(), allocation);
    }

    #[test]
    fn descriptor_snapshot_rejects_complete_malformed_tails_in_all_constructors() {
        for malformed in 0..5 {
            let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
            let _ = snapshot_head(&memory);
            memory
                .write_obj(
                    Descriptor {
                        addr: 0x1100,
                        len: 4,
                        flags: 3,
                        next: 2,
                    },
                    GuestAddress(16),
                )
                .unwrap();
            let tail = match malformed {
                0 => Descriptor {
                    addr: 0x1200,
                    len: 0,
                    flags: 3,
                    next: 8,
                },
                1 => Descriptor {
                    addr: 0x1200,
                    len: 0,
                    flags: 3,
                    next: 2,
                },
                2 => Descriptor {
                    addr: 0x1200,
                    len: 0,
                    flags: 6,
                    next: 0,
                },
                3 => Descriptor {
                    addr: 0x1200,
                    len: 0,
                    flags: 0,
                    next: 0,
                },
                4 => Descriptor {
                    addr: 0x6000,
                    len: 1,
                    flags: 2,
                    next: 0,
                },
                _ => unreachable!("bounded malformed cases"),
            };
            memory.write_obj(tail, GuestAddress(32)).unwrap();
            let head = DescriptorChain::checked_new(&memory, GuestAddress(0), 8, 0).unwrap();
            let mut scratch = DescriptorChainSnapshot::new(8);
            assert!(
                scratch.read(head.clone()).is_err(),
                "snapshot case {malformed}"
            );
            assert!(
                Reader::new(&memory, head.clone()).is_err(),
                "reader case {malformed}"
            );
            assert!(
                Writer::new(&memory, head).is_err(),
                "writer case {malformed}"
            );
            let mut untouched = [0; 4];
            memory
                .read_slice(&mut untouched, GuestAddress(0x1100))
                .unwrap();
            assert_eq!(untouched, [0; 4], "case {malformed}");
            let valid = snapshot_head(&memory);
            assert_eq!(scratch.read(valid).unwrap().descriptors().len(), 2);
        }
    }

    #[test]
    fn descriptor_snapshot_accepts_adjacent_regions_and_zero_length_unmapped_tail() {
        let memory = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 0x2000),
            (GuestAddress(0x2000), 0x2000),
        ])
        .unwrap();
        let _ = snapshot_head(&memory);
        memory
            .write_obj(
                Descriptor {
                    addr: 0x1ff0,
                    len: 32,
                    flags: 1,
                    next: 1,
                },
                GuestAddress(0),
            )
            .unwrap();
        memory
            .write_obj(
                Descriptor {
                    addr: u64::MAX,
                    len: 0,
                    flags: 2,
                    next: 0,
                },
                GuestAddress(16),
            )
            .unwrap();
        let head = DescriptorChain::checked_new(&memory, GuestAddress(0), 8, 0).unwrap();
        let mut scratch = DescriptorChainSnapshot::new(8);
        let validated = scratch.read(head).unwrap();
        assert_eq!(validated.descriptors().len(), 2);
        assert_eq!(validated.descriptors()[0].len, 32);
        assert_eq!(validated.descriptors()[1].addr, u64::MAX);
        let mut reader = Reader::from_validated(&memory, &validated).unwrap();
        let mut bytes = [1; 32];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [0; 32]);
        assert_eq!(
            Writer::from_validated(&memory, &validated)
                .unwrap()
                .available_bytes(),
            0
        );
    }

    #[test]
    fn descriptor_snapshot_rejects_a_hole_and_too_small_trusted_capacity() {
        let memory = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 0x2000),
            (GuestAddress(0x3000), 0x1000),
        ])
        .unwrap();
        let head = snapshot_head(&memory);
        assert!(DescriptorChainSnapshot::new(1).read(head).is_err());
        let _ = snapshot_head(&memory);
        memory
            .write_obj(
                Descriptor {
                    addr: 0x1ff0,
                    len: 0x1020,
                    flags: 1,
                    next: 1,
                },
                GuestAddress(0),
            )
            .unwrap();
        let head = DescriptorChain::checked_new(&memory, GuestAddress(0), 8, 0).unwrap();
        assert!(DescriptorChainSnapshot::new(8).read(head).is_err());
    }

    #[test]
    fn descriptor_snapshot_writer_maps_adjacent_regions_and_split_prefix_is_disjoint() {
        let memory = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 0x2000),
            (GuestAddress(0x2000), 0x1000),
        ])
        .unwrap();
        memory
            .write_obj(
                Descriptor {
                    addr: 0x1ff0,
                    len: 33,
                    flags: 2,
                    next: 0,
                },
                GuestAddress(0),
            )
            .unwrap();
        let head = DescriptorChain::checked_new(&memory, GuestAddress(0), 8, 0).unwrap();
        let mut scratch = DescriptorChainSnapshot::new(8);
        let validated = scratch.read(head).unwrap();
        let mut writer = Writer::from_validated(&memory, &validated).unwrap();
        let mut status = writer.split_at(32).unwrap();
        assert_eq!(writer.available_bytes(), 32);
        assert_eq!(status.available_bytes(), 1);
        writer.write_all(&[0x41; 32]).unwrap();
        status.write_all(&[0x7e]).unwrap();
        let mut first = [0; 16];
        let mut second = [0; 17];
        memory.read_slice(&mut first, GuestAddress(0x1ff0)).unwrap();
        memory
            .read_slice(&mut second, GuestAddress(0x2000))
            .unwrap();
        assert_eq!(first, [0x41; 16]);
        assert_eq!(&second[..16], &[0x41; 16]);
        assert_eq!(second[16], 0x7e);
    }

    #[test]
    #[cfg(unix)]
    fn descriptor_file_io_clips_final_read_and_write_views() {
        use std::os::unix::fs::FileExt;
        use utils::tempfile::TempFile;

        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let source = TempFile::new().unwrap();
        source.as_file().write_all_at(b"abcdefgh", 0).unwrap();
        memory
            .write_slice(&[0xee; 12], GuestAddress(0x1000))
            .unwrap();
        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0),
            GuestAddress(0x1000),
            vec![(DescriptorType::Writable, 4), (DescriptorType::Writable, 8)],
            0,
        )
        .unwrap();
        let mut writer = Writer::new(&memory, chain).unwrap();
        assert_eq!(writer.write_from_at(source.as_file(), 5, 0).unwrap(), 5);
        assert_eq!(writer.bytes_written(), 5);
        assert_eq!(writer.available_bytes(), 7);
        let mut bytes = [0; 12];
        memory.read_slice(&mut bytes, GuestAddress(0x1000)).unwrap();
        assert_eq!(&bytes[..5], b"abcde");
        assert_eq!(&bytes[5..], &[0xee; 7]);

        let destination = TempFile::new().unwrap();
        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0),
            GuestAddress(0x1000),
            vec![(DescriptorType::Readable, 4), (DescriptorType::Readable, 8)],
            0,
        )
        .unwrap();
        let mut reader = Reader::new(&memory, chain).unwrap();
        assert_eq!(reader.read_to_at(destination.as_file(), 5, 0).unwrap(), 5);
        assert_eq!(destination.as_file().metadata().unwrap().len(), 5);
        let mut copied = [0; 5];
        destination.as_file().read_exact_at(&mut copied, 0).unwrap();
        assert_eq!(&copied, b"abcde");
    }

    #[test]
    #[cfg(unix)]
    fn descriptor_error_after_real_prefix_io_retains_cursor_and_backing() {
        use std::fs::OpenOptions;
        use std::os::unix::fs::FileExt;
        use utils::tempfile::TempFile;

        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let source = TempFile::new().unwrap();
        source.as_file().write_all_at(b"prefix!!", 0).unwrap();
        let write_only = OpenOptions::new()
            .write(true)
            .open(source.as_path())
            .unwrap();
        let mut buffers = VecDeque::new();
        append_descriptor_buffers::<HostWriteGuard>(
            &memory,
            Descriptor {
                addr: 0x1000,
                len: 4,
                flags: 2,
                next: 0,
            },
            &mut buffers,
        )
        .unwrap();
        append_descriptor_buffers::<HostWriteGuard>(
            &memory,
            Descriptor {
                addr: 0x2000,
                len: 4,
                flags: 2,
                next: 0,
            },
            &mut buffers,
        )
        .unwrap();
        let mut consumer = DescriptorChainConsumer {
            buffers,
            bytes_consumed: 0,
        };
        drop(memory);
        let error = consumer
            .consume(8, |views| {
                assert_eq!(source.as_file().read_at_volatile(views[0], 0)?, 4);
                write_only.read_at_volatile(views[1], 4)
            })
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        assert_eq!(consumer.bytes_consumed(), 0);
        assert_eq!(consumer.available_bytes(), 8);
        let mut prefix = [0; 4];
        consumer.buffers[0]
            .guard
            .read_view(0, 4)
            .unwrap()
            .read_slice(&mut prefix, 0)
            .unwrap();
        assert_eq!(&prefix, b"pref");
        assert_eq!(
            consumer
                .consume(8, |views| {
                    source.as_file().read_vectored_at_volatile(views, 0)
                })
                .unwrap(),
            8
        );
        assert_eq!(consumer.available_bytes(), 0);
    }

    #[test]
    fn descriptor_consumer_rejects_impossible_completion_and_zero_exposure() {
        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let mut buffers = VecDeque::new();
        append_descriptor_buffers::<HostReadGuard>(
            &memory,
            Descriptor {
                addr: 0x1000,
                len: 8,
                flags: 0,
                next: 0,
            },
            &mut buffers,
        )
        .unwrap();
        let mut consumer = DescriptorChainConsumer {
            buffers,
            bytes_consumed: 0,
        };
        assert_eq!(
            consumer
                .consume(0, |_| panic!("zero count exposed memory"))
                .unwrap(),
            0
        );
        let error = consumer
            .consume(3, |views| {
                assert_eq!(views.len(), 1);
                assert_eq!(views[0].len(), 3);
                Ok(4)
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(consumer.bytes_consumed(), 0);
        assert_eq!(consumer.available_bytes(), 8);
    }

    #[test]
    fn descriptor_read_sources_and_write_destinations_stay_disjoint() {
        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        memory
            .write_slice(b"read-only-source", GuestAddress(0x1000))
            .unwrap();
        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0),
            GuestAddress(0x1000),
            vec![
                (DescriptorType::Readable, 16),
                (DescriptorType::Writable, 16),
            ],
            0,
        )
        .unwrap();
        let mut reader = Reader::new(&memory, chain.clone()).unwrap();
        let mut writer = Writer::new(&memory, chain).unwrap();
        let mut suffix = writer.split_at(7).unwrap();
        writer.write_all(b"changed").unwrap();
        suffix.write_all(b"-suffix!!").unwrap();
        let mut source = [0; 16];
        reader.read_exact(&mut source).unwrap();
        assert_eq!(&source, b"read-only-source");
        let mut destination = [0; 16];
        memory
            .read_slice(&mut destination, GuestAddress(0x1010))
            .unwrap();
        assert_eq!(&destination, b"changed-suffix!!");
    }

    #[test]
    #[cfg(unix)]
    fn descriptor_file_io_reuses_bounded_view_batches() {
        use std::os::unix::fs::FileExt;
        use utils::tempfile::TempFile;

        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let source = TempFile::new().unwrap();
        let bytes = vec![0x51; VIEW_BATCH_SIZE + 3];
        source.as_file().write_all_at(&bytes, 0).unwrap();
        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0),
            GuestAddress(0x4000),
            vec![(DescriptorType::Writable, 1); VIEW_BATCH_SIZE + 3],
            0,
        )
        .unwrap();
        let mut writer = Writer::new(&memory, chain).unwrap();
        assert_eq!(
            writer
                .write_from_at(source.as_file(), bytes.len(), 0)
                .unwrap(),
            VIEW_BATCH_SIZE
        );
        assert_eq!(
            writer
                .write_from_at(source.as_file(), 3, VIEW_BATCH_SIZE as u64)
                .unwrap(),
            3
        );
        let mut actual = vec![0; bytes.len()];
        memory
            .read_slice(&mut actual, GuestAddress(0x4000))
            .unwrap();
        assert_eq!(actual, bytes);
    }

    #[test]
    #[cfg(unix)]
    fn descriptor_tracked_reads_stay_clean_and_writes_hold_close_through_io_errors() {
        use arch::guest_memory::{BackingKind, DirtyPageMap, MemoryDomain, PageIndex};
        use std::fs::OpenOptions;
        use std::os::unix::fs::FileExt;
        use std::task::Poll;
        use utils::tempfile::TempFile;

        let raw = vm_memory::GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let (domain, construction, mut control) =
            MemoryDomain::construct(raw, 4096, BackingKind::Boot).unwrap();
        let memory = RuntimeGuestMemory::new(domain.clone());
        memory
            .write_slice(b"read-only-source", GuestAddress(0x1000))
            .unwrap();
        memory
            .write_obj(
                Descriptor {
                    addr: 0x1000,
                    len: 16,
                    flags: 1,
                    next: 1,
                },
                GuestAddress(0),
            )
            .unwrap();
        memory
            .write_obj(
                Descriptor {
                    addr: 0x2000,
                    len: 16,
                    flags: 2,
                    next: 0,
                },
                GuestAddress(16),
            )
            .unwrap();
        let epoch = construction.issue_epoch(1).unwrap();
        control.finish_tracked(construction, epoch).unwrap();
        let head = DescriptorChain::checked_new(&memory, GuestAddress(0), 8, 0).unwrap();
        let mut reader = Reader::new(&memory, head.clone()).unwrap();
        let output = TempFile::new().unwrap();
        assert_eq!(reader.read_to_at(output.as_file(), 7, 0).unwrap(), 7);
        let closing = control.close().unwrap();
        let Poll::Ready(Ok(drained)) = control.poll_drained(&closing) else {
            panic!("read-only descriptor blocked writer drain");
        };
        let cut = control.seal(&drained).unwrap();
        let mut dirty = DirtyPageMap::new(domain.layout());
        control.drain_host_dirty(&cut, &mut dirty).unwrap();
        assert_eq!(dirty.count(), 0);
        let epoch = cut.issue_epoch(2).unwrap();
        control.reopen(&cut, &epoch).unwrap();

        let source = TempFile::new().unwrap();
        source.as_file().write_all_at(b"data", 0).unwrap();
        let write_only = OpenOptions::new()
            .write(true)
            .open(source.as_path())
            .unwrap();
        let mut writer = Writer::new(&memory, head).unwrap();
        let mut closing = None;
        writer
            .buffer
            .consume(4, |views| {
                let token = control.close().unwrap();
                assert!(control.poll_drained(&token).is_pending());
                assert_eq!(source.as_file().read_at_volatile(views[0], 0)?, 4);
                closing = Some(token);
                Ok(4)
            })
            .unwrap();
        let closing = closing.unwrap();
        assert!(control.poll_drained(&closing).is_pending());
        assert!(writer.write_from_at(&write_only, 4, 0).is_err());
        assert_eq!(writer.bytes_written(), 4);
        assert!(control.poll_drained(&closing).is_pending());
        drop(writer);
        let Poll::Ready(Ok(drained)) = control.poll_drained(&closing) else {
            panic!("completed writer retained an obligation");
        };
        let cut = control.seal(&drained).unwrap();
        control.drain_host_dirty(&cut, &mut dirty).unwrap();
        assert_eq!(dirty.count(), 1);
        assert!(dirty.contains(PageIndex::new(2)));
        assert!(!dirty.contains(PageIndex::new(1)));
    }
    #[test]
    fn writer_from_guest_buffers_preserves_descriptor_order() {
        use DescriptorType::*;

        let memory_start_addr = GuestAddress(0x0);
        let memory = GuestMemoryMmap::from_ranges(&[(memory_start_addr, 0x10000)]).unwrap();
        let chain = create_descriptor_chain(
            &memory,
            GuestAddress(0x0),
            GuestAddress(0x100),
            vec![(Readable, 8), (Writable, 4), (Writable, 1)],
            0,
        )
        .expect("create_descriptor_chain failed");
        let buffers: Vec<_> = chain
            .into_iter()
            .writable()
            .map(|desc| (desc.addr, desc.len))
            .collect();

        {
            let mut writer = Writer::from_guest_buffers(&memory, buffers.iter().copied())
                .expect("failed to create Writer from guest buffers");
            writer
                .write_all(&[0x11, 0x22, 0x33, 0x44, 0x55])
                .expect("failed to write guest buffers");
        }

        let mut first = [0; 4];
        let mut second = [0; 1];
        memory
            .read_slice(&mut first, GuestAddress(0x108))
            .expect("failed to read first guest buffer");
        memory
            .read_slice(&mut second, GuestAddress(0x10c))
            .expect("failed to read second guest buffer");
        assert_eq!(first, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(second, [0x55]);
    }
}
