// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::io;
use std::result;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::api::capabilities::{HvfGicModel, HvfVmFacts, Observation};
use crate::vmm::control::RequestId;
use crate::vmm::control::{CpuAck, CpuAckKind, CpuCommand, CpuCommandKind, CpuSubmission};
use crate::vmm::execution::{CpuExecutionInput, CpuExecutionState, CpuTimePlan};
use crate::vmm::vmm_config::machine_config::CpuFeaturesTemplate;
use crate::vmm::{FC_EXIT_CODE_GENERIC_ERROR, FC_EXIT_CODE_OK};
use hvf::state::{CpuDisposition, CpuOn};
use std::cell::Cell;
use std::ops::Range;
use utils::worker_message::RECLAIM_BLOCK_SIZE;

use arch::ArchMemoryInfo;
use arch::guest_memory::{
    BackingKind, ConstructionAuthority, CpuHarvest, CpuTrackingEpoch, DirtyEffect, DirtyFailure,
    DirtyLocation, DirtyOperation, DirtyPageMap, MemoryCut, MemoryDomain, RamLayout,
    RamPermissions, RamRegion, ReclaimError, TrackingMode,
};
use crossbeam_channel::{Receiver, Sender, TryRecvError, after, never, select, unbounded};
use devices::legacy::VcpuList;
use hvf::reclaim::{ReclaimInhibition, ReclaimState, ReclaimStateError};
use hvf::{HvfVcpu, HvfVm, VcpuExit, Vcpus};
use polly::event_manager::{BarrierGeneration, BarrierKey, OperationId};
use utils::eventfd::EventFd;
use vm_memory::{
    Address, GuestAddress, GuestMemoryBackend, GuestMemoryError, GuestMemoryMmap, GuestMemoryRegion,
};

/// Errors associated with the wrappers over KVM ioctls.
#[derive(Debug)]
#[allow(unused)]
pub enum Error {
    /// Invalid guest memory configuration.
    GuestMemoryMmap(GuestMemoryError),
    /// The number of configured slots is bigger than the maximum reported by KVM.
    NotEnoughMemorySlots,
    /// Error configuring the general purpose aarch64 registers.
    REGSConfiguration(arch::aarch64::regs::Error),
    /// Cannot set the memory regions.
    SetUserMemoryRegion(hvf::Error),
    /// Cannot restore a partially initialized HVF memory map.
    MemoryMappingRollback {
        primary: hvf::Error,
        cleanup: hvf::Error,
    },
    /// Workload RAM does not match the authoritative architecture layout.
    ReclaimLayout(ReclaimError),
    /// The vCPU event channel was closed (the vCPU thread has exited).
    VcpuChannelClosed,
    /// Failed to signal Vcpu.
    SignalVcpu(utils::errno::Error),
    /// Error doing Vcpu Init on Arm.
    VcpuArmInit,
    /// Error getting the Vcpu preferred target on Arm.
    VcpuArmPreferredTarget,
    /// vCPU count is not initialized.
    VcpuCountNotInitialized,
    /// Cannot run the VCPUs.
    VcpuRun(hvf::Error),
    /// Cannot spawn a new vCPU thread.
    VcpuSpawn(io::Error),
    VcpuResourcesMissing,
    /// Cannot cleanly initialize vcpu TLS.
    VcpuTlsInit,
    /// Vcpu not present in TLS.
    VcpuTlsNotPresent,
    /// Unexpected KVM_RUN exit reason
    VcpuUnhandledKvmExit,
    /// Cannot configure the microvm.
    VmSetup(hvf::Error),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        use self::Error::*;

        match self {
            GuestMemoryMmap(e) => write!(f, "Guest memory error: {e:?}"),
            VcpuCountNotInitialized => write!(f, "vCPU count is not initialized"),
            VmSetup(e) => write!(f, "Cannot configure the microvm: {e:?}"),
            VcpuRun(error) => write!(f, "Cannot run the VCPUs: {error}"),
            NotEnoughMemorySlots => write!(
                f,
                "The number of configured slots is bigger than the maximum reported by KVM"
            ),
            SetUserMemoryRegion(e) => write!(f, "Cannot set the memory regions: {e:?}"),
            MemoryMappingRollback { primary, cleanup } => {
                write!(
                    f,
                    "Cannot map guest RAM: {primary}; rollback also failed: {cleanup}"
                )
            }
            ReclaimLayout(e) => write!(f, "Invalid workload RAM layout: {e}"),
            SignalVcpu(e) => write!(f, "Failed to signal Vcpu: {e}"),
            REGSConfiguration(e) => write!(
                f,
                "Error configuring the general purpose aarch64 registers: {e:?}"
            ),
            VcpuSpawn(e) => write!(f, "Cannot spawn a new vCPU thread: {e}"),
            VcpuResourcesMissing => write!(f, "vCPU startup requires owned VM and RAM resources"),
            VcpuTlsInit => write!(f, "Cannot clean init vcpu TLS"),
            VcpuTlsNotPresent => write!(f, "Vcpu not present in TLS"),
            VcpuUnhandledKvmExit => write!(f, "Unexpected KVM_RUN exit reason"),
            VcpuArmPreferredTarget => write!(f, "Error getting the Vcpu preferred target on Arm"),
            VcpuArmInit => write!(f, "Error doing Vcpu Init on Arm"),
            VcpuChannelClosed => write!(f, "vCPU event channel closed"),
        }
    }
}

pub type Result<T> = result::Result<T, Error>;

/// Maps fresh anonymous memory over the `len` bytes of guest memory at `guest_addr`, whose host
/// address is `host_addr`, with one mmap() for each block of `RECLAIM_BLOCK_SIZE` guest physical
/// addresses (the part of it that is in the range). XNU keeps these mappings apart, as the tests
/// check, so each block is a VM object of its own, which is freed with all of its pages when the
/// block is replaced.
///
/// A block that can't be replaced keeps its pages, because XNU puts them back when a MAP_FIXED
/// mmap() fails. The other blocks are replaced anyway, and the first error is returned.
///
/// # Safety
///
/// The range must be within one region of guest memory, whose contents the caller gives up.
unsafe fn map_fresh_blocks(host_addr: *mut u8, guest_addr: u64, len: u64) -> io::Result<()> {
    let end = guest_addr + len;
    let mut first_err = None;
    let mut addr = guest_addr;
    while addr < end {
        let block_end = (addr + 1).next_multiple_of(RECLAIM_BLOCK_SIZE).min(end);
        // SAFETY: the block is within the range, which the caller vouches for.
        let ret = unsafe {
            libc::mmap(
                host_addr.add((addr - guest_addr) as usize).cast(),
                (block_end - addr) as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if ret == libc::MAP_FAILED && first_err.is_none() {
            first_err = Some(io::Error::last_os_error());
        }
        addr = block_end;
    }
    first_err.map_or(Ok(()), Err)
}

/// Maps the guest memory in `ram` in blocks of `RECLAIM_BLOCK_SIZE`, so that [`Vm::reclaim_memory`]
/// can free each block on its own. Other regions, like the firmware and SHM ones, stay as they
/// are.
///
/// This throws away the contents of `ram`, so call it before anything is written there and before
/// the hypervisor maps it.
pub fn map_guest_ram_in_blocks(guest_mem: &GuestMemoryMmap, ram: Range<u64>) -> io::Result<()> {
    for region in guest_mem.iter() {
        let start = region.start_addr().raw_value().max(ram.start);
        let end = (region.start_addr().raw_value() + region.len()).min(ram.end);
        if start >= end {
            continue;
        }
        let host_addr = guest_mem
            .get_host_address(GuestAddress(start))
            .map_err(io::Error::other)?;
        // SAFETY: the range is within one region of guest memory, which holds nothing yet.
        unsafe { map_fresh_blocks(host_addr, start, end - start)? };
    }
    Ok(())
}

/// A wrapper around creating and using a VM.
pub struct Vm {
    hvf_vm: HvfVm,
    remapper: Option<Arc<hvf::remap::HostMemoryRemapper>>,
    live_facts: HvfVmFacts,
    pending_reclaim: Option<RamLayout>,
    memory_domain: Option<Arc<MemoryDomain>>,
    registered_memory: Option<GuestMemoryMmap>,
}

impl Vm {
    /// Constructs a new `Vm` using the given `Kvm` instance.
    pub fn new(info: &mut ArchMemoryInfo, nested_enabled: bool) -> Result<Self> {
        let hvf_vm = HvfVm::new(info, nested_enabled).map_err(Error::VmSetup)?;

        Ok(Vm {
            hvf_vm,
            remapper: None,
            pending_reclaim: None,
            memory_domain: None,
            registered_memory: None,
            live_facts: HvfVmFacts {
                gic_model: Observation::NotEvaluated,
                nested: nested_enabled,
            },
        })
    }

    pub fn framework(&self) -> Arc<hvf::framework::HvfFramework> {
        self.hvf_vm.framework()
    }

    pub fn record_gic_model(&mut self, model: HvfGicModel) {
        self.live_facts.gic_model = Observation::Observed(model);
    }

    pub fn live_facts(&self) -> HvfVmFacts {
        self.live_facts
    }
    /// Initializes the guest memory.
    pub fn memory_init(&mut self, guest_mem: &GuestMemoryMmap) -> Result<()> {
        for region in guest_mem.iter() {
            // It's safe to unwrap because the guest address is valid.
            let host_addr = guest_mem.get_host_address(region.start_addr()).unwrap();
            debug!(
                "Guest memory host_addr={:x?} guest_addr={:x?} len={:x?}",
                host_addr,
                region.start_addr().raw_value(),
                region.len()
            );
            self.hvf_vm
                .map_memory(
                    host_addr as u64,
                    region.start_addr().raw_value(),
                    region.len(),
                    true,
                )
                .map_err(Error::SetUserMemoryRegion)?;
        }

        Ok(())
    }

    /// Initializes the guest memory.
    pub fn memory_init_managed(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        reclaim_layout: RamLayout,
    ) -> Result<()> {
        if self.pending_reclaim.is_some() || self.hvf_vm.reclaim_state().is_initialized() {
            return Err(Error::VmSetup(hvf::Error::ReclaimState(
                ReclaimStateError::AlreadyInitialized,
            )));
        }
        let mappings = memory_mappings(guest_mem)?;
        self.hvf_vm
            .retain_memory_backing(guest_mem.clone())
            .map_err(Error::VmSetup)?;
        self.registered_memory = Some(guest_mem.clone());
        self.pending_reclaim = Some(reclaim_layout);
        self.hvf_vm
            .ram_protection()
            .reserve_mappings(mappings.len())
            .map_err(|error| Error::VmSetup(hvf::Error::DirtyTracking(error)))?;
        let mut mapped = Vec::with_capacity(mappings.len());
        for (host_addr, guest_start, len) in mappings {
            debug!(
                "Guest memory host_addr={:x?} guest_addr={:x?} len={:x?}",
                host_addr, guest_start, len
            );
            if let Err(error) = self.hvf_vm.map_memory(host_addr, guest_start, len, true) {
                if let Err(cleanup) = self.rollback_memory_mappings(&mapped) {
                    return Err(Error::MemoryMappingRollback {
                        primary: error,
                        cleanup,
                    });
                }
                return Err(Error::SetUserMemoryRegion(error));
            }
            mapped.push((guest_start, len));
        }

        Ok(())
    }

    pub fn bind_memory_domain(
        &mut self,
        domain: Arc<MemoryDomain>,
    ) -> std::result::Result<(), DirtyFailure> {
        if self
            .registered_memory
            .as_ref()
            .is_none_or(|memory| !domain.matches_mapping(memory))
        {
            return Err(DirtyFailure {
                operation: DirtyOperation::Bind,
                location: DirtyLocation::Vm,
                native_code: 0,
                effect: DirtyEffect::PreEffectRefusal,
            });
        }
        self.hvf_vm.bind_memory_domain(Arc::clone(&domain))?;
        self.memory_domain = Some(domain);
        Ok(())
    }

    pub fn arm_initial(
        &mut self,
        authority: &ConstructionAuthority,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        self.hvf_vm.ram_protection().arm_initial(authority)
    }

    pub fn collect_cpu_dirty(
        &mut self,
        cut: &MemoryCut,
        retained: &mut DirtyPageMap,
    ) -> std::result::Result<CpuHarvest, DirtyFailure> {
        self.hvf_vm
            .ram_protection()
            .collect_cpu_dirty(cut, retained)
    }

    pub fn rearm_cpu_dirty(
        &mut self,
        cut: &MemoryCut,
        harvested: CpuHarvest,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        self.hvf_vm.ram_protection().rearm_cpu_dirty(cut, harvested)
    }

    pub fn reestablish_cpu_dirty(
        &mut self,
        cut: &MemoryCut,
        retained: &mut DirtyPageMap,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        self.hvf_vm
            .ram_protection()
            .reestablish_cpu_dirty(cut, retained)
    }

    pub fn host_memory_remapper(&self) -> Option<Arc<hvf::remap::HostMemoryRemapper>> {
        self.remapper.clone()
    }

    fn rollback_memory_mappings(
        &self,
        mapped: &[(u64, u64)],
    ) -> std::result::Result<(), hvf::Error> {
        let mut first_error = None;
        for (guest_start, len) in mapped.iter().rev() {
            if let Err(error) = self.hvf_vm.unmap_memory(*guest_start, *len)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub fn add_mapping(
        &self,
        reply_sender: Sender<bool>,
        host_addr: u64,
        guest_addr: u64,
        len: u64,
        writable: bool,
    ) {
        debug!("add_mapping: host_addr={host_addr:x}, guest_addr={guest_addr:x}, len={len}");
        if let Err(error) = self.hvf_vm.ram_protection().check_mapping_mutation() {
            error!("Refusing tracked mapping replacement: {error:?}");
            let _ = reply_sender.send(false);
            return;
        }
        if self
            .memory_domain
            .as_ref()
            .is_some_and(|domain| domain.with_external_mapping(|_| ()).is_err())
        {
            let _ = reply_sender.send(false);
            return;
        }
        if let Err(e) = self.hvf_vm.unmap_memory(guest_addr, len) {
            error!("Error removing memory map: {e:?}");
        }

        if let Err(e) = self.hvf_vm.map_memory(host_addr, guest_addr, len, writable) {
            error!("Error adding memory map: {e:?}");
            let _ = reply_sender.send(false);
        } else {
            let _ = reply_sender.send(true);
        }
    }

    pub fn remove_mapping(&self, reply_sender: Sender<bool>, guest_addr: u64, len: u64) {
        debug!("remove_mapping: guest_addr={guest_addr:x}, len={len}");
        if let Err(error) = self.hvf_vm.ram_protection().check_mapping_mutation() {
            error!("Refusing tracked mapping removal: {error:?}");
            let _ = reply_sender.send(false);
            return;
        }
        if self
            .memory_domain
            .as_ref()
            .is_some_and(|domain| domain.with_external_mapping(|_| ()).is_err())
        {
            let _ = reply_sender.send(false);
            return;
        }
        if let Err(e) = self.hvf_vm.unmap_memory(guest_addr, len) {
            error!("Error removing memory map: {e:?}");
            let _ = reply_sender.send(false);
        } else {
            let _ = reply_sender.send(true);
        }
    }

    pub fn reclaim_state(&self) -> Arc<ReclaimState> {
        self.hvf_vm.reclaim_state()
    }

    pub fn configure_reclaim(&mut self, mem_info: &ArchMemoryInfo, requested: bool) -> Result<()> {
        let reclaim_state = self.hvf_vm.reclaim_state();
        let domain = self
            .memory_domain
            .as_ref()
            .ok_or(Error::VmSetup(hvf::Error::InvalidMemoryFault))?;
        let guest_mem = self
            .registered_memory
            .as_ref()
            .ok_or(Error::VmSetup(hvf::Error::InvalidMemoryFault))?;
        let layout =
            self.pending_reclaim
                .take()
                .ok_or(Error::VmSetup(hvf::Error::ReclaimState(
                    ReclaimStateError::AlreadyInitialized,
                )))?;
        let reason = match (domain.backing_kind(), domain.tracking_mode()) {
            (BackingKind::RestoredPrivate, Some(TrackingMode::Capture)) => {
                Some(ReclaimInhibition::RestoredPrivateMapping)
            }
            (_, Some(TrackingMode::Capture)) => Some(ReclaimInhibition::TrackedCapture),
            (BackingKind::Boot, Some(TrackingMode::Disabled)) => None,
            _ => return Err(Error::VmSetup(hvf::Error::InvalidMemoryFault)),
        };
        if let Some(reason) = reason {
            reclaim_state
                .initialize_inhibited(u64::from(domain.layout().granule()), reason)
                .map_err(|error| Error::VmSetup(hvf::Error::ReclaimState(error)))?;
            return Ok(());
        }
        self.hvf_vm
            .initialize_reclaim(layout)
            .map_err(Error::VmSetup)?;
        self.remapper =
            hvf::remap::HostMemoryRemapper::new(Arc::clone(&reclaim_state)).map(Arc::new);
        reclaim_state.set_policy_enabled(requested);
        if !requested {
            return Ok(());
        }
        let mut occupied = Vec::with_capacity(guest_mem.num_regions() + 1);
        occupied.push(
            arch::guest_memory::GuestRange::new(0, mem_info.ram_start_addr)
                .map_err(Error::ReclaimLayout)?,
        );
        for region in guest_mem.iter() {
            occupied.push(
                arch::guest_memory::GuestRange::new(region.start_addr().raw_value(), region.len())
                    .map_err(Error::ReclaimLayout)?,
            );
        }
        self.hvf_vm
            .qualify_reclaim(&occupied, guest_mem.clone())
            .map_err(Error::VmSetup)
    }

    /// Replaces the host pages backing a range of guest RAM with fresh anonymous memory, which
    /// gives them back to the system and leaves the range reading as zeroes. madvise() can't do
    /// this: it doesn't release the pages that the guest has written to.
    ///
    /// The range is replaced one block of `RECLAIM_BLOCK_SIZE` at a time, and has to be made of
    /// whole blocks: replacing part of a larger VM object leaves the pages of that part in
    /// memory, owned by no process. The hypervisor still unmaps and maps the range as a whole.
    ///
    /// Returns whether the pages were replaced. If they weren't, the range is mapped as before.
    /// An error means that it couldn't be mapped into the guest again.
    pub fn reclaim_memory(
        &self,
        guest_mem: &GuestMemoryMmap,
        guest_addr: u64,
        len: u64,
    ) -> Result<bool> {
        if self.registered_memory.is_some()
            || len == 0
            || !guest_addr.is_multiple_of(RECLAIM_BLOCK_SIZE)
            || !len.is_multiple_of(RECLAIM_BLOCK_SIZE)
        {
            warn!(
                "Not reclaiming memory that isn't made of whole blocks: guest_addr={guest_addr:x}, len={len}"
            );
            return Ok(false);
        }
        // A range that isn't within a single region of guest memory would make mmap() replace
        // whatever else the VMM has mapped after the region.
        let Ok(slice) = guest_mem.get_slice(GuestAddress(guest_addr), len as usize) else {
            warn!(
                "Not reclaiming memory outside of a single guest memory region: guest_addr={guest_addr:x}, len={len}"
            );
            return Ok(false);
        };
        let host_addr = slice.ptr_guard_mut().as_ptr();
        if let Err(e) = self.hvf_vm.unmap_memory(guest_addr, len) {
            error!("Error removing memory map: {e:?}");
            return Ok(false);
        }

        // SAFETY: the range is within one region of guest memory, so only guest memory is
        // replaced, and it stays mapped for the VMM's accesses.
        let reclaimed = match unsafe { map_fresh_blocks(host_addr, guest_addr, len) } {
            Ok(()) => true,
            Err(e) => {
                error!("Error replacing guest memory: {e}");
                false
            }
        };

        self.hvf_vm
            .map_memory(host_addr as u64, guest_addr, len, true)
            .map_err(Error::SetUserMemoryRegion)?;
        Ok(reclaimed)
    }
    #[cfg(test)]
    pub fn destroy(self) -> Result<()> {
        self.hvf_vm.destroy().map_err(Error::VmSetup)
    }
}

fn memory_mappings(guest_mem: &GuestMemoryMmap) -> Result<Vec<(u64, u64, u64)>> {
    guest_mem
        .iter()
        .map(|region| {
            let host_addr = guest_mem
                .get_host_address(region.start_addr())
                .map_err(Error::GuestMemoryMmap)?;
            Ok((
                host_addr as u64,
                region.start_addr().raw_value(),
                region.len(),
            ))
        })
        .collect()
}

/// Describes the workload RAM the balloon may release. File-backed RAM is
/// mapped but never registered, so reclaim stays inert for it.
pub(crate) fn build_reclaim_layout(
    guest_mem: &GuestMemoryMmap,
    mem_info: &ArchMemoryInfo,
) -> Result<RamLayout> {
    let granule = u64::try_from(mem_info.page_size)
        .map_err(|_| Error::ReclaimLayout(ReclaimError::InvalidAlignment))?;
    let ram_len = mem_info
        .ram_last_addr
        .checked_sub(mem_info.ram_start_addr)
        .filter(|len| *len > 0)
        .ok_or(Error::ReclaimLayout(ReclaimError::EmptyRange))?;
    let ram_start = GuestAddress(mem_info.ram_start_addr);
    let memory_region = guest_mem
        .find_region(ram_start)
        .ok_or(Error::ReclaimLayout(ReclaimError::NotRam))?;
    let region_end = memory_region
        .start_addr()
        .raw_value()
        .checked_add(memory_region.len())
        .ok_or(Error::ReclaimLayout(ReclaimError::AddressOverflow))?;
    if memory_region.start_addr() != ram_start || region_end != mem_info.ram_last_addr {
        return Err(Error::ReclaimLayout(ReclaimError::NotRam));
    }
    let host_addr = guest_mem
        .get_host_address(ram_start)
        .map_err(Error::GuestMemoryMmap)?;
    let mut layout = RamLayout::new(granule).map_err(Error::ReclaimLayout)?;
    if memory_region.file_offset().is_some() {
        return Ok(layout);
    }
    layout
        .register_region(
            RamRegion::new(
                mem_info.ram_start_addr,
                host_addr as u64,
                ram_len,
                RamPermissions::READ_WRITE_EXECUTE,
            )
            .map_err(Error::ReclaimLayout)?,
        )
        .map_err(Error::ReclaimLayout)?;
    Ok(layout)
}

/// Encapsulates configuration parameters for the guest vCPUS.
#[derive(Debug, Eq, PartialEq)]
pub struct VcpuConfig {
    /// Number of guest VCPUs.
    pub vcpu_count: u8,
    /// Enable hyperthreading in the CPUID configuration.
    pub ht_enabled: bool,
    /// CPUID template to use.
    pub cpu_template: Option<CpuFeaturesTemplate>,
}

// Using this for easier explicit type-casting to help IDEs interpret the code.
type VcpuCell = Cell<Option<*const Vcpu>>;

/// A wrapper around creating and using a kvm-based VCPU.
pub struct Vcpu {
    id: u8,
    ipa_size: u32,
    boot_entry_addr: u64,
    boot_receiver: Option<Receiver<CpuOn>>,
    boot_senders: Option<HashMap<u64, Sender<CpuOn>>>,
    fdt_addr: u64,
    mmio_bus: Option<devices::Bus>,
    #[cfg_attr(all(test, target_arch = "aarch64"), allow(unused))]
    exit_evt: EventFd,

    #[cfg(target_arch = "aarch64")]
    mpidr: u64,

    event_receiver: Receiver<VcpuEvent>,
    // The transmitting end of the events channel which will be given to the handler.
    event_sender: Option<Sender<VcpuEvent>>,
    // The receiving end of the responses channel which will be given to the handler.
    response_receiver: Option<Receiver<VcpuResponse>>,
    // The transmitting end of the responses channel owned by the vcpu side.
    response_sender: Sender<VcpuResponse>,

    vcpu_list: Arc<VcpuList>,
    reclaim_state: Arc<hvf::reclaim::ReclaimState>,
    nested_enabled: bool,
    resources: Option<hvf::HvfCpuResources>,
    memory_domain: Option<Arc<MemoryDomain>>,
    restore_prepared: bool,
}

impl Vcpu {
    pub fn retain_resources(&mut self, vm: &Vm) -> Result<()> {
        let domain = vm
            .memory_domain
            .as_ref()
            .ok_or(Error::VcpuResourcesMissing)?;
        let memory = vm
            .registered_memory
            .as_ref()
            .ok_or(Error::VcpuResourcesMissing)?;
        if !domain.matches_mapping(memory) {
            return Err(Error::VcpuResourcesMissing);
        }
        self.reclaim_state = vm.reclaim_state();
        self.resources = Some(vm.hvf_vm.cpu_resources());
        self.memory_domain = Some(Arc::clone(domain));
        Ok(())
    }
    thread_local!(static TLS_VCPU_PTR: VcpuCell = const { Cell::new(None) });

    /// Associates `self` with the current thread.
    ///
    /// It is a prerequisite to successfully run `init_thread_local_data()` before using
    /// `run_on_thread_local()` on the current thread.
    /// This function will return an error if there already is a `Vcpu` present in the TLS.
    fn init_thread_local_data(&mut self) -> Result<()> {
        Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| {
            if cell.get().is_some() {
                return Err(Error::VcpuTlsInit);
            }
            cell.set(Some(self as *const Vcpu));
            Ok(())
        })
    }

    /// Deassociates `self` from the current thread.
    ///
    /// Should be called if the current `self` had called `init_thread_local_data()` and
    /// now needs to move to a different thread.
    ///
    /// Fails if `self` was not previously associated with the current thread.
    fn reset_thread_local_data(&mut self) -> Result<()> {
        // Best-effort to clean up TLS. If the `Vcpu` was moved to another thread
        // _before_ running this, then there is nothing we can do.
        Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| {
            if let Some(vcpu_ptr) = cell.get()
                && std::ptr::eq(vcpu_ptr, self)
            {
                Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| cell.take());
                return Ok(());
            }
            Err(Error::VcpuTlsNotPresent)
        })
    }

    /// Registers a signal handler which makes use of TLS and kvm immediate exit to
    /// kick the vcpu running on the current thread, if there is one.
    pub fn register_kick_signal_handler() {
        /*
        extern "C" fn handle_signal(_: c_int, _: *mut siginfo_t, _: *mut c_void) {
            // This is safe because it's temporarily aliasing the `Vcpu` object, but we are
            // only reading `vcpu.fd` which does not change for the lifetime of the `Vcpu`.
            unsafe {
                let _ = Vcpu::run_on_thread_local(|_vcpu| {
                    vcpu.fd.set_kvm_immediate_exit(1);
                    fence(Ordering::Release);
                });
            }
        }
        */

        //register_signal_handler(sigrtmin() + VCPU_RTSIG_OFFSET, handle_signal)
        //    .expect("Failed to register vcpu signal handler");
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    pub fn new_aarch64(
        id: u8,
        ipa_size: u32,
        boot_entry_addr: GuestAddress,
        boot_receiver: Option<Receiver<CpuOn>>,
        exit_evt: EventFd,
        vcpu_list: Arc<VcpuList>,
        nested_enabled: bool,
    ) -> Result<Self> {
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        Ok(Vcpu {
            id,
            ipa_size,
            boot_entry_addr: boot_entry_addr.raw_value(),
            boot_receiver,
            boot_senders: None,
            fdt_addr: 0,
            mmio_bus: None,
            exit_evt,
            mpidr: id as u64,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
            vcpu_list,
            reclaim_state: Arc::new(hvf::reclaim::ReclaimState::new()),
            nested_enabled,
            resources: None,
            memory_domain: None,
            restore_prepared: false,
        })
    }

    /// Returns the cpu index as seen by the guest OS.
    pub fn cpu_index(&self) -> u8 {
        self.id
    }

    /// Gets the MPIDR register value.
    pub fn get_mpidr(&self) -> u64 {
        self.mpidr
    }

    /// Sets a MMIO bus for this vcpu.
    pub fn set_mmio_bus(&mut self, mmio_bus: devices::Bus) {
        self.mmio_bus = Some(mmio_bus);
    }

    pub fn set_boot_senders(&mut self, boot_senders: HashMap<u64, Sender<CpuOn>>) {
        self.boot_senders = Some(boot_senders);
    }

    /// Configures an aarch64 specific vcpu.
    ///
    /// # Arguments
    ///
    /// * `guest_mem` - The guest memory used by this microvm.
    pub fn configure_aarch64(&mut self, mem_info: &ArchMemoryInfo) -> Result<()> {
        self.fdt_addr = mem_info.fdt_addr;

        Ok(())
    }
    pub fn prepare_restore(&mut self, state: &hvf::state::CpuState) -> Result<()> {
        state
            .validate()
            .map_err(|error| Error::VmSetup(hvf::Error::ExecutionState(error)))?;
        if state.logical_id != self.id || self.nested_enabled {
            return Err(Error::VmSetup(hvf::Error::ExecutionState(
                hvf::state::StateError("restore CPU identity or nested profile"),
            )));
        }
        self.mpidr = state.mpidr;
        self.restore_prepared = true;
        Ok(())
    }

    /// Moves the vcpu to its own thread and constructs a VcpuHandle.
    /// The handle can be used to control the remote vcpu.
    pub fn start_threaded(mut self) -> Result<VcpuHandle> {
        if self.resources.is_some() {
            return self.start_managed();
        }
        if self.restore_prepared {
            return Err(Error::VcpuResourcesMissing);
        }
        let event_sender = self.event_sender.take().ok_or(Error::VcpuChannelClosed)?;
        let response_receiver = self
            .response_receiver
            .take()
            .ok_or(Error::VcpuChannelClosed)?;
        let (init_tls_sender, init_tls_receiver) = unbounded();

        let vcpu_thread = thread::Builder::new()
            .name(format!("fc_vcpu {}", self.cpu_index()))
            .spawn(move || {
                self.init_thread_local_data()
                    .expect("Cannot cleanly initialize vcpu TLS.");

                self.run(init_tls_sender);
            })
            .map_err(Error::VcpuSpawn)?;

        let hvf_id = init_tls_receiver
            .recv()
            .expect("Error waiting for TLS initialization.");

        Ok(VcpuHandle::new(
            event_sender,
            response_receiver,
            hvf_id,
            vcpu_thread,
        ))
    }
    fn start_managed(mut self) -> Result<VcpuHandle> {
        if self.resources.is_none()
            || self
                .memory_domain
                .as_ref()
                .is_none_or(|domain| domain.tracking_mode().is_none())
        {
            return Err(Error::VcpuResourcesMissing);
        }
        let (event_sender, commands) = unbounded();
        let (acks, control_receiver) = unbounded();
        let response_receiver = self
            .response_receiver
            .take()
            .ok_or(Error::VcpuChannelClosed)?;
        let (ready_sender, ready_receiver) = unbounded();
        let cpu_id = self.id;
        let vcpu_thread = thread::Builder::new()
            .name(format!("fc_vcpu {}", self.cpu_index()))
            .spawn(move || self.run_managed(ready_sender, commands, acks))
            .map_err(Error::VcpuSpawn)?;
        let (hvf_id, startup_error) = ready_receiver.recv().unwrap_or_else(|_| {
            (
                None,
                Some("HVF vCPU initialization channel closed".to_owned()),
            )
        });
        Ok(VcpuHandle {
            response_receiver,
            port: CommandPort::Owned(OwnedCpu {
                event_sender,
                control_receiver,
                hvf_id,
                cpu_id,
                startup_error,
                vcpu_thread: Some(vcpu_thread),
            }),
        })
    }

    /// Returns error or enum specifying whether emulation was handled or interrupted.
    fn run_emulation(&mut self, hvf_vcpu: &mut HvfVcpu) -> Result<VcpuEmulation> {
        let vcpuid = hvf_vcpu.id();

        match hvf_vcpu.run(self.vcpu_list.clone(), &self.reclaim_state) {
            Ok(exit) => match exit {
                VcpuExit::Breakpoint => {
                    debug!("vCPU {vcpuid} breakpoint");
                    Ok(VcpuEmulation::Interrupted)
                }
                VcpuExit::Canceled => {
                    debug!("vCPU {vcpuid} canceled");
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::CpuOn(mpidr, entry, context_id) => {
                    debug!("CpuOn: mpidr=0x{mpidr:x} entry=0x{entry:x} context_id={context_id}");
                    if let Some(boot_senders) = &self.boot_senders {
                        if let Some(sender) = boot_senders.get(&mpidr) {
                            sender
                                .send(CpuOn {
                                    entry,
                                    context: context_id,
                                })
                                .map_err(|_| Error::VcpuChannelClosed)?;
                        }
                    } else {
                        error!("CpuOn request coming from an unexpected vCPU={}", self.id);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::HypervisorCall => {
                    debug!("vCPU {vcpuid} HVC");
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::MmioRead(addr, data) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        debug!("vCPU {vcpuid} MMIO read 0x{addr:x}");
                        mmio_bus.read(vcpuid, addr, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::MmioWrite(addr, data) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        mmio_bus.write(vcpuid, addr, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::MemoryRetry => Ok(VcpuEmulation::Handled),
                VcpuExit::PsciHandled => {
                    debug!("vCPU {vcpuid} PSCI");
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::SecureMonitorCall => {
                    debug!("vCPU {vcpuid} SMC");
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::Reset => {
                    info!("vCPU {vcpuid} received reset signal");
                    Ok(VcpuEmulation::Reset)
                }
                VcpuExit::Shutdown => {
                    info!("vCPU {vcpuid} received shutdown signal");
                    Ok(VcpuEmulation::Stopped)
                }
                VcpuExit::SystemRegister => {
                    debug!("vCPU {vcpuid} accessed a system register");
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::VtimerActivated => {
                    debug!("vCPU {vcpuid} VtimerActivated");
                    self.vcpu_list.set_vtimer_irq(vcpuid);
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::WaitForEvent => {
                    debug!("vCPU {vcpuid} WaitForEvent");
                    Ok(VcpuEmulation::WaitForEvent)
                }
                VcpuExit::WaitForEventExpired => {
                    debug!("vCPU {vcpuid} WaitForEventExpired");
                    Ok(VcpuEmulation::WaitForEventExpired)
                }
                VcpuExit::WaitForEventTimeout(duration) => {
                    debug!("vCPU {vcpuid} WaitForEventTimeout timeout={duration:?}");
                    Ok(VcpuEmulation::WaitForEventTimeout(duration))
                }
            },
            Err(error) => {
                error!("Error running HVF vCPU {vcpuid}: {error:?}");
                Err(Error::VcpuRun(error))
            }
        }
    }
    /// Main loop of the vCPU thread.
    pub fn run(&mut self, init_tls_sender: Sender<u64>) {
        let mut hvf_vcpu =
            HvfVcpu::new(self.mpidr, self.nested_enabled).expect("Can't create HVF vCPU");
        let hvf_vcpuid = hvf_vcpu.id();

        let (wfe_sender, wfe_receiver) = unbounded();
        if let Err(error) = self
            .vcpu_list
            .register_owner(self.id, hvf_vcpuid, wfe_sender)
        {
            error!("Cannot register vCPU {}: {error}", self.id);
            return;
        }

        // Report the HVF-assigned vCPU id (creation order is not deterministic)
        // so the coordinator can break this vCPU out of HVF to pause it.
        init_tls_sender
            .send(hvf_vcpuid)
            .expect("Cannot notify vcpu TLS initialization.");

        let start = if let Some(boot_receiver) = &self.boot_receiver {
            let Ok(start) = boot_receiver.recv() else {
                return;
            };
            start
        } else {
            CpuOn {
                entry: self.boot_entry_addr,
                context: self.fdt_addr,
            }
        };
        if let Err(error) = hvf_vcpu
            .set_ipa_size(self.ipa_size)
            .and_then(|()| hvf_vcpu.set_initial_state(start.entry, start.context))
        {
            error!("Cannot initialize vCPU {hvf_vcpuid}: {error}");
            self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
            return;
        }
        loop {
            // An out-of-band pause request breaks the vCPU out of HVF via
            // `vcpu_request_exit` (-> Canceled), so we observe it here between
            // guest runs and freeze on this thread, where the HvfVcpu lives.
            if let Ok(VcpuEvent::Pause) = self.event_receiver.try_recv() {
                self.pause_and_park(&hvf_vcpu);
            }
            match self.run_emulation(&mut hvf_vcpu) {
                // Emulation ran successfully, continue.
                Ok(VcpuEmulation::Handled) => (),
                // Emulation was interrupted by a breakpoint.
                Ok(VcpuEmulation::Interrupted) => self.wait_for_resume(),
                // Wait for an external event.
                Ok(VcpuEmulation::WaitForEvent) => {
                    self.wait_for_event(hvf_vcpuid, &wfe_receiver, None, &hvf_vcpu)
                }
                Ok(VcpuEmulation::WaitForEventExpired) => (),
                Ok(VcpuEmulation::WaitForEventTimeout(timeout)) => {
                    self.wait_for_event(hvf_vcpuid, &wfe_receiver, Some(timeout), &hvf_vcpu)
                }
                Ok(VcpuEmulation::Reset) => {
                    self.exit(VcpuResponse::Reset);
                    break;
                }
                // The guest was halted.
                Ok(VcpuEmulation::Stopped) => {
                    self.exit(VcpuResponse::Exited(FC_EXIT_CODE_OK));
                    break;
                }
                // Emulation errors lead to vCPU exit.
                Err(_) => {
                    self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                    break;
                }
            }
        }
    }

    /// Park until woken by a device IRQ (`receiver`), the optional vtimer
    /// `timeout`, or an out-of-band [`VcpuEvent::Pause`]. Watching the pause
    /// channel here too is load-bearing: an idle vCPU blocks in this recv (not
    /// in HVF), so `vcpu_request_exit` can't break it out — without this arm a
    /// pause request would hang forever.
    fn wait_for_event(
        &mut self,
        hvf_vcpuid: u64,
        receiver: &Receiver<u32>,
        timeout: Option<Duration>,
        hvf_vcpu: &HvfVcpu,
    ) {
        if !self.vcpu_list.should_wait(hvf_vcpuid) {
            return;
        }
        let paused = if let Some(timeout) = timeout {
            select! {
                recv(receiver) -> r => { r.expect("WFE channel closed unexpectedly"); false }
                recv(self.event_receiver) -> ev => matches!(ev, Ok(VcpuEvent::Pause)),
                recv(after(timeout)) -> _ => false,
            }
        } else {
            select! {
                recv(receiver) -> r => { r.expect("WFE channel closed unexpectedly"); false }
                recv(self.event_receiver) -> ev => matches!(ev, Ok(VcpuEvent::Pause)),
            }
        };
        if paused {
            self.pause_and_park(hvf_vcpu);
        }
    }

    fn wait_for_resume(&mut self) {}

    /// Freeze this vCPU in response to a `Pause` event and block until `Resume`,
    /// which carries the paused tick count. Advancing the vtimer offset by it
    /// keeps the guest's CNTVCT continuous so armed timers don't fire en masse
    /// to catch up the gap. The coordinator computes the tick count once for the
    /// whole VM, so multi-vCPU offsets stay in lockstep.
    fn pause_and_park(&mut self, hvf_vcpu: &HvfVcpu) {
        self.response_sender
            .send(VcpuResponse::Paused)
            .expect("failed to send Paused status");
        loop {
            match self.event_receiver.recv() {
                Ok(VcpuEvent::Resume(paused_ticks)) => {
                    hvf_vcpu
                        .set_vtimer_offset(hvf_vcpu.vtimer_offset().wrapping_add(paused_ticks))
                        .unwrap_or_else(|e| {
                            panic!("vCPU {} vtimer advance failed: {e:?}", self.id)
                        });
                    self.response_sender
                        .send(VcpuResponse::Resumed)
                        .expect("failed to send Resumed status");
                    return;
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }

    fn run_managed(
        &mut self,
        ready_sender: Sender<(Option<u64>, Option<String>)>,
        commands: Receiver<CpuCommand>,
        acks: Sender<CpuAck>,
    ) {
        let Some(resources) = &self.resources else {
            let _ = ready_sender.send((None, Some("HVF vCPU resources missing".to_owned())));
            return;
        };
        let protection = resources.ram_protection();
        let mut hvf_vcpu = match HvfVcpu::with_protection(self.nested_enabled, protection) {
            Ok(cpu) => cpu,
            Err(error) => {
                let _ = ready_sender.send((None, Some(format!("CPU {} create: {error}", self.id))));
                self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                return;
            }
        };
        let hvf_id = hvf_vcpu.id();
        let (wfe_sender, wfe_receiver) = unbounded();
        if let Err(error) = self.vcpu_list.register_owner(self.id, hvf_id, wfe_sender) {
            let _ = ready_sender.send((Some(hvf_id), Some(error.to_string())));
            return;
        }
        let mut initialized = self.boot_receiver.is_none();
        let startup_error = hvf_vcpu
            .initialize(self.mpidr)
            .and_then(|()| hvf_vcpu.set_ipa_size(self.ipa_size))
            .and_then(|()| {
                if initialized && !self.restore_prepared {
                    hvf_vcpu.set_initial_state(self.boot_entry_addr, self.fdt_addr)
                } else {
                    Ok(())
                }
            })
            .err()
            .map(|error| format!("CPU {} initialize: {error}", self.id));
        let mut terminal_fault = startup_error.clone();
        let _ = ready_sender.send((Some(hvf_id), startup_error));
        let mut parked = true;
        let mut key = BarrierKey {
            operation: OperationId(0),
            generation: BarrierGeneration(0),
        };
        let mut timer_plan = hvf::VtimerResume::new(hvf_vcpu.vtimer_offset());
        let mut prepared = None;
        let mut completion_failed = false;
        let mut waiting: Option<Option<Duration>> = None;
        let framework = match &self.resources {
            Some(resources) => resources.framework(),
            None => return,
        };
        let mut captured: Option<Arc<CpuExecutionState>> = None;
        let mut installed: Option<Arc<CpuExecutionInput>> = None;
        let mut installed_time: Option<(BarrierKey, Arc<CpuExecutionInput>)> = None;
        let mut pending_cpu_on: Option<CpuOn> = None;
        let mut capture_request: Option<RequestId> = None;

        loop {
            let command = match commands.try_recv() {
                Ok(command) => Some(command),
                Err(TryRecvError::Disconnected) => {
                    if let Err(error) = hvf_vcpu.destroy() {
                        log::error!("CPU {} disconnected cleanup: {error}", self.id);
                        thread::park();
                        continue;
                    }
                    return;
                }
                Err(TryRecvError::Empty) if parked => commands.recv().ok(),
                Err(TryRecvError::Empty) if !initialized && pending_cpu_on.is_some() => {
                    if let Some(start) = pending_cpu_on.take() {
                        match hvf_vcpu
                            .set_initial_state(start.entry, self.fdt_addr)
                            .and_then(|()| hvf_vcpu.write_reg(0, start.context))
                        {
                            Ok(()) => initialized = true,
                            Err(error) => {
                                parked = true;
                                terminal_fault = Some(error.to_string());
                            }
                        }
                    }
                    None
                }
                Err(TryRecvError::Empty) if !initialized => {
                    let boot = self.boot_receiver.as_ref().cloned().unwrap_or_else(never);
                    select! {
                        recv(commands) -> command => command.ok(),
                        recv(boot) -> entry => {
                            match entry {
                                Ok(start) => match hvf_vcpu.set_initial_state(start.entry, self.fdt_addr)
                                    .and_then(|()| hvf_vcpu.write_reg(0, start.context)) {
                                    Ok(()) => initialized = true,
                                    Err(error) => {
                                        log::error!("CPU {} CPU_ON: {error}", self.id);
                                        parked = true;
                                        completion_failed = true;
                                        terminal_fault = Some(error.to_string());
                                        self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                                    }
                                },
                                Err(_) => {
                                    parked = true;
                                    completion_failed = true;
                                    terminal_fault = Some("HVF CPU_ON channel closed".to_owned());
                                    self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                                }
                            }
                            None
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    if let Some(timeout) = waiting
                        && self.vcpu_list.should_wait(hvf_id)
                    {
                        let timer = timeout.map(after).unwrap_or_else(never);
                        let started = Instant::now();
                        select! {
                            recv(commands) -> command => {
                                if let Some(Some(remaining)) = waiting.as_mut() {
                                    *remaining = remaining.saturating_sub(started.elapsed());
                                }
                                command.ok()
                            },
                            recv(wfe_receiver) -> wake => {
                                waiting = None;
                                if wake.is_err() {
                                    parked = true;
                                    completion_failed = true;
                                    terminal_fault = Some("HVF WFE channel closed".to_owned());
                                    self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                                }
                                None
                            },
                            recv(timer) -> _ => { waiting = None; None }
                        }
                    } else {
                        waiting = None;
                        None
                    }
                }
            };
            if let Some(mut command) = command {
                let ack_kind = match command.kind {
                    CpuCommandKind::Park => CpuAckKind::Parked,
                    CpuCommandKind::PrepareResume { .. } => CpuAckKind::Prepared,
                    CpuCommandKind::Release => CpuAckKind::Released,
                    CpuCommandKind::Stop => CpuAckKind::Stopped,
                    CpuCommandKind::CaptureExecution => CpuAckKind::Captured,
                    CpuCommandKind::InstallExecution => CpuAckKind::Installed,
                    CpuCommandKind::PrepareExecutionTime => CpuAckKind::TimePrepared,
                };
                let mut stopped = false;
                let mut execution = None;
                let mut execution_mutated = false;
                let authority = if matches!(
                    command.kind,
                    CpuCommandKind::CaptureExecution
                        | CpuCommandKind::InstallExecution
                        | CpuCommandKind::PrepareExecutionTime
                ) {
                    self.memory_domain
                        .as_ref()
                        .ok_or_else(|| {
                            "HVF native effects lack the retained memory domain".to_owned()
                        })
                        .and_then(|domain| {
                            if domain.tracking_mode() != Some(TrackingMode::Capture) {
                                return Err(
                                    "HVF native effects require tracked capture memory".to_owned()
                                );
                            }
                            command
                                .native_effects
                                .as_ref()
                                .ok_or_else(|| "HVF native effects lack authority".to_owned())?
                                .validate_domain(domain)
                                .map_err(|error| error.to_string())
                        })
                } else {
                    Ok(())
                };
                let outcome = authority.and_then(|()| match command.kind {
                    CpuCommandKind::Stop => {
                        parked = true;
                        hvf_vcpu
                            .destroy()
                            .map(|()| stopped = true)
                            .map_err(|error| error.to_string())
                    }
                    CpuCommandKind::Park => {
                        if command.barrier.key == key && !parked
                            || command.barrier.key != key
                                && command.barrier.key.generation.0 <= key.generation.0
                        {
                            Err("stale or foreign HVF park key".to_owned())
                        } else {
                            parked = true;
                            match hvf_vcpu.finish_pending_emulation() {
                                Ok(()) => {
                                    completion_failed = false;
                                    if key != command.barrier.key {
                                        key = command.barrier.key;
                                        timer_plan =
                                            hvf::VtimerResume::new(hvf_vcpu.vtimer_offset());
                                        prepared = None;
                                        captured = None;
                                        installed_time = None;
                                        capture_request = None;
                                    }
                                    if let Some(error) = &terminal_fault {
                                        Err(error.clone())
                                    } else {
                                        Ok(())
                                    }
                                }
                                Err(error) => {
                                    completion_failed = true;
                                    Err(error.to_string())
                                }
                            }
                        }
                    }
                    CpuCommandKind::PrepareResume { paused_ticks } => {
                        if !parked
                            || key.generation != command.barrier.key.generation
                            || completion_failed
                            || terminal_fault.is_some()
                            || self.restore_prepared && installed.is_none()
                        {
                            Err("HVF CPU is not parked at the requested key".to_owned())
                        } else {
                            match hvf::state::resume_time_action(
                                captured.is_some(),
                                &command.barrier.key,
                                installed_time.as_ref().map(|(key, _)| key),
                                prepared.as_ref(),
                                paused_ticks,
                            )
                            .map_err(|error| error.to_string())
                            {
                                Ok(hvf::state::ResumeTimeAction::RetainInstalledExecution) => {
                                    Ok(())
                                }
                                Ok(hvf::state::ResumeTimeAction::PrepareOrdinaryOffset) => {
                                    timer_plan.prepare(paused_ticks).and_then(|target| {
                                        hvf_vcpu
                                            .set_vtimer_offset(target)
                                            .map(|()| prepared = Some(command.barrier.key))
                                            .map_err(|error| error.to_string())
                                    })
                                }
                                Err(error) => Err(error),
                            }
                        }
                    }
                    CpuCommandKind::Release => {
                        if !parked
                            || completion_failed
                            || terminal_fault.is_some()
                            || self.restore_prepared && installed.is_none()
                            || prepared != Some(command.barrier.key)
                        {
                            Err("HVF release lacks exact completed preparation".to_owned())
                        } else {
                            parked = false;
                            Ok(())
                        }
                    }
                    CpuCommandKind::CaptureExecution => {
                        if !parked
                            || key.generation != command.barrier.key.generation
                            || captured.is_none() && key != command.barrier.key
                            || completion_failed
                            || terminal_fault.is_some()
                        {
                            Err("HVF capture requires the exact completed pause".to_owned())
                        } else if let Some(state) = &captured {
                            if capture_request == Some(command.request) {
                                execution = Some(state.clone());
                                Ok(())
                            } else {
                                prepared = None;
                                installed_time = None;
                                hvf_vcpu
                                    .fence_execution_time()
                                    .map_err(|error| error.to_string())
                                    .map(|()| {
                                        capture_request = Some(command.request);
                                        execution = Some(state.clone());
                                    })
                            }
                        } else {
                            let disposition = if !initialized {
                                CpuDisposition::Offline
                            } else if waiting.is_some() {
                                CpuDisposition::Waiting
                            } else {
                                CpuDisposition::Runnable
                            };
                            self.vcpu_list
                                .capture_execution_state(self.id, disposition)
                                .map_err(|error| error.to_string())
                                .and_then(|mut software| {
                                    if !initialized
                                        && pending_cpu_on.is_none()
                                        && let Some(boot) = &self.boot_receiver
                                    {
                                        match boot.try_recv() {
                                            Ok(start) => pending_cpu_on = Some(start),
                                            Err(TryRecvError::Empty) => {}
                                            Err(TryRecvError::Disconnected) => {
                                                return Err("HVF CPU_ON channel closed".to_owned());
                                            }
                                        }
                                    }
                                    software.cpu_on = pending_cpu_on;
                                    hvf_vcpu
                                        .capture_execution_state(self.id, software, &framework)
                                        .map_err(|error| error.to_string())
                                })
                                .and_then(|state| {
                                    let state = Arc::new(CpuExecutionState::Hvf(state));
                                    captured = Some(state.clone());
                                    hvf_vcpu
                                        .fence_execution_time()
                                        .map_err(|error| error.to_string())
                                        .map(|()| {
                                            capture_request = Some(command.request);
                                            execution = Some(state);
                                        })
                                })
                        }
                    }
                    CpuCommandKind::InstallExecution => {
                        if !parked || !self.restore_prepared || terminal_fault.is_some() {
                            Err("HVF install requires a fresh fenced restore".to_owned())
                        } else if installed.is_some() {
                            if installed == command.execution && command.barrier.key == key {
                                Ok(())
                            } else {
                                Err("HVF install key/payload changed".to_owned())
                            }
                        } else {
                            match command.execution.as_deref() {
                                Some(CpuExecutionInput::Install(CpuExecutionState::Hvf(state)))
                                    if state.logical_id == self.id && state.mpidr == self.mpidr =>
                                {
                                    execution_mutated = true;
                                    hvf_vcpu
                                        .install_execution_state(
                                            state,
                                            state.timer.offset,
                                            &framework,
                                        )
                                        .map_err(|error| error.to_string())
                                        .and_then(|()| {
                                            self.vcpu_list
                                                .install_execution_state(self.id, &state.software)
                                                .map_err(|error| error.to_string())
                                        })
                                        .map(|()| {
                                            initialized = state.software.disposition
                                                != CpuDisposition::Offline;
                                            waiting = (state.software.disposition
                                                == CpuDisposition::Waiting)
                                                .then_some(None);
                                            pending_cpu_on = state.software.cpu_on;
                                            captured = Some(Arc::new(CpuExecutionState::Hvf(
                                                state.clone(),
                                            )));
                                            installed = command.execution.clone();
                                            key = command.barrier.key;
                                        })
                                }
                                _ => Err("HVF install payload/backend mismatch".to_owned()),
                            }
                        }
                    }
                    CpuCommandKind::PrepareExecutionTime => {
                        if !parked
                            || completion_failed
                            || terminal_fault.is_some()
                            || command.barrier.key.generation != key.generation
                        {
                            Err("HVF time preparation requires a fenced CPU".to_owned())
                        } else if let Some((previous_key, previous)) = &installed_time {
                            if *previous_key == command.barrier.key
                                && Some(previous) == command.execution.as_ref()
                            {
                                Ok(())
                            } else {
                                Err("HVF time preparation key/payload changed".to_owned())
                            }
                        } else {
                            match command.execution.as_deref() {
                                Some(CpuExecutionInput::PrepareTime(CpuTimePlan::Hvf(plan)))
                                    if plan.logical_id == self.id
                                        && matches!(captured.as_deref(),
                                            Some(CpuExecutionState::Hvf(state))
                                                if state.timer == plan.timer) =>
                                {
                                    execution_mutated = true;
                                    hvf_vcpu
                                        .prepare_execution_time(&plan.timer, plan.absolute_offset)
                                        .map_err(|error| error.to_string())
                                        .map(|()| {
                                            prepared = Some(command.barrier.key);
                                            if waiting.is_some() {
                                                waiting = Some(
                                                    hvf_vcpu.execution_timer_wait(&plan.timer),
                                                );
                                            }
                                            if let Some(input) = &command.execution {
                                                installed_time =
                                                    Some((command.barrier.key, input.clone()));
                                            }
                                        })
                                }
                                _ => Err("HVF time payload/backend mismatch".to_owned()),
                            }
                        }
                    }
                });
                if outcome.is_err() && execution_mutated {
                    terminal_fault = outcome.as_ref().err().cloned();
                }
                drop(command.native_effects.take());
                let _ = acks.send(CpuAck {
                    request: command.request,
                    key: command.barrier.key,
                    cpu_id: self.id,
                    kind: ack_kind,
                    result: outcome,
                    execution,
                });
                if stopped {
                    return;
                }
                continue;
            }
            if parked || !initialized || waiting.is_some() {
                continue;
            }
            match self.run_emulation(&mut hvf_vcpu) {
                Ok(VcpuEmulation::Handled | VcpuEmulation::WaitForEventExpired) => {}
                Ok(VcpuEmulation::WaitForEvent) => waiting = Some(None),
                Ok(VcpuEmulation::WaitForEventTimeout(timeout)) => waiting = Some(Some(timeout)),
                Ok(reason @ (VcpuEmulation::Stopped | VcpuEmulation::Reset)) => {
                    match hvf_vcpu.destroy() {
                        Ok(()) => {
                            self.exit(if matches!(reason, VcpuEmulation::Reset) {
                                VcpuResponse::Reset
                            } else {
                                VcpuResponse::Exited(FC_EXIT_CODE_OK)
                            });
                            return;
                        }
                        Err(error) => {
                            log::error!("CPU {} shutdown: {error}", self.id);
                            terminal_fault = Some(error.to_string());
                        }
                    }
                    parked = true;
                    completion_failed = true;
                }
                outcome @ (Ok(VcpuEmulation::Interrupted) | Err(_)) => {
                    parked = true;
                    completion_failed = true;
                    terminal_fault = Some(match outcome {
                        Err(error) => error.to_string(),
                        _ => "HVF guest breakpoint".to_owned(),
                    });
                    self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                }
            }
        }
    }

    fn exit(&mut self, response: VcpuResponse) {
        let _ = self.response_sender.send(response);

        if let Err(e) = self.exit_evt.write(1) {
            error!("Failed signaling vcpu exit event: {e}");
        }
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        let _ = self.reset_thread_local_data();
    }
}

#[derive(Debug)]
/// List of events that the Vcpu can receive.
pub enum VcpuEvent {
    /// Pause the Vcpu.
    Pause,
    /// Resume the Vcpu, advancing its vtimer offset by this many host ticks
    /// (the wall-clock time the VM spent paused). The coordinator sends the
    /// same value to every vCPU so their counters stay synchronized.
    Resume(u64),
}

#[derive(Debug, Eq, PartialEq)]
/// List of responses that the Vcpu reports.
pub enum VcpuResponse {
    /// Vcpu is paused.
    Paused,
    /// Vcpu is resumed.
    Resumed,
    /// Vcpu is stopped.
    Exited(u8),
    /// The guest asked for a reset.
    Reset,
}

/// Wrapper over Vcpu that hides the underlying interactions with the Vcpu thread.

pub struct VcpuHandle {
    port: CommandPort,
    response_receiver: Receiver<VcpuResponse>,
}

enum CommandPort {
    Queued {
        event_sender: Sender<VcpuEvent>,
        hvf_id: u64,
    },
    Owned(OwnedCpu),
}

impl VcpuHandle {
    pub fn new(
        event_sender: Sender<VcpuEvent>,
        response_receiver: Receiver<VcpuResponse>,
        hvf_id: u64,
        _vcpu_thread: thread::JoinHandle<()>,
    ) -> Self {
        Self {
            port: CommandPort::Queued {
                event_sender,
                hvf_id,
            },
            response_receiver,
        }
    }

    pub fn hvf_id(&self) -> Result<u64> {
        match self.port {
            CommandPort::Queued { hvf_id, .. } => Ok(hvf_id),
            CommandPort::Owned(_) => Err(Error::VcpuChannelClosed),
        }
    }

    pub fn send_event(&self, event: VcpuEvent) -> Result<()> {
        let CommandPort::Queued { event_sender, .. } = &self.port else {
            return Err(Error::VcpuChannelClosed);
        };
        event_sender
            .send(event)
            .map_err(|_| Error::VcpuChannelClosed)
    }

    pub fn send_control(&self, command: CpuCommand) -> CpuSubmission {
        match &self.port {
            CommandPort::Owned(cpu) => cpu.send_control(command),
            CommandPort::Queued { .. } => {
                CpuSubmission::Rejected("vCPU uses queued control".into())
            }
        }
    }
    pub fn try_control_ack(&self) -> std::result::Result<Option<CpuAck>, String> {
        self.owned()?.try_control_ack()
    }

    pub fn is_finished(&self) -> bool {
        self.owned().is_ok_and(OwnedCpu::is_finished)
    }

    fn owned(&self) -> std::result::Result<&OwnedCpu, String> {
        match &self.port {
            CommandPort::Owned(cpu) => Ok(cpu),
            CommandPort::Queued { .. } => Err("vCPU uses queued control".into()),
        }
    }
    pub fn reap(&mut self) -> std::result::Result<bool, String> {
        match &mut self.port {
            CommandPort::Owned(cpu) => cpu.reap(),
            CommandPort::Queued { .. } => Err("vCPU uses queued control".into()),
        }
    }
    pub fn response_receiver(&self) -> &Receiver<VcpuResponse> {
        &self.response_receiver
    }
}
struct OwnedCpu {
    event_sender: Sender<CpuCommand>,
    control_receiver: Receiver<CpuAck>,
    hvf_id: Option<u64>,
    cpu_id: u8,
    startup_error: Option<String>,
    vcpu_thread: Option<thread::JoinHandle<()>>,
}

impl OwnedCpu {
    pub fn send_control(&self, command: CpuCommand) -> CpuSubmission {
        if let Some(error) = &self.startup_error
            && command.kind != CpuCommandKind::Stop
        {
            return CpuSubmission::Rejected(error.clone());
        }
        if self.event_sender.send(command).is_err() {
            return CpuSubmission::Rejected("HVF vCPU command channel closed".to_owned());
        }
        let kick_error = self.hvf_id.and_then(|id| {
            hvf::vcpu_request_exit(id)
                .err()
                .map(|error| error.to_string())
        });
        CpuSubmission::Accepted { kick_error }
    }

    pub fn try_control_ack(&self) -> std::result::Result<Option<CpuAck>, String> {
        match self.control_receiver.try_recv() {
            Ok(ack) => Ok(Some(ack)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("HVF CPU ACK channel closed".to_owned()),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.vcpu_thread
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
    }

    pub fn reap(&mut self) -> std::result::Result<bool, String> {
        if !self.is_finished() {
            return Ok(false);
        }
        if let Some(thread) = self.vcpu_thread.take() {
            thread
                .join()
                .map_err(|_| "HVF vCPU owner thread panicked".to_owned())?;
        }
        Ok(true)
    }
}

impl Drop for OwnedCpu {
    fn drop(&mut self) {
        let Some(thread) = self.vcpu_thread.take() else {
            return;
        };
        if !thread.is_finished() {
            let _ = self.event_sender.send(CpuCommand {
                request: RequestId(u64::MAX),
                barrier: polly::event_manager::BarrierRequest {
                    key: BarrierKey {
                        operation: OperationId(0),
                        generation: BarrierGeneration(0),
                    },
                    deadline: Instant::now(),
                },
                kind: CpuCommandKind::Stop,
                execution: None,
                native_effects: None,
            });
            if let Some(id) = self.hvf_id
                && let Err(error) = hvf::vcpu_request_exit(id)
            {
                log::error!("CPU {} final stop wake: {error}", self.cpu_id);
            }
        }
        if thread.join().is_err() {
            log::error!(
                "CPU {} owner thread panicked during final stop",
                self.cpu_id
            );
        }
    }
}

enum VcpuEmulation {
    Handled,
    Interrupted,
    Reset,
    Stopped,
    WaitForEvent,
    WaitForEventExpired,
    WaitForEventTimeout(Duration),
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "x86_64")]
    use crossbeam_channel::RecvTimeoutError;
    use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
    #[cfg(target_arch = "x86_64")]
    use std::time::Duration;

    use crate::vmm::macos::vm_map;
    use crate::vmm::macos::vstate::*;
    use arch::aarch64::layout::DRAM_MEM_START_EFI;
    use devices::legacy::VcpuList;
    use hvf::reclaim::ReclaimStateError;
    use std::collections::HashSet;
    use vm_memory::FileOffset;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    /// The tests don't run the vCPUs, so any IPA size that HVF supports will do.
    const TEST_IPA_SIZE: u32 = 36;

    // Auxiliary function being used throughout the tests.
    // Does NOT create a real HVF VM — Vcpu::new_aarch64 and most vcpu methods
    // work without one, keeping tests free from the one-VM-per-process limit.
    fn setup_vcpu(mem_size: usize) -> (Vcpu, GuestMemoryMmap) {
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let exit_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap();
        let vcpu_list = Arc::new(VcpuList::new(1));
        let vcpu = Vcpu::new_aarch64(
            1,
            TEST_IPA_SIZE,
            GuestAddress(0),
            None,
            exit_evt,
            vcpu_list,
            false,
        )
        .unwrap();
        (vcpu, gm)
    }

    #[test]
    fn test_set_mmio_bus() {
        let (mut vcpu, _) = setup_vcpu(0x1000);
        assert!(vcpu.mmio_bus.is_none());
        vcpu.set_mmio_bus(devices::Bus::new());
        assert!(vcpu.mmio_bus.is_some());
    }

    /// HVF has one VM per process, and Vm doesn't destroy it, so the tests that need one share it.
    fn test_vm() -> MutexGuard<'static, Vm> {
        static VM: LazyLock<Mutex<Vm>> = LazyLock::new(|| {
            Mutex::new(
                Vm::new(&mut arch::ArchMemoryInfo::default(), false).expect("Cannot create new vm"),
            )
        });
        VM.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn test_vm_memory_init() {
        let mut vm = test_vm();

        // Use a realistic guest physical address; hv_vm_map rejects GPA 0.
        let gm = GuestMemoryMmap::from_ranges(&[(
            GuestAddress(DRAM_MEM_START_EFI),
            0x20_0000, // 2 MB
        )])
        .unwrap();
        vm.memory_init(&gm).expect("memory_init failed");
    }

    #[test]
    fn test_configure_vcpu() {
        // configure_aarch64 only sets fdt_addr — no HVF VM needed.
        let mem_info = arch::ArchMemoryInfo::default();

        // Try it for when vcpu id is 0.
        let vcpu_list = Arc::new(VcpuList::new(1));
        let mut vcpu = Vcpu::new_aarch64(
            0,
            TEST_IPA_SIZE,
            GuestAddress(0),
            None,
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
            vcpu_list,
            false,
        )
        .unwrap();
        assert!(vcpu.configure_aarch64(&mem_info).is_ok());

        // Try it for when vcpu id is NOT 0.
        let vcpu_list = Arc::new(VcpuList::new(2));
        let mut vcpu = Vcpu::new_aarch64(
            1,
            TEST_IPA_SIZE,
            GuestAddress(0),
            None,
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
            vcpu_list,
            false,
        )
        .unwrap();
        assert!(vcpu.configure_aarch64(&mem_info).is_ok());
    }

    #[test]
    fn test_vcpu_tls() {
        let (mut vcpu, _) = setup_vcpu(0x1000);

        // Reset should fail before TLS is initialized.
        assert!(vcpu.reset_thread_local_data().is_err());

        // Initialize vcpu TLS.
        vcpu.init_thread_local_data().unwrap();

        // Reset vcpu TLS.
        assert!(vcpu.reset_thread_local_data().is_ok());

        // Second reset should return error.
        assert!(vcpu.reset_thread_local_data().is_err());
    }

    #[test]
    fn test_invalid_tls() {
        let (mut vcpu, _) = setup_vcpu(0x1000);
        // Initialize vcpu TLS.
        vcpu.init_thread_local_data().unwrap();
        // Trying to initialize non-empty TLS should error.
        vcpu.init_thread_local_data().unwrap_err();
    }

    const MIB: u64 = 1 << 20;

    fn page_size() -> u64 {
        // SAFETY: sysconf() has no preconditions.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
    }

    fn ram_memory(start: u64, len: u64) -> (GuestMemoryMmap, Range<u64>) {
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(start), len as usize)]).unwrap();
        (gm, start..start + len)
    }

    fn host_addr(gm: &GuestMemoryMmap, guest_addr: u64) -> u64 {
        gm.get_host_address(GuestAddress(guest_addr)).unwrap() as u64
    }

    /// Writes `byte` to the first byte of each page in `range`.
    fn touch(gm: &GuestMemoryMmap, range: Range<u64>, byte: u8) {
        for addr in range.step_by(page_size() as usize) {
            gm.write_obj(byte, GuestAddress(addr)).unwrap();
        }
    }

    /// Whether the first byte of each page in `range` is `byte`.
    fn reads(gm: &GuestMemoryMmap, range: Range<u64>, byte: u8) -> bool {
        range
            .step_by(page_size() as usize)
            .all(|addr| gm.read_obj::<u8>(GuestAddress(addr)).unwrap() == byte)
    }

    /// Checks that the blocks in `range` are map entries of their own that have no pages, neither
    /// mapped nor in their VM object. An object is judged by its pages and not by its id, because
    /// XNU may give the id of an object that it has just freed to the next new one.
    fn assert_blocks_are_empty(gm: &GuestMemoryMmap, range: Range<u64>) {
        for block in range.step_by(RECLAIM_BLOCK_SIZE as usize) {
            let entry = vm_map::entry(host_addr(gm, block));
            assert_eq!(entry.start, host_addr(gm, block), "block {block:#x}");
            assert_eq!(entry.size, RECLAIM_BLOCK_SIZE, "block {block:#x}");
            assert_eq!(entry.resident, 0, "block {block:#x}");
            assert_eq!(entry.object_resident, 0, "block {block:#x}");
        }
    }

    #[test]
    fn test_map_fresh_blocks_gives_each_block_an_object() {
        let (gm, ram) = ram_memory(DRAM_MEM_START_EFI, 16 * MIB);
        map_guest_ram_in_blocks(&gm, ram.clone()).unwrap();
        touch(&gm, ram.clone(), 1);

        let mut objects = HashSet::new();
        for block in ram.clone().step_by(RECLAIM_BLOCK_SIZE as usize) {
            let entry = vm_map::entry(host_addr(&gm, block));
            assert_eq!(entry.start, host_addr(&gm, block), "block {block:#x}");
            assert_eq!(entry.size, RECLAIM_BLOCK_SIZE, "block {block:#x}");
            assert_eq!(entry.offset, 0, "block {block:#x}");
            assert!(objects.insert(entry.object_id), "block {block:#x}");
        }
        assert!(reads(&gm, ram, 1));
    }

    #[test]
    fn test_map_guest_ram_in_blocks_leaves_other_regions_alone() {
        let ram = DRAM_MEM_START_EFI..DRAM_MEM_START_EFI + 8 * MIB;
        let gm = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 4 * MIB as usize),
            (GuestAddress(ram.start), (ram.end - ram.start) as usize),
        ])
        .unwrap();
        map_guest_ram_in_blocks(&gm, ram.clone()).unwrap();

        assert_eq!(vm_map::entry(host_addr(&gm, 0)).size, 4 * MIB);
        for block in ram.step_by(RECLAIM_BLOCK_SIZE as usize) {
            let entry = vm_map::entry(host_addr(&gm, block));
            assert_eq!(entry.size, RECLAIM_BLOCK_SIZE, "block {block:#x}");
        }
    }

    #[test]
    fn test_map_fresh_blocks_follows_guest_physical_blocks() {
        // RAM that starts and ends in the middle of a block has a shorter first and last block.
        let start = DRAM_MEM_START_EFI + MIB;
        let (gm, ram) = ram_memory(start, 6 * MIB);
        map_guest_ram_in_blocks(&gm, ram.clone()).unwrap();
        touch(&gm, ram, 1);

        let entries: Vec<_> = [start, start + MIB, start + 3 * MIB, start + 5 * MIB]
            .into_iter()
            .map(|addr| {
                let entry = vm_map::entry(host_addr(&gm, addr));
                (entry.start, entry.size)
            })
            .collect();
        assert_eq!(
            entries,
            [
                (host_addr(&gm, start), MIB),
                (host_addr(&gm, start + MIB), 2 * MIB),
                (host_addr(&gm, start + 3 * MIB), 2 * MIB),
                (host_addr(&gm, start + 5 * MIB), MIB),
            ]
        );
    }

    #[test]
    fn test_map_fresh_blocks_frees_the_pages_of_whole_blocks() {
        let (gm, ram) = ram_memory(DRAM_MEM_START_EFI, 16 * MIB);
        map_guest_ram_in_blocks(&gm, ram.clone()).unwrap();
        touch(&gm, ram.clone(), 1);
        let run = ram.start + 2 * MIB..ram.start + 8 * MIB;

        // SAFETY: the run is within the memory, and its contents aren't needed.
        unsafe {
            map_fresh_blocks(
                host_addr(&gm, run.start) as *mut u8,
                run.start,
                run.end - run.start,
            )
        }
        .unwrap();

        assert_blocks_are_empty(&gm, run.clone());
        assert!(reads(&gm, run.clone(), 0));
        assert!(reads(&gm, ram.start..run.start, 1));
        assert!(reads(&gm, run.end..ram.end, 1));
        // The blocks around the run still have their pages, and all of them are mapped.
        for block in ram.step_by(RECLAIM_BLOCK_SIZE as usize) {
            let entry = vm_map::entry(host_addr(&gm, block));
            assert!(entry.object_resident <= entry.resident, "block {block:#x}");
        }
    }

    #[test]
    fn test_reclaim_memory_replaces_whole_blocks_and_maps_them_back() {
        let mut vm = test_vm();
        // Where no other test maps memory into the same VM.
        let (gm, ram) = ram_memory(DRAM_MEM_START_EFI + (1 << 30), 16 * MIB);
        map_guest_ram_in_blocks(&gm, ram.clone()).unwrap();
        vm.memory_init(&gm).unwrap();
        touch(&gm, ram.clone(), 1);
        let run = ram.start + 2 * MIB..ram.start + 8 * MIB;

        assert!(
            vm.reclaim_memory(&gm, run.start, run.end - run.start)
                .unwrap()
        );

        assert_blocks_are_empty(&gm, run.clone());
        assert!(reads(&gm, run.clone(), 0));
        assert!(reads(&gm, ram.start..run.start, 1));
        assert!(reads(&gm, run.end..ram.end, 1));
        // The run is mapped into the guest again, so unmapping it works.
        vm.hvf_vm
            .unmap_memory(run.start, run.end - run.start)
            .unwrap();
    }

    #[test]
    fn test_reclaim_memory_refuses_what_is_not_whole_blocks() {
        let mut vm = test_vm();
        let (gm, ram) = ram_memory(DRAM_MEM_START_EFI + (2 << 30), 16 * MIB);
        map_guest_ram_in_blocks(&gm, ram.clone()).unwrap();
        vm.memory_init(&gm).unwrap();
        touch(&gm, ram.clone(), 1);
        let objects = || -> Vec<_> {
            ram.clone()
                .step_by(RECLAIM_BLOCK_SIZE as usize)
                .map(|block| {
                    let entry = vm_map::entry(host_addr(&gm, block));
                    (entry.start, entry.size, entry.object_id, entry.resident)
                })
                .collect()
        };
        let before = objects();

        // Nothing, less than a block, a part of a block, a block that starts in the middle of
        // one, and a run that ends in the middle of one.
        for (addr, len) in [
            (ram.start + 2 * MIB, 0),
            (ram.start + 2 * MIB, MIB),
            (ram.start + 2 * MIB, RECLAIM_BLOCK_SIZE - page_size()),
            (ram.start + 3 * MIB, RECLAIM_BLOCK_SIZE),
            (ram.start + 2 * MIB, 3 * MIB),
            (ram.start + 2 * MIB, 6 * MIB + page_size()),
        ] {
            assert!(
                !vm.reclaim_memory(&gm, addr, len).unwrap(),
                "guest {addr:#x}, len {len:#x}"
            );
        }

        // Nothing was replaced, and the hypervisor mapping wasn't touched either.
        assert_eq!(objects(), before);
        assert!(reads(&gm, ram.clone(), 1));
        vm.hvf_vm
            .unmap_memory(ram.start, ram.end - ram.start)
            .unwrap();
    }

    /// The reason why the memory that the balloon replaces has to be mapped in blocks: XNU keeps
    /// the pages of the part of a VM object that is replaced while the rest of the object is
    /// still mapped. If this test fails, XNU has changed and the blocks may not be needed.
    #[test]
    fn test_xnu_keeps_the_pages_of_a_partly_replaced_mapping() {
        let (gm, ram) = ram_memory(DRAM_MEM_START_EFI, 16 * MIB);
        let replaced = ram.end - 4 * MIB..ram.end;
        touch(&gm, replaced.clone(), 1);

        // Replace the range with fresh memory in one mmap(), as for a free page report.
        // SAFETY: the range is within the mapping of the memory, whose contents aren't needed.
        let ret = unsafe {
            libc::mmap(
                host_addr(&gm, replaced.start) as *mut libc::c_void,
                (replaced.end - replaced.start) as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        assert_ne!(ret, libc::MAP_FAILED);

        let kept = vm_map::entry(host_addr(&gm, ram.start));
        assert_eq!(kept.start, host_addr(&gm, ram.start));
        assert_eq!(kept.size, 12 * MIB);
        assert_eq!(kept.offset, 0);
        assert_ne!(kept.object_id, 0);
        assert_eq!(kept.resident, 0);
        let orphans = u64::from(kept.object_resident) * page_size();
        assert!(
            orphans >= 2 * MIB,
            "only {orphans} bytes of the replaced range are still in the object"
        );
    }

    #[cfg(target_arch = "x86_64")]
    // Sends an event to a vcpu and expects a particular response.
    fn queue_event_expect_response(handle: &VcpuHandle, event: VcpuEvent, response: VcpuResponse) {
        handle
            .send_event(event)
            .expect("failed to send event to vcpu");
        assert_eq!(
            handle
                .response_receiver()
                .recv_timeout(Duration::from_millis(100))
                .expect("did not receive event response from vcpu"),
            response
        );
    }

    #[cfg(target_arch = "x86_64")]
    // Sends an event to a vcpu and expects no response.
    fn queue_event_expect_timeout(handle: &VcpuHandle, event: VcpuEvent) {
        handle
            .send_event(event)
            .expect("failed to send event to vcpu");
        assert_eq!(
            handle
                .response_receiver()
                .recv_timeout(Duration::from_millis(100)),
            Err(RecvTimeoutError::Timeout)
        );
    }
    #[test]
    fn test_reclaim_layout_excludes_shm_region() {
        let ram_start = DRAM_MEM_START_EFI;
        let ram_len = 0x8000;
        let shm_start = ram_start + 0x1_0000;
        let guest_mem = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(ram_start), ram_len),
            (GuestAddress(shm_start), 0x4000),
        ])
        .unwrap();
        let mem_info = ArchMemoryInfo {
            ram_start_addr: ram_start,
            ram_last_addr: ram_start + ram_len as u64,
            shm_start_addr: shm_start,
            page_size: 0x4000,
            ..ArchMemoryInfo::default()
        };

        let layout = build_reclaim_layout(&guest_mem, &mem_info).unwrap();
        assert_eq!(layout.granule(), 0x4000);
        assert!(layout.region_containing(ram_start).is_some());
        assert!(layout.region_containing(shm_start).is_none());
    }

    #[test]
    fn test_file_backed_ram_is_mapped_but_not_reclaimable() {
        let ram_start = DRAM_MEM_START_EFI;
        let ram_len = 0x4000;
        let path = std::env::temp_dir().join(format!(
            "libkrun-reclaim-file-backed-{}",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(ram_len as u64).unwrap();
        std::fs::remove_file(path).unwrap();
        let guest_mem = GuestMemoryMmap::from_ranges_with_files(&[(
            GuestAddress(ram_start),
            ram_len,
            Some(FileOffset::new(file, 0)),
        )])
        .unwrap();
        let mem_info = ArchMemoryInfo {
            ram_start_addr: ram_start,
            ram_last_addr: ram_start + ram_len as u64,
            page_size: 0x4000,
            ..ArchMemoryInfo::default()
        };

        let layout = build_reclaim_layout(&guest_mem, &mem_info).unwrap();
        assert!(!layout.has_registered_regions());
        assert!(layout.region_containing(ram_start).is_none());
        let mappings = memory_mappings(&guest_mem).unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].1, ram_start);
        assert_eq!(mappings[0].2, ram_len as u64);
    }

    #[test]
    fn cpu_bitmap_uses_dense_registered_pages_across_holes_and_word_tails() {
        use arch::guest_memory::{DirtyPageMap, PageIndex, RegisteredRamLayout};

        let granule = 0x4000;
        let memory = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0x4000_0000), 63 * granule),
            (GuestAddress(0x8000_0000), 3 * granule),
        ])
        .unwrap();
        let layout = RegisteredRamLayout::from_memory(&memory, granule as u32).unwrap();
        assert_eq!(layout.page_count(), 66);
        assert_eq!(
            layout.page_at(0x4000_0000 + 62 * granule as u64),
            Some(PageIndex::new(62))
        );
        assert_eq!(layout.page_at(0x8000_0000), Some(PageIndex::new(63)));
        assert_eq!(layout.page_at(0x6000_0000), None);
        let mut epoch = DirtyPageMap::new(&layout);
        let mut retained = DirtyPageMap::new(&layout);
        for page in [62, 63, 65] {
            epoch.set(PageIndex::new(page)).unwrap();
        }
        retained.merge(&epoch).unwrap();
        retained.merge(&epoch).unwrap();
        assert_eq!(retained.count(), 3);
        epoch.clear();
        epoch.set(PageIndex::new(63)).unwrap();
        epoch.set(PageIndex::new(64)).unwrap();
        retained.merge(&epoch).unwrap();
        assert_eq!(retained.count(), 4);
        assert!(retained.contains(PageIndex::new(62)));
        assert!(retained.contains(PageIndex::new(65)));
        assert!(epoch.set(PageIndex::new(66)).is_err());
        assert_eq!(retained.words()[1], 3);
    }

    #[test]
    fn test_vcpu_owns_shared_reclaim_state() {
        if !isolated_hvf_test("test_vcpu_owns_shared_reclaim_state") {
            return;
        }
        let start = DRAM_MEM_START_EFI;
        let mut info = ArchMemoryInfo {
            ram_start_addr: start,
            ram_last_addr: start + 0x4000,
            guest_last_addr: start + 0x3fff,
            page_size: 0x4000,
            ..ArchMemoryInfo::default()
        };
        let mut vm = Vm::new(&mut info, false).unwrap();
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(start), 0x4000)]).unwrap();
        vm.memory_init_managed(&gm, build_reclaim_layout(&gm, &info).unwrap())
            .unwrap();
        let (domain, construction, mut control) =
            MemoryDomain::construct(gm, 0x4000, BackingKind::Boot).unwrap();
        vm.bind_memory_domain(domain).unwrap();
        control.finish_untracked(construction).unwrap();
        let (mut vcpu, _) = setup_vcpu(0x4000);
        vcpu.retain_resources(&vm).unwrap();
        assert!(Arc::ptr_eq(&vcpu.reclaim_state, &vm.reclaim_state()));
        drop(vcpu);
        vm.destroy().unwrap();
    }

    // HVF permits one VM per process. A managed VM needs its own mapping lifetime.
    fn isolated_hvf_test(name: &str) -> bool {
        if std::env::var_os("KRUN_HVF_MANAGED_MAP_TEST").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg(name)
                .env("KRUN_HVF_MANAGED_MAP_TEST", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return false;
        }
        true
    }

    #[test]
    fn test_vm_memory_init_rejects_duplicate_before_mapping() {
        if !isolated_hvf_test("test_vm_memory_init_rejects_duplicate_before_mapping") {
            return;
        }
        let mut vm = Vm::new(&mut ArchMemoryInfo::default(), false).unwrap();

        // Use a realistic guest physical address; hv_vm_map rejects GPA 0.
        let first_gpa = DRAM_MEM_START_EFI;
        let len = 0x20_0000;
        let gm = GuestMemoryMmap::from_ranges(&[(
            GuestAddress(first_gpa),
            len, // 2 MB
        )])
        .unwrap();
        let mem_info = ArchMemoryInfo {
            ram_start_addr: first_gpa,
            ram_last_addr: first_gpa + len as u64,
            page_size: 0x4000,
            ..ArchMemoryInfo::default()
        };
        let reclaim_layout = build_reclaim_layout(&gm, &mem_info).expect("invalid RAM layout");
        vm.memory_init_managed(&gm, reclaim_layout)
            .expect("memory_init failed");
        assert!(!vm.reclaim_state().is_initialized());
        assert!(vm.host_memory_remapper().is_none());

        let second_gpa = first_gpa + 0x40_0000;
        let second_gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(second_gpa), len)]).unwrap();
        let second_mem_info = ArchMemoryInfo {
            ram_start_addr: second_gpa,
            ram_last_addr: second_gpa + len as u64,
            page_size: 0x4000,
            ..ArchMemoryInfo::default()
        };
        let second_layout =
            build_reclaim_layout(&second_gm, &second_mem_info).expect("invalid second RAM layout");
        assert!(matches!(
            vm.memory_init_managed(&second_gm, second_layout),
            Err(crate::vmm::macos::vstate::Error::VmSetup(
                hvf::Error::ReclaimState(ReclaimStateError::AlreadyInitialized)
            ))
        ));

        let first_host = gm
            .get_host_address(GuestAddress(first_gpa))
            .expect("first host mapping is unavailable");
        assert!(matches!(
            vm.hvf_vm
                .map_memory(first_host as u64, first_gpa, len as u64, true),
            Err(hvf::Error::MemoryMap)
        ));
        let second_host = second_gm
            .get_host_address(GuestAddress(second_gpa))
            .expect("second host mapping is unavailable");
        vm.hvf_vm
            .map_memory(second_host as u64, second_gpa, len as u64, true)
            .expect("duplicate initialization mapped the second range");
        vm.hvf_vm
            .unmap_memory(second_gpa, len as u64)
            .expect("failed to clean up second mapping");

        vm.hvf_vm
            .unmap_memory(first_gpa, len as u64)
            .expect("first mapping was removed by duplicate initialization");
    }
}
