// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

#[cfg(target_arch = "aarch64")]
use arch::ArchMemoryInfo;
#[cfg(target_arch = "aarch64")]
use arch::aarch64::regs::{read_counter, write_counter};
#[cfg(target_arch = "riscv64")]
use arch::riscv64::regs::{read_counter, write_counter};
use crossbeam_channel::{Receiver, Sender, TryRecvError, unbounded};
use libc::{c_int, c_void, siginfo_t};
use std::cell::Cell;
use std::fmt::{Display, Formatter};
use std::io;
#[cfg(all(feature = "tee", target_arch = "x86_64"))]
use std::ops::Range;

use crate::vmm::execution::kvm::{KvmCpuState, KvmCpuTimePlan, KvmVmState};
#[cfg(not(feature = "tee"))]
use crate::vmm::linux::dirty::KvmMemory;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::vmm::linux::execution;
use arch::guest_memory::{
    ConstructionAuthority, CpuHarvest, CpuTrackingEpoch, DirtyFailure, DirtyPageMap, MemoryCut,
    MemoryDomain, NativeEffectsPermit,
};
use arch::guest_memory::{DirtyEffect, DirtyLocation, DirtyOperation};
use std::ops::Deref;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::OnceLock;

#[cfg(target_arch = "x86_64")]
use std::env;
use std::result;
use std::sync::Arc;
#[cfg(not(test))]
use std::sync::Barrier;
use std::sync::atomic::{Ordering, fence};
use std::thread;
#[cfg(target_arch = "x86_64")]
use std::time::Duration;

use crate::vmm::{FC_EXIT_CODE_GENERIC_ERROR, FC_EXIT_CODE_OK};

#[cfg(feature = "amd-sev")]
use crate::vmm::linux::tee::amdsnp::{AmdSnp, Error as SnpError};

#[cfg(feature = "tdx")]
use crate::vmm::linux::tee::inteltdx::{Error as TdxError, IntelTdx};

#[cfg(feature = "amd-sev")]
use kbs_types::Tee;

#[cfg(feature = "tee")]
use crate::vmm::resources::TeeConfig;
use crate::vmm::vmm_config::machine_config::CpuFeaturesTemplate;
#[cfg(target_arch = "x86_64")]
use cpuid::{VmSpec, c3, filter_cpuid, t2};
#[cfg(target_arch = "x86_64")]
use devices::legacy::IOAPIC_EOI_ADDRESS;
#[cfg(not(feature = "tee"))]
use kvm_bindings::kvm_userspace_memory_region;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::{
    CpuId, KVM_CLOCK_TSC_STABLE, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE,
    KVM_MAX_CPUID_ENTRIES, MsrList, Msrs, kvm_clock_data, kvm_debugregs, kvm_irqchip,
    kvm_lapic_state, kvm_mp_state, kvm_pit_state2, kvm_regs, kvm_sregs, kvm_vcpu_events, kvm_xcrs,
    kvm_xsave,
};
use kvm_bindings::{KVM_API_VERSION, KVM_SYSTEM_EVENT_RESET, KVM_SYSTEM_EVENT_SHUTDOWN};
#[cfg(feature = "tee")]
use kvm_bindings::{KVM_CAP_EXIT_HYPERCALL, KVM_MEMORY_EXIT_FLAG_PRIVATE, kvm_enable_cap};
#[cfg(all(feature = "tee", target_arch = "x86_64"))]
use kvm_bindings::{
    KVM_MEM_GUEST_MEMFD, KVM_MEMORY_ATTRIBUTE_PRIVATE, kvm_create_guest_memfd,
    kvm_memory_attributes, kvm_userspace_memory_region2,
};
use kvm_ioctls::{Cap::*, *};
use utils::eventfd::EventFd;
use utils::signal::{Killable, register_signal_handler, sigrtmin};
use utils::sm::StateMachine;
#[cfg(feature = "tee")]
use utils::worker_message::{MemoryProperties, WorkerMessage};
use vm_memory::{
    Address, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion, GuestRegionMmap,
};

#[cfg(feature = "amd-sev")]
use crate::vmm::linux::tee::amdsnp::launch as snp;

/// Signal number (SIGRTMIN) used to kick Vcpus.
pub(crate) const VCPU_RTSIG_OFFSET: i32 = 0;

/// Errors associated with the wrappers over KVM ioctls.
#[allow(dead_code)]
#[derive(Debug)]
pub enum Error {
    DirtyMemory(DirtyFailure),
    GuestMemory(vm_memory::GuestMemoryError),
    GuestMemoryNotInitialized,
    #[cfg(target_arch = "aarch64")]
    /// Failed to establish the shared physical/virtual guest counter epoch.
    VmCounterOffset(String),

    #[cfg(target_arch = "x86_64")]
    /// A call to cpuid instruction failed.
    CpuId(cpuid::Error),
    /// Unable to create a KVM guest_memfd.
    CreateGuestMemfd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the floating point related registers
    FPUConfiguration(arch::x86_64::regs::Error),
    #[cfg(target_arch = "x86_64")]
    /// Retrieving supported guest MSRs fails.
    GuestMSRs(arch::x86_64::msr::Error),
    /// Unable to enable KVM hypercall exits.
    #[cfg(feature = "tee")]
    HypercallExitEnable(kvm_ioctls::Error),
    #[cfg(target_arch = "riscv64")]
    /// Error detecting the host RISC-V ISA.
    IsaDetection(arch::riscv64::linux::kvm::IsaError),
    /// The host kernel reports an invalid KVM API version.
    KvmApiVersion(i32),
    /// Cannot initialize the KVM context due to missing capabilities.
    KvmCap(kvm_ioctls::Cap),
    #[cfg(feature = "amd-sev")]
    /// Cannot read the CPUID entries from KVM.
    KvmCpuId(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Cannot set the local interruption due to bad configuration.
    LocalIntConfiguration(arch::x86_64::interrupts::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the MSR registers
    MSRSConfiguration(arch::x86_64::msr::Error),
    /// The number of configured slots is bigger than the maximum reported by KVM.
    NotEnoughMemorySlots,
    #[cfg(target_arch = "aarch64")]
    /// Error configuring the general purpose aarch64 registers.
    REGSConfiguration(arch::aarch64::regs::Error),
    #[cfg(target_arch = "riscv64")]
    /// Error configuring the general purpose riscv64 registers.
    REGSConfiguration(arch::riscv64::regs::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the general purpose registers
    REGSConfiguration(arch::x86_64::regs::Error),
    /// Cannot set memory region attributes.
    SetMemoryAttributes(kvm_ioctls::Error),
    /// Cannot set the memory regions.
    SetUserMemoryRegion(kvm_ioctls::Error),
    #[cfg(feature = "amd-sev")]
    /// Error initializing the Secure Virtualization Backend (SNP).
    SnpSecVirtInit(SnpError),
    #[cfg(feature = "amd-sev")]
    /// Error preparing the VM for Secure Virtualization (SNP).
    SnpSecVirtPrepare(SnpError),
    #[cfg(feature = "amd-sev")]
    /// Error attesting the Secure VM (SNP).
    SnpSecVirtAttest(SnpError),
    #[cfg(feature = "tdx")]
    /// Error preparing the VM for Trust Domain Extensions (TDX)
    TdxSecVirtPrepare(TdxError),
    #[cfg(feature = "tee")]
    /// The TEE specified is not supported.
    InvalidTee,
    /// Failed to signal Vcpu.
    SignalVcpu(utils::errno::Error),
    #[cfg(target_arch = "x86_64")]
    /// Error configuring the special registers
    SREGSConfiguration(arch::x86_64::regs::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error doing Vcpu Init on Arm.
    VcpuArmInit(kvm_ioctls::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error finalizing a Vcpu feature on Arm.
    VcpuArmFinalize(kvm_ioctls::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error getting the Vcpu preferred target on Arm.
    VcpuArmPreferredTarget(kvm_ioctls::Error),
    /// Cannot open the VCPU file descriptor.
    VcpuFd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu debug regs.
    VcpuGetDebugRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu lapic.
    VcpuGetLapic(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu mp state.
    VcpuGetMpState(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu msrs.
    VcpuGetMsrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu regs.
    VcpuGetRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu sregs.
    VcpuGetSregs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu event.
    VcpuGetVcpuEvents(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu xcrs.
    VcpuGetXcrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vcpu xsave.
    VcpuGetXsave(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu cpuid.
    VcpuSetCpuid(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu debug regs.
    VcpuSetDebugRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu lapic.
    VcpuSetLapic(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu mp state.
    VcpuSetMpState(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu msrs.
    VcpuSetMsrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu regs.
    VcpuSetRegs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu sregs.
    VcpuSetSregs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu event.
    VcpuSetVcpuEvents(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu xcrs.
    VcpuSetXcrs(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vcpu xsave.
    VcpuSetXsave(kvm_ioctls::Error),
    /// Cannot spawn a new vCPU thread.
    VcpuSpawn(io::Error),
    /// Cannot cleanly initialize vcpu TLS.
    VcpuTlsInit,
    /// Vcpu not present in TLS.
    VcpuTlsNotPresent,
    /// Unexpected KVM_RUN exit reason
    VcpuUnhandledKvmExit,
    /// Unsupported KVM_EXIT_HYPERCALL.
    #[cfg(feature = "tee")]
    VcpuUnsupportedHypercall,
    /// Cannot open the VM file descriptor.
    VmFd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vm pit state.
    VmGetPit2(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vm clock.
    VmGetClock(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to get KVM vm irqchip.
    VmGetIrqChip(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vm pit state.
    VmSetPit2(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vm clock.
    VmSetClock(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to set KVM vm irqchip.
    VmSetIrqChip(kvm_ioctls::Error),
    /// Cannot configure the microvm.
    VmSetup(kvm_ioctls::Error),
    /// Failed to enable split IRQCHIP in vm
    VmSplitIrqchip(kvm_ioctls::Error),
    /// Failed to set vm APIC bus clock rate (in nanoseconds)
    VmApicBusClockRate(kvm_ioctls::Error),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        use self::Error::*;

        match self {
            DirtyMemory(e) => write!(f, "KVM memory tracking: {e:?}"),
            GuestMemory(e) => write!(f, "KVM guest memory: {e}"),
            GuestMemoryNotInitialized => write!(f, "KVM guest memory is not fully initialized"),
            #[cfg(target_arch = "aarch64")]
            VmCounterOffset(e) => write!(f, "Cannot establish the ARM common counter epoch: {e}"),

            #[cfg(target_arch = "x86_64")]
            CpuId(e) => write!(f, "Cpuid error: {e:?}"),
            CreateGuestMemfd(e) => write!(f, "Unable to create KVM guest_memfd: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            GuestMSRs(e) => write!(f, "Retrieving supported guest MSRs fails: {e:?}"),
            #[cfg(feature = "tee")]
            HypercallExitEnable(e) => write!(f, "Unable to enable KVM hypercall exits: {e}"),
            KvmApiVersion(v) => {
                write!(f, "The host kernel reports an invalid KVM API version: {v}")
            }
            KvmCap(cap) => write!(f, "Missing KVM capabilities: {cap:?}"),
            #[cfg(feature = "amd-sev")]
            KvmCpuId(e) => write!(f, "Cannot read CPUID entries from KVM: {e}"),
            VmFd(e) => write!(f, "Cannot open the VM file descriptor: {e}"),
            VcpuFd(e) => write!(f, "Cannot open the VCPU file descriptor: {e}"),
            VmSetup(e) => write!(f, "Cannot configure the microvm: {e}"),
            VmSplitIrqchip(e) => write!(f, "Failed to enable split IRQCHIP: {e}"),
            VmApicBusClockRate(e) => write!(
                f,
                "Failed to set vm APIC bus clock rate (in nanoseconds): {e}"
            ),
            NotEnoughMemorySlots => write!(
                f,
                "The number of configured slots is bigger than the maximum reported by KVM"
            ),
            #[cfg(target_arch = "x86_64")]
            LocalIntConfiguration(e) => write!(
                f,
                "Cannot set the local interruption due to bad configuration: {e:?}"
            ),
            SetMemoryAttributes(e) => write!(f, "Cannot set memory region attributes: {e}"),
            SetUserMemoryRegion(e) => write!(f, "Cannot set the memory regions: {e}"),
            #[cfg(feature = "amd-sev")]
            SnpSecVirtInit(e) => write!(
                f,
                "Error initializing the Secure Virtualization Backend (SEV): {e:?}"
            ),

            #[cfg(feature = "amd-sev")]
            SnpSecVirtPrepare(e) => write!(
                f,
                "Error preparing the VM for Secure Virtualization (SNP): {e:?}"
            ),

            #[cfg(feature = "amd-sev")]
            SnpSecVirtAttest(e) => write!(f, "Error attesting the Secure VM (SNP): {e:?}"),

            SignalVcpu(e) => write!(f, "Failed to signal Vcpu: {e}"),
            #[cfg(feature = "tdx")]
            TdxSecVirtPrepare(e) => write!(
                f,
                "Error preparing the VM for Trust Domain Extensions (TDX): {e:?}"
            ),
            #[cfg(target_arch = "x86_64")]
            MSRSConfiguration(e) => write!(f, "Error configuring the MSR registers: {e:?}"),
            #[cfg(target_arch = "aarch64")]
            REGSConfiguration(e) => write!(
                f,
                "Error configuring the general purpose aarch64 registers: {e:?}"
            ),
            #[cfg(target_arch = "riscv64")]
            REGSConfiguration(e) => write!(
                f,
                "Error configuring the general purpose riscv64 registers: {e:?}"
            ),
            #[cfg(target_arch = "riscv64")]
            IsaDetection(e) => write!(f, "Error detecting the host RISC-V ISA: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            REGSConfiguration(e) => {
                write!(f, "Error configuring the general purpose registers: {e:?}")
            }
            #[cfg(target_arch = "x86_64")]
            SREGSConfiguration(e) => write!(f, "Error configuring the special registers: {e:?}"),
            #[cfg(target_arch = "x86_64")]
            FPUConfiguration(e) => write!(
                f,
                "Error configuring the floating point related registers: {e:?}"
            ),
            #[cfg(target_arch = "x86_64")]
            VcpuGetDebugRegs(e) => write!(f, "Failed to get KVM vcpu debug regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetLapic(e) => write!(f, "Failed to get KVM vcpu lapic: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetMpState(e) => write!(f, "Failed to get KVM vcpu mp state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetMsrs(e) => write!(f, "Failed to get KVM vcpu msrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetRegs(e) => write!(f, "Failed to get KVM vcpu regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetSregs(e) => write!(f, "Failed to get KVM vcpu sregs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetVcpuEvents(e) => write!(f, "Failed to get KVM vcpu event: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetXcrs(e) => write!(f, "Failed to get KVM vcpu xcrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuGetXsave(e) => write!(f, "Failed to get KVM vcpu xsave: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetCpuid(e) => write!(f, "Failed to set KVM vcpu cpuid: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetDebugRegs(e) => write!(f, "Failed to set KVM vcpu debug regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetLapic(e) => write!(f, "Failed to set KVM vcpu lapic: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetMpState(e) => write!(f, "Failed to set KVM vcpu mp state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetMsrs(e) => write!(f, "Failed to set KVM vcpu msrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetRegs(e) => write!(f, "Failed to set KVM vcpu regs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetSregs(e) => write!(f, "Failed to set KVM vcpu sregs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetVcpuEvents(e) => write!(f, "Failed to set KVM vcpu event: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetXcrs(e) => write!(f, "Failed to set KVM vcpu xcrs: {e}"),
            #[cfg(target_arch = "x86_64")]
            VcpuSetXsave(e) => write!(f, "Failed to set KVM vcpu xsave: {e}"),
            VcpuSpawn(e) => write!(f, "Cannot spawn a new vCPU thread: {e}"),
            VcpuTlsInit => write!(f, "Cannot clean init vcpu TLS"),
            VcpuTlsNotPresent => write!(f, "Vcpu not present in TLS"),
            VcpuUnhandledKvmExit => write!(f, "Unexpected KVM_RUN exit reason"),
            #[cfg(feature = "tee")]
            VcpuUnsupportedHypercall => write!(f, "Unsupported KVM_EXIT_HYPERCALL"),
            #[cfg(target_arch = "x86_64")]
            VmGetPit2(e) => write!(f, "Failed to get KVM vm pit state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmGetClock(e) => write!(f, "Failed to get KVM vm clock: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmGetIrqChip(e) => write!(f, "Failed to get KVM vm irqchip: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmSetPit2(e) => write!(f, "Failed to set KVM vm pit state: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmSetClock(e) => write!(f, "Failed to set KVM vm clock: {e}"),
            #[cfg(target_arch = "x86_64")]
            VmSetIrqChip(e) => write!(f, "Failed to set KVM vm irqchip: {e}"),
            #[cfg(target_arch = "aarch64")]
            VcpuArmPreferredTarget(e) => {
                write!(f, "Error getting the Vcpu preferred target on Arm: {e}")
            }
            #[cfg(target_arch = "aarch64")]
            VcpuArmInit(e) => write!(f, "Error doing Vcpu Init on Arm: {e}"),
            #[cfg(target_arch = "aarch64")]
            VcpuArmFinalize(e) => {
                write!(f, "Error finalizing a Vcpu feature on Arm: {e}")
            }

            #[cfg(feature = "tee")]
            InvalidTee => write!(f, "TEE selected is not currently supported"),
        }
    }
}

pub type Result<T> = result::Result<T, Error>;

#[cfg(feature = "tee")]
#[derive(Debug)]
#[allow(dead_code)]
pub struct MeasuredRegion {
    pub guest_addr: u64,
    pub host_addr: u64,
    pub size: usize,
    pub attributes: u32,
}

/// Describes a KVM context that gets attached to the microVM.
/// It gives access to the functionality of the KVM wrapper as
/// long as every required KVM capability is present on the host.
pub struct KvmContext {
    kvm: Kvm,
    max_memslots: usize,
}

impl KvmContext {
    pub fn new() -> Result<Self> {
        let kvm = Kvm::new().expect("Error creating the Kvm object");

        // Check that KVM has the correct version.
        if kvm.get_api_version() != KVM_API_VERSION as i32 {
            return Err(Error::KvmApiVersion(kvm.get_api_version()));
        }

        // A list of KVM capabilities we want to check.
        #[cfg(target_arch = "x86_64")]
        let capabilities = [Irqchip, Ioeventfd, Irqfd, UserMemory, SetTssAddr];

        #[cfg(target_arch = "aarch64")]
        let capabilities = [Irqchip, Ioeventfd, Irqfd, UserMemory, ArmPsci02];

        #[cfg(target_arch = "riscv64")]
        let capabilities = [Irqchip, Ioeventfd, Irqfd, UserMemory];

        // Check that all desired capabilities are supported.
        match capabilities
            .iter()
            .find(|&capability| !kvm.check_extension(*capability))
        {
            None => {
                let max_memslots = kvm.get_nr_memslots();
                Ok(KvmContext { kvm, max_memslots })
            }

            Some(c) => Err(Error::KvmCap(*c)),
        }
    }

    pub fn fd(&self) -> &Kvm {
        &self.kvm
    }

    /// Get the maximum number of memory slots reported by this KVM context.
    pub fn max_memslots(&self) -> usize {
        self.max_memslots
    }
}

#[cfg(feature = "native-device-probe")]
#[derive(Default)]
pub(crate) struct CpuDirtyRecoveryObservation {
    pub(crate) registered_slots: Vec<u32>,
    pub(crate) successful_slots: Vec<u32>,
    pub(crate) epoch: Option<u64>,
    pub(crate) harvest_failure: Option<DirtyFailure>,
    pub(crate) failure: Option<DirtyFailure>,
}

pub struct VmFdOwner {
    // The last native VM descriptor must close before registered backing can disappear.
    fd: VmFd,
    backing: OnceLock<Arc<GuestMemoryMmap>>,
    domain: OnceLock<Arc<MemoryDomain>>,
}

impl VmFdOwner {
    fn new(fd: VmFd) -> Self {
        Self {
            fd,
            backing: OnceLock::new(),
            domain: OnceLock::new(),
        }
    }

    pub(crate) fn retain_backing(
        &self,
        backing: &Arc<GuestMemoryMmap>,
    ) -> std::result::Result<(), DirtyFailure> {
        if let Some(retained) = self.backing.get() {
            if Arc::ptr_eq(retained, backing) {
                return Ok(());
            }
            return Err(DirtyFailure {
                operation: DirtyOperation::Bind,
                location: DirtyLocation::Vm,
                native_code: 0,
                effect: DirtyEffect::PreEffectRefusal,
            });
        }
        self.backing
            .set(Arc::clone(backing))
            .map_err(|_| DirtyFailure {
                operation: DirtyOperation::Bind,
                location: DirtyLocation::Vm,
                native_code: 0,
                effect: DirtyEffect::PreEffectRefusal,
            })
    }

    pub(crate) fn bind_domain(
        &self,
        domain: Arc<MemoryDomain>,
    ) -> std::result::Result<(), DirtyFailure> {
        let refusal = DirtyFailure {
            operation: DirtyOperation::Bind,
            location: DirtyLocation::Vm,
            native_code: 0,
            effect: DirtyEffect::PreEffectRefusal,
        };
        let backing = self.backing.get().ok_or(refusal)?;
        if !domain.matches_mapping(backing) {
            return Err(refusal);
        }
        if let Some(retained) = self.domain.get() {
            return if Arc::ptr_eq(retained, &domain) {
                Ok(())
            } else {
                Err(refusal)
            };
        }
        self.domain.set(domain).map_err(|_| refusal)
    }
}

impl Deref for VmFdOwner {
    type Target = VmFd;

    fn deref(&self) -> &Self::Target {
        &self.fd
    }
}

impl AsRawFd for VmFdOwner {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// A wrapper around creating and using a VM.
pub struct Vm {
    fd: Arc<VmFdOwner>,
    next_mem_slot: u32,
    #[cfg(not(feature = "tee"))]
    memory: KvmMemory,

    // X86 specific fields.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    supported_cpuid: CpuId,
    #[cfg(target_arch = "x86_64")]
    supported_msrs: MsrList,
    #[cfg(target_arch = "x86_64")]
    retained_pit: Option<kvm_bindings::kvm_pit_state2>,
    #[cfg(target_arch = "x86_64")]
    execution_clock_observation: std::sync::Mutex<Option<execution::KvmClockObservation>>,
    #[cfg(all(feature = "native-device-probe", target_arch = "x86_64"))]
    execution_controller_writes: [std::sync::atomic::AtomicU64; 5],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    retained_execution: Option<KvmVmState>,
    #[cfg(target_arch = "aarch64")]
    execution_controller: Option<devices::legacy::IrqChip>,
    #[cfg(target_arch = "aarch64")]
    arm_counter_model: crate::vmm::execution::kvm::ArmCounterModel,

    #[cfg(feature = "amd-sev")]
    tee: Option<AmdSnp>,

    #[cfg(feature = "tdx")]
    tdx: Option<IntelTdx>,

    #[cfg(all(feature = "tee", target_arch = "x86_64"))]
    pub guest_memfds: Vec<(Range<u64>, RawFd)>,
}

impl Vm {
    /// Constructs a new `Vm` using the given `Kvm` instance.
    #[cfg(not(feature = "tee"))]
    pub fn new(kvm: &Kvm) -> Result<Self> {
        //create fd for interacting with kvm-vm specific functions
        let vm_fd = kvm.create_vm().map_err(Error::VmFd)?;
        // Establish both counter views before any vCPU can execute, including cold sources.
        #[cfg(target_arch = "aarch64")]
        let arm_counter_model =
            execution::initialize_counter_model(&vm_fd).map_err(Error::VmCounterOffset)?;

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let supported_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VmFd)?;
        #[cfg(target_arch = "x86_64")]
        let supported_msrs =
            arch::x86_64::msr::supported_guest_msrs(kvm).map_err(Error::GuestMSRs)?;

        Ok(Vm {
            fd: Arc::new(VmFdOwner::new(vm_fd)),
            next_mem_slot: 0,
            memory: KvmMemory::new(),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            supported_cpuid,
            #[cfg(target_arch = "x86_64")]
            supported_msrs,
            #[cfg(target_arch = "x86_64")]
            retained_pit: None,
            #[cfg(target_arch = "x86_64")]
            execution_clock_observation: std::sync::Mutex::new(None),
            #[cfg(all(feature = "native-device-probe", target_arch = "x86_64"))]
            execution_controller_writes: [const { std::sync::atomic::AtomicU64::new(0) }; 5],
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            retained_execution: None,
            #[cfg(target_arch = "aarch64")]
            execution_controller: None,
            #[cfg(target_arch = "aarch64")]
            arm_counter_model,
        })
    }

    #[cfg(feature = "amd-sev")]
    pub fn new(kvm: &Kvm, tee_config: &TeeConfig) -> Result<Self> {
        //create fd for interacting with kvm-vm specific functions
        let vm_fd = kvm
            .create_vm_with_type(4 /* KVM_X86_SNP_VM */)
            .map_err(Error::VmFd)?;

        let supported_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VmFd)?;

        let supported_msrs =
            arch::x86_64::msr::supported_guest_msrs(kvm).map_err(Error::GuestMSRs)?;

        let cap = kvm_enable_cap {
            cap: KVM_CAP_EXIT_HYPERCALL,
            flags: 0,
            args: [1 << 12 /* KVM_HC_MAP_GPA_RANGE */, 0, 0, 0],
            ..Default::default()
        };

        vm_fd.enable_cap(&cap).map_err(Error::HypercallExitEnable)?;

        let tee = match tee_config.tee {
            Tee::Snp => Some(AmdSnp::new().map_err(Error::SnpSecVirtInit)?),
            _ => return Err(Error::InvalidTee),
        };

        Ok(Vm {
            fd: Arc::new(VmFdOwner::new(vm_fd)),
            next_mem_slot: 0,
            supported_cpuid,
            supported_msrs,
            retained_pit: None,
            execution_clock_observation: std::sync::Mutex::new(None),
            #[cfg(all(feature = "native-device-probe", target_arch = "x86_64"))]
            execution_controller_writes: [const { std::sync::atomic::AtomicU64::new(0) }; 5],
            retained_execution: None,
            tee,
            guest_memfds: Vec::new(),
        })
    }

    #[cfg(feature = "tdx")]
    pub fn new(
        kvm: &Kvm,
        _tee_config: &TeeConfig,
        _sender: crossbeam_channel::Sender<WorkerMessage>,
    ) -> Result<Self> {
        // create fd for interacting with kvm-vm specific functions
        let vm_fd = kvm
            .create_vm_with_type(tdx::launch::KVM_X86_TDX_VM)
            .map_err(Error::VmFd)?;

        let supported_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(Error::VmFd)?;

        let supported_msrs =
            arch::x86_64::msr::supported_guest_msrs(kvm).map_err(Error::GuestMSRs)?;

        let mut cap = kvm_enable_cap {
            cap: KVM_CAP_EXIT_HYPERCALL,
            flags: 0,
            args: [1 << 12 /* KVM_HC_MAP_GPA_RANGE */, 0, 0, 0],
            ..Default::default()
        };
        vm_fd.enable_cap(&cap).map_err(Error::HypercallExitEnable)?;

        cap.cap = kvm_bindings::KVM_CAP_SPLIT_IRQCHIP;
        cap.args[0] = 24;
        vm_fd.enable_cap(&cap).map_err(Error::VmSplitIrqchip)?;

        cap.cap = 237; // KVM_CAP_X86_APIC_BUS_CYCLES_NS
        cap.args[0] = 40;
        vm_fd.enable_cap(&cap).map_err(Error::VmApicBusClockRate)?;

        Ok(Vm {
            fd: Arc::new(VmFdOwner::new(vm_fd)),
            next_mem_slot: 0,
            supported_cpuid,
            supported_msrs,
            retained_pit: None,
            execution_clock_observation: std::sync::Mutex::new(None),
            #[cfg(all(feature = "native-device-probe", target_arch = "x86_64"))]
            execution_controller_writes: [const { std::sync::atomic::AtomicU64::new(0) }; 5],
            retained_execution: None,
            tdx: Some(IntelTdx::new()),
            guest_memfds: Vec::new(),
        })
    }

    /// Returns a ref to the supported `CpuId` for this Vm.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub fn supported_cpuid(&self) -> &CpuId {
        &self.supported_cpuid
    }

    /// Returns a ref to the supported `MsrList` for this Vm.
    #[cfg(target_arch = "x86_64")]
    pub fn supported_msrs(&self) -> &MsrList {
        &self.supported_msrs
    }

    /// Initializes the guest memory.
    pub fn memory_init(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        kvm_max_memslots: usize,
    ) -> Result<()> {
        if guest_mem.num_regions() > kvm_max_memslots {
            return Err(Error::NotEnoughMemorySlots);
        }
        #[cfg(not(feature = "tee"))]
        self.memory
            .prepare_registration(guest_mem)
            .map_err(Error::DirtyMemory)?;
        #[cfg(not(feature = "tee"))]
        self.fd
            .retain_backing(
                self.memory
                    .backing()
                    .ok_or(Error::GuestMemoryNotInitialized)?,
            )
            .map_err(Error::DirtyMemory)?;
        #[cfg(feature = "tee")]
        {
            if self.fd.backing.get().is_some() {
                return Err(Error::DirtyMemory(DirtyFailure {
                    operation: DirtyOperation::Bind,
                    location: DirtyLocation::Vm,
                    native_code: 0,
                    effect: DirtyEffect::PreEffectRefusal,
                }));
            }
            let backing = Arc::new(guest_mem.clone());
            self.fd
                .retain_backing(&backing)
                .map_err(Error::DirtyMemory)?;
        }

        for region in guest_mem.iter() {
            self.memory_region_set(guest_mem, region)?;
        }

        #[cfg(target_arch = "x86_64")]
        self.fd
            .set_tss_address(arch::x86_64::layout::KVM_TSS_ADDRESS as usize)
            .map_err(Error::VmSetup)?;

        Ok(())
    }

    pub(crate) fn memory_init_tracked(
        &mut self,
        domain: Arc<MemoryDomain>,
        authority: &ConstructionAuthority,
        kvm_max_memslots: usize,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            let count = domain.layout().regions().len();
            let next = u32::try_from(count).map_err(|_| DirtyFailure {
                operation: DirtyOperation::Arm,
                location: DirtyLocation::Vm,
                native_code: 0,
                effect: DirtyEffect::PreEffectRefusal,
            })?;
            if self.next_mem_slot != 0 || count > kvm_max_memslots {
                return Err(DirtyFailure {
                    operation: DirtyOperation::Arm,
                    location: DirtyLocation::Vm,
                    native_code: 0,
                    effect: DirtyEffect::PreEffectRefusal,
                });
            }
            let epoch = self
                .memory
                .initialize_tracked(&self.fd, Arc::clone(&domain), authority)?;
            self.next_mem_slot = next;
            #[cfg(target_arch = "x86_64")]
            self.fd
                .set_tss_address(arch::x86_64::layout::KVM_TSS_ADDRESS as usize)
                .map_err(|error| {
                    domain.invalidate_coverage();
                    DirtyFailure {
                        operation: DirtyOperation::Arm,
                        location: DirtyLocation::Vm,
                        native_code: i64::from(error.errno()),
                        effect: DirtyEffect::CoverageLost,
                    }
                })?;
            Ok(epoch)
        }
        #[cfg(feature = "tee")]
        {
            let _ = (domain, authority, kvm_max_memslots);
            Err(unsupported_dirty(DirtyOperation::Arm))
        }
    }

    #[cfg(all(feature = "tee", target_arch = "x86_64"))]
    pub fn guest_memfd_get(&self, gpa: u64) -> Option<(RawFd, u64)> {
        for (range, rawfd) in self.guest_memfds.iter() {
            if range.contains(&gpa) {
                return Some((*rawfd, range.start));
            }
        }
        None
    }

    // GuestMemfd is generally intended for either of two purposes:
    // * sharing the memory with out-of-process components, and conversely,
    // * hiding the memory completely from the VMM process (Confidential Computing).
    //
    // We only use it for the second use case currently, so don't even try to use it
    // outside of TEE builds. Software-protected VMs are only available on x86_64 and
    // are marked with strongly-worded warnings about them being for development only,
    // as of late 2025. Also, on other architectures like aarch64, guest_memfd in
    // general is unstable for now, so don't try to use it without a reason.

    #[cfg(not(feature = "tee"))]
    fn create_guest_physical_memory_slot(
        &mut self,
        host_addr: u64,
        start: u64,
        region: &GuestRegionMmap,
    ) -> Result<()> {
        let memory_region = kvm_userspace_memory_region {
            slot: self.next_mem_slot,
            guest_phys_addr: start,
            memory_size: region.len(),
            userspace_addr: host_addr,
            flags: 0,
        };

        self.memory
            .register(&self.fd, memory_region)
            .map_err(Error::SetUserMemoryRegion)?;

        Ok(())
    }

    #[cfg(all(feature = "tee", target_arch = "x86_64"))]
    fn create_guest_physical_memory_slot(
        &mut self,
        host_addr: u64,
        start: u64,
        region: &GuestRegionMmap,
    ) -> Result<()> {
        let end = start + region.len();

        if !self.fd.check_extension(GuestMemfd) {
            return Err(Error::KvmCap(GuestMemfd));
        }

        // GuestMemfd is only used for confidential-memory setups in TEE builds.
        let guest_memfd = self
            .fd
            .create_guest_memfd(kvm_create_guest_memfd {
                size: region.size() as u64,
                flags: 0,
                reserved: [0; 6],
            })
            .map_err(Error::CreateGuestMemfd)?;

        let memory_region = kvm_userspace_memory_region2 {
            slot: self.next_mem_slot,
            flags: KVM_MEM_GUEST_MEMFD,
            guest_phys_addr: start,
            memory_size: region.len(),
            userspace_addr: host_addr,
            guest_memfd_offset: 0,
            guest_memfd: guest_memfd as u32,
            pad1: 0,
            pad2: [0; 14],
        };

        // Safe because we mapped the memory region and ensured regions do not overlap.
        unsafe {
            self.fd
                .set_user_memory_region2(memory_region)
                .map_err(Error::SetUserMemoryRegion)?;
        };

        let attr = kvm_memory_attributes {
            address: start,
            size: region.len(),
            attributes: KVM_MEMORY_ATTRIBUTE_PRIVATE as u64,
            flags: 0,
        };

        self.fd
            .set_memory_attributes(attr)
            .map_err(Error::SetMemoryAttributes)?;

        self.guest_memfds.push((Range { start, end }, guest_memfd));

        Ok(())
    }

    #[cfg(all(feature = "tee", not(target_arch = "x86_64")))]
    fn create_guest_physical_memory_slot(
        &mut self,
        _host_addr: u64,
        _start: u64,
        _region: &GuestRegionMmap,
    ) -> Result<()> {
        // TEE support should be rejected during VM setup on non-x86_64 targets.
        // Do not silently fall back to the non-TEE path here, because that would
        // ignore an invalid TEE configuration and create a normal VM instead.
        Err(Error::InvalidTee)
    }

    fn memory_region_set(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        region: &GuestRegionMmap,
    ) -> Result<()> {
        let host_addr = guest_mem
            .get_host_address(region.start_addr())
            .map_err(Error::GuestMemory)? as u64;
        let start = region.start_addr().raw_value();

        let next_mem_slot = self
            .next_mem_slot
            .checked_add(1)
            .ok_or(Error::NotEnoughMemorySlots)?;
        self.create_guest_physical_memory_slot(host_addr, start, region)?;

        self.next_mem_slot = next_mem_slot;

        Ok(())
    }

    pub(crate) fn bind_memory_domain(
        &mut self,
        domain: Arc<MemoryDomain>,
    ) -> std::result::Result<(), DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.bind(Arc::clone(&domain))?;
            self.fd.bind_domain(domain)
        }
        #[cfg(feature = "tee")]
        {
            let _ = domain;
            Err(unsupported_dirty(DirtyOperation::Bind))
        }
    }

    pub(crate) fn arm_initial(
        &mut self,
        authority: &ConstructionAuthority,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.arm(&self.fd, authority)
        }
        #[cfg(feature = "tee")]
        {
            let _ = authority;
            Err(unsupported_dirty(DirtyOperation::Arm))
        }
    }

    pub(crate) fn collect_cpu_dirty(
        &mut self,
        cut: &MemoryCut,
        retained: &mut DirtyPageMap,
    ) -> std::result::Result<CpuHarvest, DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.collect(&self.fd, cut, retained)
        }
        #[cfg(feature = "tee")]
        {
            let _ = (cut, retained);
            Err(unsupported_dirty(DirtyOperation::Collect))
        }
    }

    pub(crate) fn rearm_cpu_dirty(
        &mut self,
        cut: &MemoryCut,
        harvested: CpuHarvest,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.rearm(cut, harvested)
        }
        #[cfg(feature = "tee")]
        {
            let _ = (cut, harvested);
            Err(unsupported_dirty(DirtyOperation::Rearm))
        }
    }

    pub(crate) fn reestablish_cpu_dirty(
        &mut self,
        cut: &MemoryCut,
        retained: &mut DirtyPageMap,
    ) -> std::result::Result<CpuTrackingEpoch, DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.reestablish(&self.fd, cut, retained)
        }
        #[cfg(feature = "tee")]
        {
            let _ = (cut, retained);
            Err(unsupported_dirty(DirtyOperation::Reestablish))
        }
    }

    #[cfg(feature = "native-device-probe")]
    pub(crate) fn arm_cpu_dirty_get_fault(
        &mut self,
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<u32, DirtyFailure> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.arm_cpu_dirty_get_fault(permit)
        }
        #[cfg(feature = "tee")]
        {
            let _ = permit;
            Err(unsupported_dirty(DirtyOperation::Collect))
        }
    }

    #[cfg(feature = "native-device-probe")]
    pub(crate) fn cpu_dirty_recovery_observation(&self) -> Option<&CpuDirtyRecoveryObservation> {
        #[cfg(not(feature = "tee"))]
        {
            Some(self.memory.cpu_dirty_recovery_observation())
        }
        #[cfg(feature = "tee")]
        {
            None
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_prepare(&self) -> Result<tdx::launch::Launcher> {
        match &self.tdx {
            Some(t) => t
                .vm_prepare(&self.fd, self.supported_cpuid.clone())
                .map_err(Error::TdxSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_init_vcpus(
        &self,
        launcher: &mut tdx::launch::Launcher,
        hob_address: u64,
    ) -> Result<()> {
        match &self.tdx {
            Some(_) => {
                launcher.init_vcpus(hob_address).unwrap();
                Ok(())
            }
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_prepare_memory(
        &self,
        launcher: &mut tdx::launch::Launcher,
        regions: &Vec<crate::vmm::vstate::MeasuredRegion>,
    ) -> Result<()> {
        match &self.tdx {
            Some(t) => t
                .configure_td_memory(launcher, regions)
                .map_err(Error::TdxSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_finalize_vm(&self, launcher: tdx::launch::Launcher) -> Result<()> {
        match &self.tdx {
            Some(t) => t.finalize_vm(launcher).map_err(Error::TdxSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "amd-sev")]
    pub fn snp_secure_virt_prepare(
        &self,
        guest_mem: &GuestMemoryMmap,
    ) -> Result<snp::Launcher<snp::Started, RawFd, RawFd>> {
        match &self.tee {
            Some(s) => s
                .vm_prepare(&self.fd, guest_mem)
                .map_err(Error::SnpSecVirtPrepare),
            None => Err(Error::InvalidTee),
        }
    }

    #[cfg(feature = "amd-sev")]
    pub fn snp_secure_virt_measure(
        &self,
        cpuid: CpuId,
        guest_mem: &GuestMemoryMmap,
        measured_regions: Vec<MeasuredRegion>,
        launcher: snp::Launcher<snp::Started, RawFd, RawFd>,
    ) -> Result<()> {
        match &self.tee {
            Some(s) => s
                .vm_measure(cpuid, guest_mem, measured_regions, launcher)
                .map_err(Error::SnpSecVirtAttest),
            None => Err(Error::InvalidTee),
        }
    }

    /// Gets a reference to the kvm file descriptor owned by this VM.
    pub fn fd(&self) -> &VmFd {
        &self.fd
    }

    pub fn fd_owner(&self) -> Arc<VmFdOwner> {
        Arc::clone(&self.fd)
    }

    fn validate_native_effects(
        &self,
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<(), String> {
        #[cfg(not(feature = "tee"))]
        {
            self.memory.validate_native(permit)
        }
        #[cfg(feature = "tee")]
        {
            let _ = permit;
            Err("kvm/native/tee-excluded".into())
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn capture_execution(
        &mut self,
        profile: &execution::KvmCaptureProfile,
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<KvmVmState, String> {
        self.validate_native_effects(permit)?;
        if let Some(state) = &self.retained_execution {
            return Ok(state.clone());
        }
        let state = execution::native_result(
            permit,
            execution::capture_vm(
                &self.fd,
                profile,
                &mut self.retained_pit,
                #[cfg(feature = "native-device-probe")]
                &self.execution_controller_writes,
                permit,
            ),
        )?;
        self.retained_execution = Some(state.clone());
        Ok(state)
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn install_execution(
        &self,
        state: &KvmVmState,
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<(), String> {
        self.validate_native_effects(permit)?;
        execution::native_result(
            permit,
            execution::install_vm(
                &self.fd,
                state,
                #[cfg(feature = "native-device-probe")]
                &self.execution_controller_writes,
                permit,
            ),
        )
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn prepare_execution_time(
        &self,
        state: &KvmVmState,
        cpus: &[KvmCpuState],
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<Vec<KvmCpuTimePlan>, String> {
        self.validate_native_effects(permit)?;
        let mut observation = self
            .execution_clock_observation
            .lock()
            .map_err(|_| "kvm/clock/observation-lock")?;
        *observation = None;
        execution::native_result(
            permit,
            execution::prepare_vm_time(
                &self.fd,
                state,
                cpus,
                &mut observation,
                #[cfg(feature = "native-device-probe")]
                &self.execution_controller_writes,
                permit,
            ),
        )
    }

    #[cfg(all(feature = "native-execution-probe", target_arch = "x86_64"))]
    pub(crate) fn execution_time_observation(
        &self,
    ) -> std::result::Result<Option<execution::KvmClockObservation>, String> {
        Ok(*self
            .execution_clock_observation
            .lock()
            .map_err(|_| "kvm/clock/observation-lock")?)
    }

    #[cfg(all(feature = "native-device-probe", target_arch = "x86_64"))]
    pub(crate) fn execution_controller_writes(&self) -> [u64; 5] {
        std::array::from_fn(|index| {
            self.execution_controller_writes[index].load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    /// Whether x86 VM capture may already have fenced PIT or retained its controller cut.
    ///
    /// Only a failed VM capture before CPU command dispatch can use `false` to
    /// distinguish a read-only predicate refusal. This does not account for CPU
    /// owners, providers, or destination installs and is not a global no-effects proof.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn execution_fence_started(&self) -> bool {
        self.retained_pit.is_some() || self.retained_execution.is_some()
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn finish_execution_release(&mut self) {
        self.retained_execution = None;
        #[cfg(target_arch = "x86_64")]
        {
            self.retained_pit = None;
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn set_execution_controller(&mut self, controller: devices::legacy::IrqChip) {
        self.execution_controller = Some(controller);
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn capture_execution(
        &mut self,
        profile: &execution::KvmCaptureProfile,
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<KvmVmState, String> {
        self.validate_native_effects(permit)?;
        if let Some(state) = &self.retained_execution {
            return Ok(state.clone());
        }
        self.set_execution_controller(Arc::clone(&profile.controller));
        let state = execution::native_result(
            permit,
            execution::capture_arm_vm(profile, self.arm_counter_model, permit),
        )?;
        self.retained_execution = Some(state.clone());
        Ok(state)
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn install_execution(
        &self,
        state: &KvmVmState,
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<(), String> {
        self.validate_native_effects(permit)?;
        state.validate()?;
        execution::native_result(
            permit,
            self.execution_controller
                .as_ref()
                .ok_or("kvm/gic/controller-not-retained")?
                .lock()
                .map_err(|_| "kvm/gic/controller-lock")?
                .install_kvm_state(&execution::arm_gic_state(state)?),
        )
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn prepare_execution_time(
        &self,
        state: &KvmVmState,
        cpus: &[KvmCpuState],
        permit: &NativeEffectsPermit,
    ) -> std::result::Result<Vec<KvmCpuTimePlan>, String> {
        self.install_execution(state, permit)?;
        execution::native_result(permit, execution::prepare_arm_time(&self.fd, state, cpus))
    }
    #[allow(unused)]
    #[cfg(target_arch = "x86_64")]
    /// Saves and returns the Kvm Vm state.
    pub fn save_state(&self) -> Result<VmState> {
        let pitstate = self.fd.get_pit2().map_err(Error::VmGetPit2)?;

        let mut clock = self.fd.get_clock().map_err(Error::VmGetClock)?;
        // This bit is not accepted in SET_CLOCK, clear it.
        clock.flags &= !KVM_CLOCK_TSC_STABLE;

        let mut pic_master = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_MASTER,
            ..Default::default()
        };
        self.fd
            .get_irqchip(&mut pic_master)
            .map_err(Error::VmGetIrqChip)?;

        let mut pic_slave = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_SLAVE,
            ..Default::default()
        };
        self.fd
            .get_irqchip(&mut pic_slave)
            .map_err(Error::VmGetIrqChip)?;

        let mut ioapic = kvm_irqchip {
            chip_id: KVM_IRQCHIP_IOAPIC,
            ..Default::default()
        };
        self.fd
            .get_irqchip(&mut ioapic)
            .map_err(Error::VmGetIrqChip)?;

        Ok(VmState {
            pitstate,
            clock,
            pic_master,
            pic_slave,
            ioapic,
        })
    }

    #[allow(unused)]
    #[cfg(target_arch = "x86_64")]
    /// Restores the Kvm Vm state.
    pub fn restore_state(&self, state: &VmState) -> Result<()> {
        self.fd
            .set_pit2(&state.pitstate)
            .map_err(Error::VmSetPit2)?;
        self.fd.set_clock(&state.clock).map_err(Error::VmSetClock)?;
        self.fd
            .set_irqchip(&state.pic_master)
            .map_err(Error::VmSetIrqChip)?;
        self.fd
            .set_irqchip(&state.pic_slave)
            .map_err(Error::VmSetIrqChip)?;
        self.fd
            .set_irqchip(&state.ioapic)
            .map_err(Error::VmSetIrqChip)?;
        Ok(())
    }
}

#[allow(unused)]
#[cfg(target_arch = "x86_64")]
/// Structure holding VM kvm state.
pub struct VmState {
    pitstate: kvm_pit_state2,
    clock: kvm_clock_data,
    pic_master: kvm_irqchip,
    pic_slave: kvm_irqchip,
    ioapic: kvm_irqchip,
}

#[cfg(feature = "tee")]
fn unsupported_dirty(operation: DirtyOperation) -> DirtyFailure {
    DirtyFailure {
        operation,
        location: DirtyLocation::Vm,
        native_code: 0,
        effect: DirtyEffect::PreEffectRefusal,
    }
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
    /// Enable nested virtualization in the CPUID configuration.
    pub nested_enabled: bool,
    /// Expose the host's invariant TSC capability in the CPUID configuration.
    pub invariant_tsc: bool,
}

// Using this for easier explicit type-casting to help IDEs interpret the code.
type VcpuCell = Cell<Option<*mut Vcpu>>;

/// A wrapper around creating and using a kvm-based VCPU.
pub struct Vcpu {
    fd: VcpuFd,
    id: u8,
    mmio_bus: Option<devices::Bus>,
    #[allow(dead_code)]
    #[cfg_attr(all(test, target_arch = "aarch64"), allow(unused))]
    exit_evt: EventFd,

    #[cfg(target_arch = "x86_64")]
    io_bus: devices::Bus,
    #[cfg(target_arch = "x86_64")]
    cpuid: CpuId,
    #[cfg(target_arch = "x86_64")]
    msr_list: MsrList,
    #[cfg(target_arch = "x86_64")]
    kernel_enomem_workaround: bool,

    #[cfg(target_arch = "aarch64")]
    mpidr: u64,

    // The receiving end of events channel owned by the vcpu side.
    event_receiver: Receiver<VcpuEvent>,
    // The transmitting end of the events channel which will be given to the handler.
    event_sender: Option<Sender<VcpuEvent>>,
    // The receiving end of the responses channel which will be given to the handler.
    response_receiver: Option<Receiver<VcpuResponse>>,
    // The transmitting end of the responses channel owned by the vcpu side.
    #[cfg_attr(test, allow(dead_code))]
    response_sender: Sender<VcpuResponse>,

    #[cfg(feature = "tee")]
    pm_sender: Sender<WorkerMessage>,
}

impl Vcpu {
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
            cell.set(Some(self as *mut Vcpu));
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

    /// Runs `func` for the `Vcpu` associated with the current thread.
    ///
    /// It requires that `init_thread_local_data()` was run on this thread.
    ///
    /// Fails if there is no `Vcpu` associated with the current thread.
    ///
    /// # Safety
    ///
    /// This is marked unsafe as it allows temporary aliasing through
    /// dereferencing from pointer an already borrowed `Vcpu`.
    unsafe fn run_on_thread_local<F>(func: F) -> Result<()>
    where
        F: FnOnce(&mut Vcpu),
    {
        unsafe {
            Self::TLS_VCPU_PTR.with(|cell: &VcpuCell| {
                if let Some(vcpu_ptr) = cell.get() {
                    // Dereferencing here is safe since `TLS_VCPU_PTR` is populated/non-empty,
                    // and it is being cleared on `Vcpu::drop` so there is no dangling pointer.
                    let vcpu_ref: &mut Vcpu = &mut *vcpu_ptr;
                    func(vcpu_ref);
                    Ok(())
                } else {
                    Err(Error::VcpuTlsNotPresent)
                }
            })
        }
    }

    /// Registers a signal handler which makes use of TLS and kvm immediate exit to
    /// kick the vcpu running on the current thread, if there is one.
    pub fn register_kick_signal_handler() {
        extern "C" fn handle_signal(_: c_int, _: *mut siginfo_t, _: *mut c_void) {
            // This is safe because it's temporarily aliasing the `Vcpu` object, but we are
            // only reading `vcpu.fd` which does not change for the lifetime of the `Vcpu`.
            unsafe {
                let _ = Vcpu::run_on_thread_local(|vcpu: &mut Vcpu| {
                    vcpu.fd.set_kvm_immediate_exit(1);
                    fence(Ordering::Release);
                });
            }
        }

        register_signal_handler(sigrtmin() + VCPU_RTSIG_OFFSET, handle_signal)
            .expect("Failed to register vcpu signal handler");
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `cpuid` - The `CpuId` listing the supported capabilities of this vcpu.
    /// * `msr_list` - The `MsrList` listing the supported MSRs for this vcpu.
    /// * `io_bus` - The io-bus used to access port-io devices.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    #[cfg(target_arch = "x86_64")]
    pub fn new_x86_64(
        id: u8,
        vm_fd: &VmFd,
        cpuid: CpuId,
        msr_list: MsrList,
        io_bus: devices::Bus,
        exit_evt: EventFd,
        #[cfg(feature = "tee")] pm_sender: Sender<WorkerMessage>,
    ) -> Result<Self> {
        let kvm_vcpu = vm_fd.create_vcpu(id as u64).map_err(Error::VcpuFd)?;
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        let kernel_enomem_workaround = if env::var_os("KRUN_ENOMEM_WORKAROUND").is_some() {
            debug!("Enabling ENOMEM workaround");
            true
        } else {
            false
        };

        // Initially the cpuid per vCPU is the one supported by this VM.
        Ok(Vcpu {
            fd: kvm_vcpu,
            id,
            mmio_bus: None,
            exit_evt,
            io_bus,
            cpuid,
            msr_list,
            kernel_enomem_workaround,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
            #[cfg(feature = "tee")]
            pm_sender,
        })
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    /// * `create_ts` - A timestamp used by the vcpu to calculate its lifetime.
    #[cfg(target_arch = "aarch64")]
    pub fn new_aarch64(id: u8, vm_fd: &VmFd, exit_evt: EventFd) -> Result<Self> {
        let kvm_vcpu = vm_fd.create_vcpu(id as u64).map_err(Error::VcpuFd)?;
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        Ok(Vcpu {
            fd: kvm_vcpu,
            id,
            mmio_bus: None,
            exit_evt,
            mpidr: 0,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
        })
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm_fd` - The kvm `VmFd` for the virtual machine this vcpu will get attached to.
    /// * `exit_evt` - An `EventFd` that will be written into when this vcpu exits.
    /// * `create_ts` - A timestamp used by the vcpu to calculate its lifetime.
    #[cfg(target_arch = "riscv64")]
    pub fn new_riscv64(id: u8, vm_fd: &VmFd, exit_evt: EventFd) -> Result<Self> {
        let kvm_vcpu = vm_fd.create_vcpu(id as u64).map_err(Error::VcpuFd)?;
        let (event_sender, event_receiver) = unbounded();
        let (response_sender, response_receiver) = unbounded();

        Ok(Vcpu {
            fd: kvm_vcpu,
            id,
            mmio_bus: None,
            exit_evt,
            event_receiver,
            event_sender: Some(event_sender),
            response_receiver: Some(response_receiver),
            response_sender,
        })
    }

    /// Returns the cpu index as seen by the guest OS.
    pub fn cpu_index(&self) -> u8 {
        self.id
    }

    /// Gets the MPIDR register value.
    #[cfg(target_arch = "aarch64")]
    pub fn get_mpidr(&self) -> u64 {
        self.mpidr
    }

    /// Sets a MMIO bus for this vcpu.
    pub fn set_mmio_bus(&mut self, mmio_bus: devices::Bus) {
        self.mmio_bus = Some(mmio_bus);
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(unused_variables)]
    /// Configures a x86_64 specific vcpu and should be called once per vcpu.
    ///
    /// # Arguments
    ///
    /// * `machine_config` - The machine configuration of this microvm needed for the CPUID configuration.
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_start_addr` - Offset from `guest_mem` at which the kernel starts.
    pub fn configure_x86_64(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        kernel_start_addr: GuestAddress,
        vcpu_config: &VcpuConfig,
        kernel_boot: bool,
        pvh: bool,
    ) -> Result<()> {
        let cpuid_vm_spec = VmSpec::new(
            self.id,
            vcpu_config.vcpu_count,
            vcpu_config.ht_enabled,
            vcpu_config.nested_enabled,
            vcpu_config.invariant_tsc,
        )
        .map_err(Error::CpuId)?;

        filter_cpuid(&mut self.cpuid, &cpuid_vm_spec).map_err(|e| {
            error!("Failure in configuring CPUID for vcpu {}: {:?}", self.id, e);
            Error::CpuId(e)
        })?;

        if let Some(template) = vcpu_config.cpu_template {
            match template {
                CpuFeaturesTemplate::T2 => {
                    t2::set_cpuid_entries(&mut self.cpuid, &cpuid_vm_spec).map_err(Error::CpuId)?
                }
                CpuFeaturesTemplate::C3 => {
                    c3::set_cpuid_entries(&mut self.cpuid, &cpuid_vm_spec).map_err(Error::CpuId)?
                }
            }
        }

        self.fd
            .set_cpuid2(&self.cpuid)
            .map_err(Error::VcpuSetCpuid)?;

        if kernel_boot {
            arch::x86_64::msr::setup_msrs(&self.fd).map_err(Error::MSRSConfiguration)?;
            arch::x86_64::regs::setup_regs(&self.fd, kernel_start_addr.raw_value(), self.id, pvh)
                .map_err(Error::REGSConfiguration)?;
            arch::x86_64::regs::setup_fpu(&self.fd).map_err(Error::FPUConfiguration)?;
            arch::x86_64::regs::setup_sregs(guest_mem, &self.fd, self.id, pvh)
                .map_err(Error::SREGSConfiguration)?;
            arch::x86_64::interrupts::set_lint(&self.fd).map_err(Error::LocalIntConfiguration)?;
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Configures an aarch64 specific vcpu.
    ///
    /// # Arguments
    ///
    /// * `vm_fd` - The kvm `VmFd` for this microvm.
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_load_addr` - Offset from `guest_mem` at which the kernel is loaded.
    pub fn configure_aarch64(
        &mut self,
        vm_fd: &VmFd,
        mem_info: &ArchMemoryInfo,
        kernel_load_addr: GuestAddress,
    ) -> Result<()> {
        let mut kvi: kvm_bindings::kvm_vcpu_init = kvm_bindings::kvm_vcpu_init::default();

        // This reads back the kernel's preferred target type.
        vm_fd
            .get_preferred_target(&mut kvi)
            .map_err(Error::VcpuArmPreferredTarget)?;
        // We already checked that the capability is supported.
        kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PSCI_0_2;
        // Non-boot cpus are powered off initially.
        if self.id > 0 {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_POWER_OFF;
        }

        if vm_fd.check_extension(kvm_ioctls::Cap::ArmPtrAuthAddress) {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PTRAUTH_ADDRESS;
        }
        if vm_fd.check_extension(kvm_ioctls::Cap::ArmPtrAuthGeneric) {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PTRAUTH_GENERIC;
        }

        // Expose SVE to the guest when the host can virtualise it.
        let sve = vm_fd.check_extension(kvm_ioctls::Cap::ArmSve);
        if sve {
            kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_SVE;
        }

        self.fd.vcpu_init(&kvi).map_err(Error::VcpuArmInit)?;

        // Must precede any register access; KVM returns -EPERM until finalized.
        if sve {
            self.fd
                .vcpu_finalize(&(kvm_bindings::KVM_ARM_VCPU_SVE as std::os::raw::c_int))
                .map_err(Error::VcpuArmFinalize)?;
        }

        arch::aarch64::regs::setup_regs(&self.fd, self.id, kernel_load_addr.raw_value(), mem_info)
            .map_err(Error::REGSConfiguration)?;

        self.mpidr = arch::aarch64::regs::read_mpidr(&self.fd).map_err(Error::REGSConfiguration)?;

        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    /// Configures an riscv64 specific vcpu.
    ///
    /// # Arguments
    ///
    /// * `vm_fd` - The kvm `VmFd` for this microvm.
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_load_addr` - Offset from `guest_mem` at which the kernel is loaded.
    pub fn configure_riscv64(
        &mut self,
        _vm_fd: &VmFd,
        guest_mem: &GuestMemoryMmap,
        kernel_load_addr: GuestAddress,
    ) -> Result<()> {
        arch::riscv64::regs::setup_regs(&self.fd, self.id, kernel_load_addr.raw_value(), guest_mem)
            .map_err(Error::REGSConfiguration)?;
        Ok(())
    }

    /// Detects the host RISC-V ISA (base extensions, multi-letter
    /// extensions, cache block sizes) by querying this vCPU's KVM
    /// registers. Must be called on an already-created vCPU (e.g. vCPU 0),
    /// since `detect_host_isa()` reads existing registers rather than
    /// creating a new vCPU.
    #[cfg(target_arch = "riscv64")]
    pub fn detect_riscv_isa(&self) -> Result<arch::riscv64::linux::kvm::RiscvIsaInfo> {
        arch::riscv64::linux::kvm::detect_host_isa(&self.fd).map_err(Error::IsaDetection)
    }

    /// Moves the vcpu to its own thread and constructs a VcpuHandle.
    /// The handle can be used to control the remote vcpu.
    pub fn start_threaded(mut self) -> Result<VcpuHandle> {
        let event_sender = self.event_sender.take().unwrap();
        let response_receiver = self.response_receiver.take().unwrap();
        let (init_tls_sender, init_tls_receiver) = unbounded();
        let vcpu_thread = thread::Builder::new()
            .name(format!("fc_vcpu {}", self.cpu_index()))
            .spawn(move || {
                self.init_thread_local_data()
                    .expect("Cannot cleanly initialize vcpu TLS.");

                init_tls_sender
                    .send(true)
                    .expect("Cannot notify vcpu TLS initialization.");

                self.run();
            })
            .map_err(Error::VcpuSpawn)?;

        init_tls_receiver
            .recv()
            .expect("Error waiting for TLS initialization.");

        Ok(VcpuHandle::new(
            event_sender,
            response_receiver,
            vcpu_thread,
        ))
    }

    #[allow(unused)]
    #[cfg(target_arch = "x86_64")]
    fn save_state(&self) -> Result<VcpuState> {
        /*
         * Ordering requirements:
         *
         * KVM_GET_MP_STATE calls kvm_apic_accept_events(), which might modify
         * vCPU/LAPIC state. As such, it must be done before most everything
         * else, otherwise we cannot restore everything and expect it to work.
         *
         * KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
         * still running.
         *
         * KVM_GET_LAPIC may change state of LAPIC before returning it.
         *
         * GET_VCPU_EVENTS should probably be last to save. The code looks as
         * it might as well be affected by internal state modifications of the
         * GET ioctls.
         *
         * SREGS saves/restores a pending interrupt, similar to what
         * VCPU_EVENTS also does.
         *
         * GET_MSRS requires a pre-populated data structure to do something
         * meaningful. For SET_MSRS it will then contain good data.
         */

        // Build the list of MSRs we want to save.
        let num_msrs = self.msr_list.as_fam_struct_ref().nmsrs as usize;
        let mut msrs = Msrs::new(num_msrs).unwrap();
        {
            let indices = self.msr_list.as_slice();
            let msr_entries = msrs.as_mut_slice();
            assert_eq!(indices.len(), msr_entries.len());
            for (pos, index) in indices.iter().enumerate() {
                msr_entries[pos].index = *index;
            }
        }
        let mp_state = self.fd.get_mp_state().map_err(Error::VcpuGetMpState)?;
        let regs = self.fd.get_regs().map_err(Error::VcpuGetRegs)?;
        let sregs = self.fd.get_sregs().map_err(Error::VcpuGetSregs)?;
        let xsave = self.fd.get_xsave().map_err(Error::VcpuGetXsave)?;
        let xcrs = self.fd.get_xcrs().map_err(Error::VcpuGetXcrs)?;
        let debug_regs = self.fd.get_debug_regs().map_err(Error::VcpuGetDebugRegs)?;
        let lapic = self.fd.get_lapic().map_err(Error::VcpuGetLapic)?;
        let nmsrs = self.fd.get_msrs(&mut msrs).map_err(Error::VcpuGetMsrs)?;
        assert_eq!(nmsrs, num_msrs);
        let vcpu_events = self
            .fd
            .get_vcpu_events()
            .map_err(Error::VcpuGetVcpuEvents)?;
        Ok(VcpuState {
            cpuid: self.cpuid.clone(),
            msrs,
            debug_regs,
            lapic,
            mp_state,
            regs,
            sregs,
            vcpu_events,
            xcrs,
            xsave,
        })
    }

    #[allow(unused)]
    #[cfg(target_arch = "x86_64")]
    fn restore_state(&self, state: VcpuState) -> Result<()> {
        /*
         * Ordering requirements:
         *
         * KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
         * still running.
         *
         * Some SET ioctls (like set_mp_state) depend on kvm_vcpu_is_bsp(), so
         * if we ever change the BSP, we have to do that before restoring anything.
         * The same seems to be true for CPUID stuff.
         *
         * SREGS saves/restores a pending interrupt, similar to what
         * VCPU_EVENTS also does.
         *
         * SET_REGS clears pending exceptions unconditionally, thus, it must be
         * done before SET_VCPU_EVENTS, which restores it.
         *
         * SET_LAPIC must come after SET_SREGS, because the latter restores
         * the apic base msr.
         *
         * SET_LAPIC must come before SET_MSRS, because the TSC deadline MSR
         * only restores successfully, when the LAPIC is correctly configured.
         */
        self.fd
            .set_cpuid2(&state.cpuid)
            .map_err(Error::VcpuSetCpuid)?;
        self.fd
            .set_mp_state(state.mp_state)
            .map_err(Error::VcpuSetMpState)?;
        self.fd.set_regs(&state.regs).map_err(Error::VcpuSetRegs)?;
        self.fd
            .set_sregs(&state.sregs)
            .map_err(Error::VcpuSetSregs)?;
        unsafe {
            self.fd
                .set_xsave(&state.xsave)
                .map_err(Error::VcpuSetXsave)?;
        }
        self.fd.set_xcrs(&state.xcrs).map_err(Error::VcpuSetXcrs)?;
        self.fd
            .set_debug_regs(&state.debug_regs)
            .map_err(Error::VcpuSetDebugRegs)?;
        self.fd
            .set_lapic(&state.lapic)
            .map_err(Error::VcpuSetLapic)?;
        self.fd.set_msrs(&state.msrs).map_err(Error::VcpuSetMsrs)?;
        self.fd
            .set_vcpu_events(&state.vcpu_events)
            .map_err(Error::VcpuSetVcpuEvents)?;
        Ok(())
    }

    /// Runs the vCPU in KVM context and handles the kvm exit reason.
    ///
    /// Returns error or enum specifying whether emulation was handled or interrupted.
    fn run_emulation(&mut self) -> Result<VcpuEmulation> {
        // This is a workaround for a kernel bug in the Linux
        // kernel (6.12 and 6.13).
        // https://github.com/containers/libkrun/issues/314#issuecomment-2818154193
        #[cfg(target_arch = "x86_64")]
        {
            if self.kernel_enomem_workaround {
                thread::sleep(Duration::from_millis(5));
            }
        }

        match self.fd.run() {
            Ok(run) => match run {
                #[cfg(feature = "tee")]
                VcpuExit::Hypercall(hypercall) => {
                    if hypercall.nr != 12
                    /* KVM_HC_MAP_GPA_RANGE */
                    {
                        return Err(Error::VcpuUnsupportedHypercall);
                    }

                    let gpa = hypercall.args[0];
                    let size = hypercall.args[1] * 0x1000; /* TARGET_PAGE_SIZE */
                    let attributes = hypercall.args[2];

                    let private = !matches!(attributes, 0);

                    let mem_properties = MemoryProperties { gpa, size, private };

                    let (response_sender, response_receiver) = unbounded();
                    self.pm_sender
                        .send(WorkerMessage::ConvertMemory(
                            response_sender.clone(),
                            mem_properties,
                        ))
                        .unwrap();
                    if !response_receiver.recv().unwrap() {
                        error!(
                            "Unable to convert memory with properties: gpa: 0x{gpa:x} size: 0x{size:x} to_private: {private}"
                        );
                        return Err(Error::VcpuUnhandledKvmExit);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoIn(addr, data) => {
                    self.io_bus.read(0, u64::from(addr), data);
                    Ok(VcpuEmulation::Handled)
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoOut(addr, data) => {
                    self.io_bus.write(0, u64::from(addr), data);
                    Ok(VcpuEmulation::Handled)
                }
                #[cfg(feature = "tee")]
                VcpuExit::MemoryFault { gpa, size, flags } => {
                    if flags & !kvm_bindings::KVM_MEMORY_EXIT_FLAG_PRIVATE as u64 != 0 {
                        println!("KVM_EXIT_MEMORY_FAULT: Unknown flag {flags}");
                        Err(Error::VcpuUnhandledKvmExit)
                    } else {
                        let private = (flags & (KVM_MEMORY_EXIT_FLAG_PRIVATE as u64)) != 0;
                        let mem_properties = MemoryProperties { gpa, size, private };
                        let (response_sender, response_receiver) = unbounded();
                        self.pm_sender
                            .send(WorkerMessage::ConvertMemory(
                                response_sender.clone(),
                                mem_properties,
                            ))
                            .unwrap();
                        if !response_receiver.recv().unwrap() {
                            error!(
                                "Unable to convert memory with properties: gpa: 0x{gpa:x} size: 0x{size:x} to_private: {private}"
                            );
                            return Err(Error::VcpuUnhandledKvmExit);
                        }
                        Ok(VcpuEmulation::Handled)
                    }
                }
                VcpuExit::MmioRead(addr, data) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        mmio_bus.read(0, addr, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::MmioWrite(addr, data) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        mmio_bus.write(0, addr, data);
                    }
                    Ok(VcpuEmulation::Handled)
                }
                // With a split irqchip, KVM exits here when the guest ends a
                // level-triggered interrupt (EOI). Forward it to the userspace
                // IOAPIC by writing the vector to its EOI register.
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoapicEoi(vector) => {
                    if let Some(ref mmio_bus) = self.mmio_bus {
                        mmio_bus.write(0, IOAPIC_EOI_ADDRESS, &u32::from(vector).to_ne_bytes());
                    }
                    Ok(VcpuEmulation::Handled)
                }
                VcpuExit::Hlt => {
                    info!("Received KVM_EXIT_HLT signal");
                    Ok(VcpuEmulation::Stopped)
                }
                VcpuExit::Shutdown => {
                    info!("Received KVM_EXIT_SHUTDOWN signal");
                    Ok(VcpuEmulation::Stopped)
                }
                // Documentation specifies that below kvm exits are considered
                // errors.
                VcpuExit::FailEntry(reason, vcpu) => {
                    error!("Received KVM_EXIT_FAIL_ENTRY signal: reason={reason}, vcpu={vcpu}");
                    Err(Error::VcpuUnhandledKvmExit)
                }
                VcpuExit::InternalError => {
                    error!("Received KVM_EXIT_INTERNAL_ERROR signal");
                    Err(Error::VcpuUnhandledKvmExit)
                }
                VcpuExit::SystemEvent(event, _reason) => match event {
                    KVM_SYSTEM_EVENT_SHUTDOWN => {
                        info!("Received KVM_SYSTEM_EVENT_SHUTDOWN");
                        Ok(VcpuEmulation::Stopped)
                    }
                    KVM_SYSTEM_EVENT_RESET => {
                        info!("Received KVM_SYSTEM_EVENT_RESET");
                        Ok(VcpuEmulation::Reset)
                    }
                    _ => {
                        error!("Received an unexpected System Event: {event}");
                        Ok(VcpuEmulation::Stopped)
                    }
                },
                r => {
                    // TODO: Are we sure we want to finish running a vcpu upon
                    // receiving a vm exit that is not necessarily an error?
                    error!("Unexpected exit reason on vcpu run: {r:?}");
                    Err(Error::VcpuUnhandledKvmExit)
                }
            },
            // The unwrap on raw_os_error can only fail if we have a logic
            // error in our code in which case it is better to panic.
            Err(ref e) => {
                match e.errno() {
                    libc::EAGAIN => Ok(VcpuEmulation::Handled),
                    libc::EINTR => {
                        self.fd.set_kvm_immediate_exit(0);
                        // Notify that this KVM_RUN was interrupted.
                        Ok(VcpuEmulation::Interrupted)
                    }
                    _ => {
                        error!("Failure during vcpu run: {e}");
                        Err(Error::VcpuUnhandledKvmExit)
                    }
                }
            }
        }
    }

    /// Main loop of the vCPU thread.
    ///
    /// Runs the vCPU in KVM context in a loop. Handles KVM_EXITs then goes back in.
    /// Note that the state of the VCPU and associated VM must be setup first for this to do
    /// anything useful.
    pub fn run(&mut self) {
        // Start running the machine state in the `Paused` state.
        StateMachine::run(self, Self::paused);
    }

    // This is the main loop of the `Running` state.
    fn running(&mut self) -> StateMachine<Self> {
        loop {
            // Several queued requests can share one KVM kick.
            match self.event_receiver.try_recv() {
                Ok(VcpuEvent::Pause(reply)) => {
                    let _ = reply.send(self.pause_response());
                    return StateMachine::next(Self::paused);
                }
                Ok(VcpuEvent::Resume(reply)) => {
                    let _ = reply.send(());
                    continue;
                }
                #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                Ok(VcpuEvent::RestoreCounter { reply, .. }) => {
                    let _ = reply.send(Err(format!(
                        "vcpu {}: cannot restore the guest's counter while running",
                        self.id
                    )));
                    continue;
                }
                Err(TryRecvError::Disconnected) => {
                    return self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR));
                }
                Err(TryRecvError::Empty) => {}
            }

            // This loop is here just for optimizing the emulation path.
            // No point in ticking the state machine if there are no external events.
            loop {
                match self.run_emulation() {
                    // Emulation ran successfully, continue.
                    Ok(VcpuEmulation::Handled) => (),
                    // Emulation was interrupted, check external events.
                    Ok(VcpuEmulation::Interrupted) => break,
                    // If the guest was rebooted or halted:
                    // - vCPU0 will always exit out of `KVM_RUN` with KVM_EXIT_SHUTDOWN or
                    //   KVM_EXIT_HLT.
                    // - the other vCPUs won't ever exit out of `KVM_RUN`, but they won't consume CPU.
                    // Moreover if we allow the vCPU0 thread to finish execution, this might generate a
                    // seccomp failure because musl calls `sigprocmask` as part of `pthread_exit`.
                    // So we pause vCPU0 and send a signal to the emulation thread to stop the VMM.
                    Ok(VcpuEmulation::Stopped) => {
                        return self.exit(VcpuResponse::Exited(FC_EXIT_CODE_OK));
                    }
                    Ok(VcpuEmulation::Reset) => return self.exit(VcpuResponse::Reset),
                    // Emulation errors lead to vCPU exit.
                    Err(_) => return self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR)),
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn pause_response(&self) -> result::Result<Option<u64>, String> {
        // Keeps the guest's soft lockup watchdog quiet on resume. Fails when the
        // guest doesn't use kvmclock.
        if let Err(e) = self.fd.kvmclock_ctrl() {
            debug!("KVM_KVMCLOCK_CTRL: {e}");
        }
        Ok(None)
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    fn pause_response(&self) -> result::Result<Option<u64>, String> {
        read_counter(&self.fd).map(Some).map_err(|e| {
            format!(
                "vcpu {}: failed to read the guest's counter: {e:?}",
                self.id
            )
        })
    }

    // This is the main loop of the `Paused` state.
    fn paused(&mut self) -> StateMachine<Self> {
        match self.event_receiver.recv() {
            Ok(VcpuEvent::Pause(reply)) => {
                let _ = reply.send(self.pause_response());
                StateMachine::next(Self::paused)
            }
            Ok(VcpuEvent::Resume(reply)) => {
                let _ = reply.send(());
                StateMachine::next(Self::running)
            }
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            Ok(VcpuEvent::RestoreCounter { counter, reply }) => {
                let result = write_counter(&self.fd, counter).map_err(|e| {
                    format!(
                        "vcpu {}: failed to restore the guest's counter: {e:?}",
                        self.id
                    )
                });
                let _ = reply.send(result);
                StateMachine::next(Self::paused)
            }
            // Unhandled exit of the other end.
            Err(_) => {
                // Move to 'exited' state.
                self.exit(VcpuResponse::Exited(FC_EXIT_CODE_GENERIC_ERROR))
            }
        }
    }

    #[cfg(not(test))]
    // Transition to the exited state.
    fn exit(&mut self, response: VcpuResponse) -> StateMachine<Self> {
        self.response_sender
            .send(response)
            .expect("failed to send exit status");

        if let Err(e) = self.exit_evt.write(1) {
            error!("Failed signaling vcpu exit event: {e}");
        }

        // State machine reached its end.
        StateMachine::next(Self::exited)
    }

    #[cfg(not(test))]
    // This is the main loop of the `Exited` state.
    fn exited(&mut self) -> StateMachine<Self> {
        // Wait indefinitely.
        // The VMM thread will kill the entire process.
        let barrier = Barrier::new(2);
        barrier.wait();

        StateMachine::finish()
    }

    #[cfg(feature = "tdx")]
    pub fn tdx_secure_virt_prepare(&self, launcher: &mut tdx::launch::Launcher) {
        use std::os::fd::AsRawFd;
        launcher.add_vcpu_fd(self.fd.as_raw_fd());
    }

    #[cfg(test)]
    // In tests the main/vmm thread exits without 'exit()'ing the whole process.
    // All channels get closed on the other side while this Vcpu thread is still running.
    // This Vcpu thread should just do a clean finish without reporting back to the main thread.
    fn exit(&mut self, _: VcpuResponse) -> StateMachine<Self> {
        // State machine reached its end.
        StateMachine::finish()
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        let _ = self.reset_thread_local_data();
    }
}

#[cfg(target_arch = "x86_64")]
/// Structure holding VCPU kvm state.
pub struct VcpuState {
    cpuid: CpuId,
    msrs: Msrs,
    debug_regs: kvm_debugregs,
    lapic: kvm_lapic_state,
    mp_state: kvm_mp_state,
    regs: kvm_regs,
    sregs: kvm_sregs,
    vcpu_events: kvm_vcpu_events,
    xcrs: kvm_xcrs,
    xsave: kvm_xsave,
}

#[derive(Debug)]
/// List of events that the Vcpu can receive.
pub enum VcpuEvent {
    /// Pause the Vcpu.
    Pause(Sender<result::Result<Option<u64>, String>>),
    /// Event that should resume the Vcpu.
    Resume(Sender<()>),
    /// Set the guest's counter while paused.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    RestoreCounter {
        counter: u64,
        reply: Sender<result::Result<(), String>>,
    },
}

#[derive(Debug, Eq, PartialEq)]
#[allow(dead_code)]
/// List of responses that the Vcpu reports.
pub enum VcpuResponse {
    /// Vcpu is stopped.
    Exited(u8),
    /// The guest asked for a reset.
    Reset,
}

/// Wrapper over Vcpu that hides the underlying interactions with the Vcpu thread.
pub struct VcpuHandle {
    event_sender: Sender<VcpuEvent>,
    response_receiver: Receiver<VcpuResponse>,
    // Rust JoinHandles have to be wrapped in Option if you ever plan on 'join()'ing them.
    // We want to be able to join these threads in tests.
    vcpu_thread: Option<thread::JoinHandle<()>>,
}

impl VcpuHandle {
    pub fn new(
        event_sender: Sender<VcpuEvent>,
        response_receiver: Receiver<VcpuResponse>,
        vcpu_thread: thread::JoinHandle<()>,
    ) -> Self {
        Self {
            event_sender,
            response_receiver,
            vcpu_thread: Some(vcpu_thread),
        }
    }

    pub fn send_event(&self, event: VcpuEvent) -> Result<()> {
        // Use expect() to crash if the other thread closed this channel.
        self.event_sender
            .send(event)
            .expect("event sender channel closed on vcpu end.");
        // Kick the vcpu so it picks up the message.
        self.vcpu_thread
            .as_ref()
            // Safe to unwrap since constructor make this 'Some'.
            .unwrap()
            .kill(sigrtmin() + VCPU_RTSIG_OFFSET)
            .map_err(Error::SignalVcpu)?;
        Ok(())
    }

    pub fn response_receiver(&self) -> &Receiver<VcpuResponse> {
        &self.response_receiver
    }
}

enum VcpuEmulation {
    Handled,
    Interrupted,
    Reset,
    Stopped,
}

#[cfg(test)]
mod tests {
    use crossbeam_channel::{bounded, unbounded};
    use libc::{_SC_PAGESIZE, sysconf};
    use std::sync::{Arc, Barrier};

    use super::*;
    #[cfg(target_arch = "aarch64")]
    use crate::vmm::builder::Payload;
    #[cfg(target_arch = "aarch64")]
    use crate::vmm::builder::create_guest_memory;
    use devices;
    #[cfg(target_arch = "x86_64")]
    use devices::legacy::KvmIoapic;

    use utils::signal::validate_signal_num;

    // In tests we need to close any pending Vcpu threads on test completion.
    impl Drop for VcpuHandle {
        fn drop(&mut self) {
            // Make sure the Vcpu is out of KVM_RUN.
            let (reply, _) = bounded(1);
            self.send_event(VcpuEvent::Pause(reply)).unwrap();
            // Close the original channel so that the Vcpu thread errors and goes to exit state.
            let (event_sender, _event_receiver) = unbounded();
            self.event_sender = event_sender;
            // Wait for the Vcpu thread to finish execution
            self.vcpu_thread.take().unwrap().join().unwrap();
        }
    }

    fn host_page_size() -> usize {
        unsafe { sysconf(_SC_PAGESIZE).try_into().unwrap() }
    }

    // Auxiliary function being used throughout the tests.
    fn setup_vcpu(mem_size: usize) -> (Vm, Vcpu, GuestMemoryMmap) {
        let mem_size = mem_size.next_multiple_of(host_page_size());
        let kvm = KvmContext::new().unwrap();
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let mut vm = Vm::new(kvm.fd()).expect("Cannot create new vm");
        #[cfg(target_arch = "x86_64")]
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();
        assert!(vm.memory_init(&gm, kvm.max_memslots()).is_ok());

        let exit_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap();

        let vcpu;
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            vcpu = Vcpu::new_x86_64(
                1,
                vm.fd(),
                vm.supported_cpuid().clone(),
                vm.supported_msrs().clone(),
                devices::Bus::new(),
                exit_evt,
            )
            .unwrap();
        }
        #[cfg(target_arch = "aarch64")]
        {
            vcpu = Vcpu::new_aarch64(1, vm.fd(), exit_evt).unwrap();
        }

        (vm, vcpu, gm)
    }

    #[test]
    fn test_set_mmio_bus() {
        let (_, mut vcpu, _) = setup_vcpu(0x1000);
        assert!(vcpu.mmio_bus.is_none());
        vcpu.set_mmio_bus(devices::Bus::new());
        assert!(vcpu.mmio_bus.is_some());
    }

    #[ignore]
    #[test]
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn test_get_supported_cpuid() {
        let kvm = KvmContext::new().unwrap();
        let vm = Vm::new(kvm.fd()).expect("Cannot create new vm");
        let cpuid = kvm
            .kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .expect("Cannot get supported cpuid");
        assert_eq!(vm.supported_cpuid().as_slice(), cpuid.as_slice());
    }

    #[test]
    fn test_vm_memory_init() {
        let mut kvm_context = KvmContext::new().unwrap();
        let mut vm = Vm::new(kvm_context.fd()).expect("Cannot create new vm");

        // Create valid memory region and test that the initialization is successful.
        let page_size = host_page_size();
        let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), page_size)]).unwrap();
        assert!(vm.memory_init(&gm, kvm_context.max_memslots()).is_ok());

        // Set the maximum number of memory slots to 1 in KvmContext to check the error
        // path of memory_init. Create 2 non-overlapping memory slots.
        kvm_context.max_memslots = 1;
        let gm = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), page_size),
            (GuestAddress(page_size as u64), page_size),
        ])
        .unwrap();
        assert!(matches!(
            vm.memory_init(&gm, kvm_context.max_memslots()),
            Err(Error::NotEnoughMemorySlots)
        ));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_configure_vcpu() {
        let (_vm, mut vcpu, vm_mem) = setup_vcpu(0x10000);

        let mut vcpu_config = VcpuConfig {
            vcpu_count: 1,
            ht_enabled: false,
            cpu_template: None,
            nested_enabled: false,
            invariant_tsc: false,
        };

        assert!(
            vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
                .is_ok()
        );

        // Test configure while using the T2 template.
        vcpu_config.cpu_template = Some(CpuFeaturesTemplate::T2);
        assert!(
            vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
                .is_ok()
        );

        // Test configure while using the C3 template.
        vcpu_config.cpu_template = Some(CpuFeaturesTemplate::C3);
        assert!(
            vcpu.configure_x86_64(&vm_mem, GuestAddress(0), &vcpu_config, true, false)
                .is_ok()
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_configure_vcpu() {
        let kvm = KvmContext::new().unwrap();
        let (guest_memory, arch_memory_info, _shm_manager, _payload_config) = create_guest_memory(
            128,
            None,
            #[cfg(feature = "tee")]
            None,
            #[cfg(feature = "tee")]
            None,
            None,
            &[],
            None,
            false,
            &Payload::Empty,
            false,
            #[cfg(feature = "tee")]
            None,
        )
        .unwrap();
        let mut vm = Vm::new(kvm.fd()).expect("new vm failed");
        assert!(vm.memory_init(&guest_memory, kvm.max_memslots()).is_ok());

        // Try it for when vcpu id is 0.
        let mut vcpu = Vcpu::new_aarch64(
            0,
            vm.fd(),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();

        assert!(
            vcpu.configure_aarch64(vm.fd(), &arch_memory_info, GuestAddress(0))
                .is_ok()
        );

        // Try it for when vcpu id is NOT 0.
        let mut vcpu = Vcpu::new_aarch64(
            1,
            vm.fd(),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();

        assert!(
            vcpu.configure_aarch64(vm.fd(), &arch_memory_info, GuestAddress(0))
                .is_ok()
        );
    }

    #[test]
    fn test_vcpu_tls() {
        let (_, mut vcpu, _) = setup_vcpu(0x1000);

        // Running on the TLS vcpu should fail before we actually initialize it.
        unsafe {
            assert!(Vcpu::run_on_thread_local(|_| ()).is_err());
        }

        // Initialize vcpu TLS.
        vcpu.init_thread_local_data().unwrap();

        // Validate TLS vcpu is the local vcpu by changing the `id` then validating against
        // the one in TLS.
        vcpu.id = 12;
        unsafe {
            assert!(Vcpu::run_on_thread_local(|v| assert_eq!(v.id, 12)).is_ok());
        }

        // Reset vcpu TLS.
        assert!(vcpu.reset_thread_local_data().is_ok());

        // Running on the TLS vcpu after TLS reset should fail.
        unsafe {
            assert!(Vcpu::run_on_thread_local(|_| ()).is_err());
        }

        // Second reset should return error.
        assert!(vcpu.reset_thread_local_data().is_err());
    }

    #[test]
    fn test_invalid_tls() {
        let (_, mut vcpu, _) = setup_vcpu(0x1000);
        // Initialize vcpu TLS.
        vcpu.init_thread_local_data().unwrap();
        // Trying to initialize non-empty TLS should error.
        vcpu.init_thread_local_data().unwrap_err();
    }

    #[test]
    fn test_vcpu_kick() {
        Vcpu::register_kick_signal_handler();
        let (vm, mut vcpu, _mem) = setup_vcpu(0x1000);

        let mut kvm_run =
            KvmRunWrapper::mmap_from_fd(&vcpu.fd, vm.fd.run_size()).expect("cannot mmap kvm-run");
        let success = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let vcpu_success = success.clone();
        let barrier = Arc::new(Barrier::new(2));
        let vcpu_barrier = barrier.clone();
        // Start Vcpu thread which will be kicked with a signal.
        let handle = std::thread::Builder::new()
            .name("test_vcpu_kick".to_string())
            .spawn(move || {
                vcpu.init_thread_local_data().unwrap();
                // Notify TLS was populated.
                vcpu_barrier.wait();
                // Loop for max 1 second to check if the signal handler has run.
                for _ in 0..10 {
                    if kvm_run.as_mut_ref().immediate_exit == 1 {
                        // Signal handler has run and set immediate_exit to 1.
                        vcpu_success.store(true, Ordering::Release);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            })
            .expect("cannot start thread");

        // Wait for the vcpu to initialize its TLS.
        barrier.wait();
        // Kick the Vcpu using the custom signal.
        handle
            .kill(sigrtmin() + VCPU_RTSIG_OFFSET)
            .expect("failed to signal thread");
        handle.join().expect("failed to join thread");
        // Verify that the Vcpu saw its kvm immediate-exit as set.
        assert!(success.load(Ordering::Acquire));
    }

    #[test]
    fn test_vcpu_rtsig_offset() {
        assert!(validate_signal_num(sigrtmin() + VCPU_RTSIG_OFFSET).is_ok());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_queued_pause_retries() {
        let (_vm, mut vcpu, _mem) = setup_vcpu(0x1000);
        let requests = vcpu.event_sender.take().unwrap();
        let (timed_out_pause, _) = bounded(1);
        let (pause_retry, pause_reply) = bounded(1);
        let (timed_out_resume, _) = bounded(1);
        let (next_pause, next_pause_reply) = bounded(1);

        requests.send(VcpuEvent::Pause(timed_out_pause)).unwrap();
        requests.send(VcpuEvent::Pause(pause_retry)).unwrap();
        requests.send(VcpuEvent::Resume(timed_out_resume)).unwrap();
        requests.send(VcpuEvent::Pause(next_pause)).unwrap();
        drop(requests);
        vcpu.run();

        assert_eq!(pause_reply.try_recv(), Ok(Ok(None)));
        assert_eq!(next_pause_reply.try_recv(), Ok(Ok(None)));
    }
}
