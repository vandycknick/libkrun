use crate::vmm::execution::{CpuExecutionInput, CpuExecutionState};
pub use polly::event_manager::{BarrierGeneration, BarrierKey, BarrierRequest, OperationId};
use std::sync::Arc;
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
