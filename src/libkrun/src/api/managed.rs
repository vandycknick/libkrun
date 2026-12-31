//! Owned, acknowledged control for Unix VMs built with `VmmBuilder::build_managed`.
#[cfg(not(feature = "tee"))]
pub use crate::api::device_builders::{GenerationDevice, ManagedBalloonDevice as BalloonDevice};
use crate::api::error::VmControlError;
use crate::vmm::control::{
    ControlClient, ControlFailure, ControlReply, ControlState, PauseOwner, PauseToken, RequestKind,
};
use crate::vmm::managed::ManagedVmm;
use polly::event_manager::EventManager;
use polly::event_manager::OperationId;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;
#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
use utils::eventfd::EventFd;
pub struct VmmHandle {
    pub(crate) control: ControlClient,
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    shutdown_efd: Option<Arc<EventFd>>,
    reclaim_observer: devices::virtio::native_balloon::ReclaimObserver,
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    hvf_vm_facts: crate::api::capabilities::HvfVmFacts,
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
impl VmmHandle {
    pub fn hvf_vm_facts(&self) -> crate::api::capabilities::HvfVmFacts {
        self.hvf_vm_facts
    }
}

impl Clone for VmmHandle {
    fn clone(&self) -> Self {
        Self {
            control: self.control.clone(),
            reclaim_observer: self.reclaim_observer.clone(),
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            hvf_vm_facts: self.hvf_vm_facts,
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            shutdown_efd: self.shutdown_efd.clone(),
        }
    }
}

impl VmmHandle {
    /// Observe finalized backing, policy and process-local advice operations.
    pub fn host_reclaim_status(&self) -> devices::virtio::native_balloon::ReclaimStatus {
        self.reclaim_observer.status()
    }

    /// Wait for the complete machine barrier. Caller timeout/drop is not cancellation.
    pub fn pause(
        &self,
        owner: PauseOwner,
        operation: OperationId,
        deadline: Instant,
    ) -> Result<PauseToken, ControlFailure> {
        match self
            .control
            .call(operation, deadline, RequestKind::Pause(owner))?
        {
            ControlReply::Paused(token) => Ok(token),
            _ => Err(ControlFailure::OwnerUnavailable),
        }
    }

    pub fn resume(
        &self,
        token: PauseToken,
        operation: OperationId,
        deadline: Instant,
    ) -> Result<(), ControlFailure> {
        match self
            .control
            .call(operation, deadline, RequestKind::Resume(token))?
        {
            ControlReply::Complete => Ok(()),
            _ => Err(ControlFailure::OwnerUnavailable),
        }
    }

    pub fn cancel_pause(
        &self,
        pausing: OperationId,
        operation: OperationId,
        deadline: Instant,
    ) -> Result<(), ControlFailure> {
        match self
            .control
            .call(operation, deadline, RequestKind::CancelPause(pausing))?
        {
            ControlReply::Complete => Ok(()),
            _ => Err(ControlFailure::OwnerUnavailable),
        }
    }

    pub fn control_state(&self, deadline: Instant) -> Result<ControlState, ControlFailure> {
        match self
            .control
            .call(OperationId(0), deadline, RequestKind::Status)?
        {
            ControlReply::State(state) => Ok(state),
            _ => Err(ControlFailure::OwnerUnavailable),
        }
    }

    pub fn stop(&self, operation: OperationId, deadline: Instant) -> Result<(), ControlFailure> {
        match self.control.call(operation, deadline, RequestKind::Stop)? {
            ControlReply::Complete => Ok(()),
            _ => Err(ControlFailure::OwnerUnavailable),
        }
    }
}

impl VmmHandle {
    /// Signal the guest to perform an orderly ACPI shutdown.
    ///
    /// This requires [`crate::api::VmmBuilder::shutdown_support`] to have been enabled
    /// before building the VMM. On aarch64 macOS it writes to the GPIO
    /// device's eventfd, which triggers a restart-key press in the guest. On
    /// other platforms, or when support was not enabled, it returns
    /// [`VmControlError::Unsupported`].
    pub fn shutdown(&self) -> Result<(), VmControlError> {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            let Some(shutdown_efd) = &self.shutdown_efd else {
                return Err(VmControlError::unsupported(
                    "shutdown",
                    "no shutdown device configured",
                ));
            };
            shutdown_efd
                .write(1)
                .map_err(|e| VmControlError::Internal(format!("shutdown: {e}").into()))
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        Err(VmControlError::unsupported(
            "shutdown",
            "no shutdown device configured",
        ))
    }
}

/// Keeps borrowed device resources alive until the VM terminates.
pub struct Vmm<'a> {
    pub(crate) vmm: Arc<Mutex<ManagedVmm>>,
    pub(crate) event_manager: EventManager,
    #[cfg(target_os = "macos")]
    pub(crate) shutdown_efd: Option<EventFd>,
    pub(crate) _restore_files: Vec<std::fs::File>,
    pub(crate) _lifetime: PhantomData<&'a ()>,
}
impl Vmm<'_> {
    pub fn handle(&self) -> Result<VmmHandle, VmControlError> {
        let vmm = &self.vmm;
        #[cfg(target_os = "macos")]
        let shutdown_efd = &self.shutdown_efd;
        // Lock once: a second `lock()` while the first guard is still
        // alive within one expression would deadlock the caller.
        let inner = vmm
            .lock()
            .map_err(|error| VmControlError::Internal(error.to_string().into()))?;
        Ok(VmmHandle {
            control: inner.control.client.clone(),
            reclaim_observer: inner.reclaim_observer.clone().ok_or_else(|| {
                VmControlError::Internal("reclaim observation not finalized".into())
            })?,
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            hvf_vm_facts: inner.core.vm.live_facts(),
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            shutdown_efd: shutdown_efd
                .as_ref()
                .map(|efd| efd.try_clone().map(Arc::new))
                .transpose()
                .map_err(|error| VmControlError::Internal(error.to_string().into()))?,
        })
    }
    pub fn run(self) {
        let Self {
            vmm,
            mut event_manager,
            ..
        } = self;
        #[cfg(target_os = "macos")]
        let remapper = {
            match vmm.lock() {
                Ok(inner) => inner.core.vm.host_memory_remapper(),
                Err(error) => {
                    log::error!("cannot initialize host mapping maintenance: {error}");
                    None
                }
            }
        };
        loop {
            let pending = match vmm.lock() {
                Ok(inner) => inner.control_pending(),
                Err(error) => {
                    log::error!("cannot service native control: {error}");
                    break;
                }
            };
            #[cfg(target_os = "macos")]
            let maintenance_timeout = match remapper
                .as_ref()
                .map(|worker| worker.timeout_millis())
                .transpose()
            {
                Ok(timeout) => timeout.unwrap_or(-1),
                Err(error) => {
                    log::error!("fatal HostMemoryRemapper error: {error}");
                    break;
                }
            };
            #[cfg(not(target_os = "macos"))]
            let maintenance_timeout = -1;
            let timeout = if pending {
                if maintenance_timeout < 0 {
                    1
                } else {
                    maintenance_timeout.min(1)
                }
            } else if maintenance_timeout < 0 {
                50
            } else {
                maintenance_timeout.min(50)
            };
            if let Err(error) = event_manager.run_with_timeout(timeout) {
                log::error!("fatal event loop error: {error:?}");
                break;
            }
            match vmm.lock() {
                Ok(mut inner) => {
                    inner.service_control(&mut event_manager);
                    if inner.control.state == ControlState::Stopped {
                        break;
                    }
                }
                Err(error) => {
                    log::error!("cannot service native control: {error}");
                    break;
                }
            }
            #[cfg(target_os = "macos")]
            if let Some(remapper) = &remapper {
                // This scope retains the owning VMM and its guest_memory.
                if let Err(error) = unsafe { remapper.poll() } {
                    log::error!("fatal HostMemoryRemapper error: {error}");
                    break;
                }
            }
        }
        terminal_cleanup(&vmm);
    }
}
fn terminal_cleanup(vmm: &Arc<Mutex<ManagedVmm>>) {
    use crate::vmm::control::{CpuCommandKind, CpuController, RequestId};
    use polly::event_manager::{BarrierGeneration, BarrierKey, BarrierRequest};
    let mut handles = {
        let mut inner = match vmm.lock() {
            Ok(inner) => inner,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.control.state = ControlState::Stopping;
        std::mem::take(&mut inner.core.vcpus_handles)
    };
    let mut cpus = CpuController::new(handles.len());
    let barrier = BarrierRequest {
        key: BarrierKey {
            operation: OperationId(u64::MAX),
            generation: BarrierGeneration(u64::MAX),
        },
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let _ = cpus.begin(RequestId(u64::MAX), barrier, CpuCommandKind::Stop, &handles);
    loop {
        let _ = cpus.poll(&mut handles);
        let routes_settled = {
            let mut inner = match vmm.lock() {
                Ok(inner) => inner,
                Err(poisoned) => poisoned.into_inner(),
            };
            inner.core.mmio_device_manager.poll_irq_cleanup()
        };
        if handles.iter().all(|handle| handle.is_finished()) && routes_settled {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // Drop's stop/join fallback is terminal-only, outside the VM lock.
    drop(handles);
    let mut inner = match vmm.lock() {
        Ok(inner) => inner,
        Err(poisoned) => poisoned.into_inner(),
    };
    inner.control.state = ControlState::Stopped;
}
