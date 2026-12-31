use crate::api::error::VmControlError;
use crate::vmm::control::{
    ControlClient, ControlFailure, ControlReply, ControlState, PauseOwner, PauseToken, RequestKind,
};
use polly::event_manager::OperationId;
#[cfg(target_os = "macos")]
use std::sync::Arc;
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
