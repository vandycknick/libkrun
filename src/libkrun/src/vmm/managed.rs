//! The managed owner is the only event subscriber for a snapshot-capable VM.
#[cfg(any(test, not(feature = "tee")))]
use crate::vmm::vstate::Vcpu;
#[cfg(any(test, not(feature = "tee")))]
use crate::vmm::{Error, Result};
use crate::vmm::{Vmm, control, execution, memory};
use devices::legacy::IrqChip;
#[cfg(any(test, not(feature = "tee")))]
use polly::event_manager::{BarrierGeneration, BarrierKey, BarrierRequest, OperationId};
use polly::event_manager::{EventManager, Subscriber};
use std::os::fd::AsRawFd;
use std::sync::Arc;
#[cfg(any(test, not(feature = "tee")))]
use std::time::{Duration, Instant};
use utils::epoll::{EpollEvent, EventSet};

pub(crate) struct ManagedVmm {
    pub(crate) core: Vmm,
    pub(crate) memory_domain: Arc<arch::guest_memory::MemoryDomain>,
    pub(crate) memory: memory::MemoryCoordinator,
    #[cfg(not(feature = "tee"))]
    pub(crate) balloon_bindings: Vec<crate::api::device_builders::BalloonBinding>,
    pub(crate) generation_binding: Option<crate::api::device_builders::GenerationBinding>,
    pub(crate) reclaim_observer: Option<devices::virtio::native_balloon::ReclaimObserver>,
    pub(crate) control: control::ControlOwner,
    pub(crate) execution: execution::runtime::ExecutionOwner,
    pub(crate) execution_controller: IrqChip,
}

impl ManagedVmm {
    /// Starts the microVM vcpus.
    #[cfg(any(test, not(feature = "tee")))]
    pub fn start_vcpus(&mut self, vcpus: Vec<Vcpu>) -> Result<()> {
        self.start_vcpus_parked(vcpus)?;
        self.resume_vcpus()
    }

    #[cfg(any(test, not(feature = "tee")))]
    pub(crate) fn start_vcpus_parked(&mut self, mut vcpus: Vec<Vcpu>) -> Result<()> {
        let vcpu_count = vcpus.len();

        #[cfg(target_os = "linux")]
        Vcpu::register_kick_signal_handler().map_err(Error::VcpuHandle)?;

        self.core.vcpus_handles.reserve(vcpu_count);

        for mut vcpu in vcpus.drain(..) {
            vcpu.set_mmio_bus(self.core.mmio_device_manager.bus.clone());
            vcpu.retain_resources(&self.core.vm)
                .map_err(Error::VcpuHandle)?;

            self.core
                .vcpus_handles
                .push(vcpu.start_threaded().map_err(Error::VcpuHandle)?);
            self.control.cpus.constructed_cpu();
        }

        Ok(())
    }

    /// Bootstrap uses the same completion journal as later owner-loop control.
    /// Construction has no event loop yet and uses one absolute deadline.
    #[cfg(any(test, not(feature = "tee")))]
    pub fn resume_vcpus(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(1);
        let barrier = BarrierRequest {
            key: BarrierKey {
                operation: OperationId(0),
                generation: BarrierGeneration(0),
            },
            deadline,
        };
        for kind in [
            control::CpuCommandKind::PrepareResume { paused_ticks: 0 },
            control::CpuCommandKind::Release,
        ] {
            self.control
                .cpus
                .begin(
                    control::RequestId(0),
                    barrier,
                    kind,
                    &self.core.vcpus_handles,
                )
                .map_err(Error::Control)?;
            loop {
                match self.control.cpus.poll(&mut self.core.vcpus_handles) {
                    std::task::Poll::Ready(Ok(())) => break,
                    std::task::Poll::Ready(Err(error)) => return Err(Error::Control(error)),
                    std::task::Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn stop(&mut self, exit_code: i32) -> ! {
        self.fail_generation(devices::virtio::generation::GenerationFailure::Stopped);
        self.core.stop(exit_code)
    }
}

impl Subscriber for ManagedVmm {
    fn process(&mut self, event: &EpollEvent, events: &mut EventManager) {
        if event.fd() == self.control.receiver.as_raw_fd() {
            self.service_control(events);
        } else {
            self.fail_generation(devices::virtio::generation::GenerationFailure::Stopped);
            self.core.process_terminal_event(event);
        }
    }

    fn interest_list(&self) -> Vec<EpollEvent> {
        let mut list = self.core.terminal_events();
        list.push(EpollEvent::new(
            EventSet::IN,
            self.control.receiver.as_raw_fd() as u64,
        ));
        list
    }
}
