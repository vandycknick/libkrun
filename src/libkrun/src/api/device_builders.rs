use std::collections::{HashMap, HashSet};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use std::ffi::CString;
use std::io::IsTerminal;
use std::marker::PhantomData;
#[cfg(feature = "blk")]
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(not(target_os = "windows"))]
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(all(feature = "net", target_os = "windows"))]
use std::os::windows::io::OwnedSocket;
#[cfg(target_os = "windows")]
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Mutex};

use crate::vmm::Vmm;
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
use crate::vmm::builder::attach_pci_device;
use crate::vmm::builder::{attach_mmio_device, setup_terminal_raw_mode};
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
use devices::display::MAX_DISPLAYS;
#[cfg(feature = "gpu")]
use devices::display::NoopDisplayBackend;
use devices::legacy::IrqChip;
#[cfg(all(feature = "gpu", target_os = "linux"))]
use devices::virtio::CrossDomainChannel;
#[cfg(not(feature = "tee"))]
use devices::virtio::balloon::FreePageReportingMode;
#[cfg(feature = "blk")]
use devices::virtio::block::{DiskFormat, SyncMode};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use devices::virtio::fs::virtual_entry::{VirtualDirEntry, VirtualEntry, VirtualEntryContent};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use devices::virtio::fs::{CachePolicy, PermissionSemantics};
#[cfg(feature = "gpu")]
use devices::virtio::gpu::GpuBackendConfig;
#[cfg(all(feature = "gpu", target_os = "linux"))]
use devices::virtio::gpu::GpuError;
#[cfg(unix)]
use devices::virtio::native_vsock;
use devices::virtio::{PortDescription, VirtioDevice, VirtioShmRegion, VmmExitObserver, port_io};
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
use krun_display::DisplayBackend;
#[cfg(feature = "gpu")]
use krun_display::DisplayFeatures;
#[cfg(all(unix, feature = "input"))]
use krun_input::InputBackend;
use polly::event_manager::{EventManager, Subscriber};
use vm_memory::GuestMemoryMmap;
#[cfg(any(feature = "gpu", not(any(feature = "tee", feature = "aws-nitro"))))]
use vm_memory::GuestRegionMmap;

use super::error::ConfigurationError;
use super::export_bitflags;

/// Maps the failure of an operating system call to a [`ConfigurationError`] that says
/// what libkrun was trying to do.
fn os_error<E: std::fmt::Display>(action: &'static str) -> impl FnOnce(E) -> ConfigurationError {
    move |e| ConfigurationError::Internal(format!("cannot {action}: {e}").into())
}

/// Requirements a device declares before the VM's memory and legacy devices are configured.
/// `#[non_exhaustive]` allows adding new fields in minor releases.
#[derive(Default)]
#[non_exhaustive]
pub struct DeviceRequirements {
    /// Requires owned VM control and a finalized memory policy.
    #[cfg(unix)]
    pub(crate) managed_only: bool,
    #[cfg(all(unix, not(feature = "tee")))]
    pub(crate) untracked_only: bool,
    pub fs_tag: Option<String>,
    /// Size of shared memory (DAX) window needed, if any.
    pub shm_size: Option<usize>,
    // TODO: unify fs and gpu shm into a single SHM abstraction
    /// GPU shared memory size, if this is a GPU device.
    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub gpu_shm: Option<usize>,
    /// Whether this device needs process-shareable memory (vhost-user).
    pub process_shareable_memory: bool,
    /// Supplies the guest RTC, suppressing any legacy or implicit RTC.
    pub replaces_legacy_rtc: bool,
    /// Whether this device replaces ranges of guest RAM with fresh memory to give it back to
    /// the host. On macOS, that only frees the memory if RAM is mapped in blocks, which the
    /// VMM then does.
    #[cfg(target_os = "macos")]
    pub replaces_guest_ram: bool,
}

/// Context provided to devices during attachment.
///
/// This struct wraps internal VMM state and exposes a stable set of capability
/// methods. Adding new methods is a non-breaking (semver-minor) change.
/// Devices call these methods in their [`AttachDevice::attach`] implementation
/// instead of interacting with VMM internals directly.
///
/// `'ctx` borrows the VMM for one attach call. The context is invariant in
/// `'vmm` so a device attached through it cannot borrow resources that live
/// only for the duration of that call.
#[allow(clippy::type_complexity)]
pub struct AttachContext<'ctx, 'vmm> {
    _runtime: PhantomData<fn(&'vmm ()) -> &'vmm ()>,
    vmm: &'ctx mut Vmm,
    event_manager: &'ctx mut EventManager,
    intc: IrqChip,
    device_index: usize,
    #[cfg_attr(any(feature = "tee", feature = "aws-nitro"), allow(dead_code))]
    num_sync_queues: u32,
    register_fn: Box<
        dyn Fn(
                &mut Vmm,
                String,
                IrqChip,
                Arc<Mutex<dyn VirtioDevice>>,
            ) -> Result<(), ConfigurationError>
            + 'ctx,
    >,
    #[cfg(target_os = "macos")]
    map_sender: Option<crossbeam_channel::Sender<utils::worker_message::WorkerMessage>>,
}

impl<'ctx, 'vmm> AttachContext<'ctx, 'vmm> {
    pub(crate) fn new_mmio(
        vmm: &'ctx mut Vmm,
        event_manager: &'ctx mut EventManager,
        intc: IrqChip,
        device_index: usize,
        vcpu_count: u8,
        #[cfg(target_os = "macos")] map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Self {
        Self {
            _runtime: PhantomData,
            vmm,
            event_manager,
            intc,
            device_index,
            num_sync_queues: u32::from(vcpu_count),
            register_fn: Box::new(|vmm, id, intc, device| {
                attach_mmio_device(vmm, id, intc, device).map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot register the device on the MMIO bus: {e}").into(),
                    )
                })?;
                Ok(())
            }),
            #[cfg(target_os = "macos")]
            map_sender,
        }
    }

    #[cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))]
    pub(crate) fn new_pci(
        vmm: &'ctx mut Vmm,
        event_manager: &'ctx mut EventManager,
        intc: IrqChip,
        device_index: usize,
    ) -> Self {
        Self {
            _runtime: PhantomData,
            vmm,
            event_manager,
            intc,
            device_index,
            // PCI notifications do not have an inline queue dispatch path.
            num_sync_queues: 0,
            register_fn: Box::new(|vmm, _, intc, device| {
                attach_pci_device(vmm, intc, device).map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot register the device on the PCI bus: {e}").into(),
                    )
                })?;
                Ok(())
            }),
            #[cfg(target_os = "macos")]
            map_sender: None,
        }
    }

    /// Register a virtio device on the transport bus.
    ///
    /// The actual transport (MMIO or PCI) is determined by which
    /// [`DeviceManager`] the device was added to.
    pub fn register(
        &mut self,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<(), ConfigurationError> {
        let name = device
            .try_lock()
            .map_err(|_| {
                ConfigurationError::Internal("device unavailable during registration".into())
            })?
            .device_name()
            .to_owned();
        self.register_named(name, device)
    }
    pub(crate) fn register_named(
        &mut self,
        id: String,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<(), ConfigurationError> {
        (self.register_fn)(self.vmm, id, self.intc.clone(), device)
    }

    #[cfg(all(unix, not(feature = "tee")))]
    pub(crate) fn retain_balloon_binding(
        &mut self,
        binding: BalloonBinding,
    ) -> Result<(), ConfigurationError> {
        self.vmm
            .bindings
            .as_mut()
            .ok_or_else(|| ConfigurationError::invalid_arg("balloon", "requires managed control"))?
            .balloons
            .push(binding);
        Ok(())
    }

    #[cfg(all(unix, not(feature = "tee")))]
    pub(crate) fn retain_generation_binding(
        &mut self,
        binding: GenerationBinding,
    ) -> Result<(), ConfigurationError> {
        binding
            .bind(self.vmm)
            .map_err(|e| ConfigurationError::Internal(e.into()))?;
        let bindings = self.vmm.bindings.as_mut().ok_or_else(|| {
            ConfigurationError::invalid_arg("generation", "requires managed control")
        })?;
        if bindings.generation.is_some() {
            return Err(ConfigurationError::invalid_arg(
                "generation",
                "duplicate generation binding",
            ));
        }
        bindings.generation = Some(binding);
        Ok(())
    }

    /// Subscribe a device to the event loop for epoll-based I/O.
    pub fn subscribe_events(
        &mut self,
        subscriber: Arc<Mutex<dyn Subscriber>>,
    ) -> Result<(), ConfigurationError> {
        self.event_manager.add_subscriber(subscriber).map_err(|e| {
            ConfigurationError::Internal(
                format!("cannot add the device to the event loop: {e:?}").into(),
            )
        })
    }

    /// Register a cleanup callback invoked on VM shutdown.
    pub fn push_exit_observer(&mut self, observer: Arc<Mutex<dyn VmmExitObserver>>) {
        self.vmm.exit_observers.push(observer);
    }

    /// The VM's exit code. Devices (e.g. virtiofs) can write to this
    /// to communicate an exit code to the host.
    pub fn exit_code(&self) -> &Arc<AtomicI32> {
        &self.vmm.exit_code
    }

    /// The VM's guest memory map.
    pub fn guest_memory(&self) -> &GuestMemoryMmap {
        &self.vmm.guest_memory
    }

    /// The resolved SHM region for the current device index, if one was
    /// allocated based on [`DeviceRequirements::shm_size`].
    /// Use [`Self::shm_mapping`] to retain the backing in a worker.
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn resolved_shm_region(&self) -> Option<ResolvedShmRegion> {
        self.shm_mapping().map(|region| region.as_ref().into())
    }

    /// The backing for this device's SHM window. A worker can retain a clone
    /// for as long as it uses the host address.
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn shm_mapping(&self) -> Option<&Arc<GuestRegionMmap>> {
        self.vmm.shm_manager.fs_region(self.device_index)
    }

    /// The resolved GPU SHM region, if GPU or vhost-user is enabled and a region was allocated.
    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub fn resolved_gpu_shm_region(&self) -> Option<ResolvedShmRegion> {
        self.gpu_shm_mapping().map(|region| region.as_ref().into())
    }

    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub fn gpu_shm_mapping(&self) -> Option<&Arc<GuestRegionMmap>> {
        self.vmm.shm_manager.gpu_region()
    }

    /// The index of the current device within its device manager.
    pub fn device_index(&self) -> usize {
        self.device_index
    }

    /// Register a SIGWINCH signal handler that writes to the given fd.
    /// Typically used by the console device.
    #[cfg(target_os = "linux")]
    pub fn register_sigwinch(&mut self, fd: RawFd) -> Result<(), ConfigurationError> {
        crate::vmm::signal_handler::register_sigwinch_handler(fd)
            .map_err(os_error("register the SIGWINCH handler"))
    }

    /// Set up terminal raw mode for the given fd, registering a cleanup
    /// observer to restore the terminal on VM shutdown.
    #[cfg(not(target_os = "windows"))]
    pub fn setup_terminal_raw_mode(&mut self, fd: BorrowedFd<'_>) {
        setup_terminal_raw_mode(self.vmm, Some(fd), false);
    }

    #[cfg(windows)]
    pub fn setup_terminal_raw_mode(&mut self, handle: BorrowedHandle<'_>) {
        setup_terminal_raw_mode(self.vmm, Some(handle), false, true);
    }

    /// Get the macOS memory mapping channel sender, if available.
    /// Used by GPU and Fs devices for DAX memory mapping on macOS.
    #[cfg(target_os = "macos")]
    pub fn map_sender(
        &self,
    ) -> Option<crossbeam_channel::Sender<utils::worker_message::WorkerMessage>> {
        self.map_sender.clone()
    }

    /// Whether the VMM mapped guest RAM in blocks, which it does for a device that declares
    /// [`DeviceRequirements::replaces_guest_ram`]. It can fail to, in which case the VM still
    /// starts, and the device must not replace guest RAM.
    #[cfg(target_os = "macos")]
    pub fn guest_ram_in_blocks(&self) -> bool {
        self.vmm.ram_in_blocks
    }

    /// Append a string to the kernel command line.
    /// Used by devices that need to pass parameters to the guest kernel
    /// (e.g., vsock TSI flags).
    pub fn append_kernel_cmdline(&mut self, s: &str) {
        self.vmm
            .kernel_cmdline
            .insert_str(s)
            .unwrap_or_else(|e| log::error!("failed to append '{s}' to cmdline: {e}"));
    }
}

/// A resolved shared memory region with both host and guest addresses.
///
/// The VMM owns the backing mapping. This value contains only the address and
/// size information for the window.
pub struct ResolvedShmRegion {
    /// Host virtual address of the start of the SHM region.
    pub host_addr: u64,
    /// Guest physical address of the start of the SHM region.
    pub guest_addr: u64,
    /// Size of the SHM region in bytes.
    pub size: usize,
}

#[cfg(any(feature = "gpu", not(any(feature = "tee", feature = "aws-nitro"))))]
impl From<&GuestRegionMmap> for ResolvedShmRegion {
    fn from(region: &GuestRegionMmap) -> Self {
        let region = VirtioShmRegion::from(region);
        Self {
            host_addr: region.host_addr,
            guest_addr: region.guest_addr,
            size: region.size,
        }
    }
}

impl From<ResolvedShmRegion> for VirtioShmRegion {
    fn from(r: ResolvedShmRegion) -> Self {
        VirtioShmRegion {
            host_addr: r.host_addr,
            guest_addr: r.guest_addr,
            size: r.size,
        }
    }
}

/// Trait implemented by devices that can be attached to a VM.
///
/// Only libkrun's built-in devices can implement this sealed trait. We may
/// open it to custom devices once the requirements for safely registering
/// devices and managing their resources are better understood.
///
/// ```compile_fail,E0277
/// use krun::AttachDevice;
///
/// struct CustomDevice;
///
/// impl<'vmm> AttachDevice<'vmm> for CustomDevice {}
/// ```
#[cfg_attr(feature = "ffi", ffier::export(no_vtable))]
pub trait AttachDevice<'vmm>: sealed::Device + Send + 'vmm {
    /// Declare requirements before guest memory is created.
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements::default()
    }

    /// Attach this device to the VM.
    ///
    /// The device should:
    /// 1. Perform any device-specific setup using `ctx` methods
    /// 2. Call [`ctx.register()`](AttachContext::register) to register on the transport bus
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext<'_, 'vmm>)
    -> Result<(), ConfigurationError>;
}

pub(crate) mod sealed {
    use super::{ConfigurationError, DeviceRequirements, EventManager, IrqChip, Vmm};

    pub trait Device {}

    pub trait Sealed {
        /// Collect requirements from all devices (called before guest memory creation).
        fn requirements(&self) -> Vec<DeviceRequirements>;

        /// Whether this manager registers devices on the PCI bus.
        fn uses_pci(&self) -> bool {
            false
        }

        /// Attach all devices using the given VMM context.
        fn attach_all(
            self: Box<Self>,
            vmm: &mut Vmm,
            event_manager: &mut EventManager,
            intc: IrqChip,
            vcpu_count: u8,
            #[cfg(target_os = "macos")] map_sender: Option<
                crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
            >,
        ) -> Result<(), ConfigurationError>;
    }
}

/// A device manager that owns a set of devices and knows how to attach them
/// to a VM using a specific transport (MMIO or PCI).
///
/// This trait is sealed — only libkrun-provided managers can implement it.
/// The seal may be lifted in a future major version.
#[cfg_attr(feature = "ffi", ffier::export(no_vtable))]
pub trait DeviceManager<'vmm>: sealed::Sealed + Send + 'vmm {
    /// Add a device to this manager, preserving the order devices are added.
    #[cfg_attr(feature = "ffi", ffier(index = 0))]
    fn add(&mut self, device: impl AttachDevice<'vmm>)
    where
        Self: Sized;
}

/// Device manager using the virtio-mmio transport.
///
/// Devices added to this manager will be registered on the MMIO bus
/// during VM construction.
#[derive(Default)]
pub struct MmioDeviceManager<'vmm> {
    devices: Vec<Box<dyn AttachDevice<'vmm> + 'vmm>>,
}

/// Device manager using the modern virtio-pci transport.
///
/// Available on x86_64 Linux and Windows hosts. The VM must enable ACPI with
/// [`VmmBuilder::acpi`](crate::api::vmm_builder::VmmBuilder::acpi).
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
#[derive(Default)]
pub struct PciDeviceManager<'vmm> {
    devices: Vec<Box<dyn AttachDevice<'vmm> + 'vmm>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, invariant('vmm)))]
impl<'vmm> MmioDeviceManager<'vmm> {
    /// Create an empty device manager.
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'vmm> DeviceManager<'vmm> for MmioDeviceManager<'vmm> {
    fn add(&mut self, device: impl AttachDevice<'vmm>) {
        self.devices.push(Box::new(device));
    }
}

fn validate_unique_fs_tags<'vmm>(
    devices: &[Box<dyn AttachDevice<'vmm> + 'vmm>],
) -> Result<(), ConfigurationError> {
    let mut tags = HashSet::new();
    for device in devices {
        if let Some(tag) = device.requirements().fs_tag
            && !tags.insert(tag)
        {
            return Err(ConfigurationError::invalid_arg(
                "tag",
                "duplicate filesystem tag",
            ));
        }
    }
    Ok(())
}

impl sealed::Sealed for MmioDeviceManager<'_> {
    fn requirements(&self) -> Vec<DeviceRequirements> {
        self.devices.iter().map(|d| d.requirements()).collect()
    }

    fn attach_all(
        self: Box<Self>,
        vmm: &mut Vmm,
        event_manager: &mut EventManager,
        intc: IrqChip,
        vcpu_count: u8,
        #[cfg(target_os = "macos")] map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Result<(), ConfigurationError> {
        validate_unique_fs_tags(&self.devices)?;
        for (i, device) in self.devices.into_iter().enumerate() {
            let mut ctx = AttachContext::new_mmio(
                vmm,
                event_manager,
                intc.clone(),
                i,
                vcpu_count,
                #[cfg(target_os = "macos")]
                map_sender.clone(),
            );
            device.attach(&mut ctx)?;
        }
        Ok(())
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        send,
        invariant('vmm),
        cfg = "all(target_arch = \"x86_64\", any(target_os = \"linux\", target_os = \"windows\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))
)]
impl<'vmm> PciDeviceManager<'vmm> {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        cfg = "all(target_arch = \"x86_64\", any(target_os = \"linux\", target_os = \"windows\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))
)]
impl<'vmm> DeviceManager<'vmm> for PciDeviceManager<'vmm> {
    fn add(&mut self, device: impl AttachDevice<'vmm>) {
        self.devices.push(Box::new(device));
    }
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
impl sealed::Sealed for PciDeviceManager<'_> {
    fn requirements(&self) -> Vec<DeviceRequirements> {
        self.devices
            .iter()
            .map(|device| device.requirements())
            .collect()
    }

    fn uses_pci(&self) -> bool {
        true
    }

    fn attach_all(
        self: Box<Self>,
        vmm: &mut Vmm,
        event_manager: &mut EventManager,
        intc: IrqChip,
        _vcpu_count: u8,
        #[cfg(target_os = "macos")] _map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Result<(), ConfigurationError> {
        validate_unique_fs_tags(&self.devices)?;
        for (index, device) in self.devices.into_iter().enumerate() {
            let mut ctx = AttachContext::new_pci(vmm, event_manager, intc.clone(), index);
            device.attach(&mut ctx)?;
        }
        Ok(())
    }
}

/// A set of virtual filesystem entries to overlay on a virtiofs device.
///
/// Entries are synthetic files/directories that exist only in memory,
/// overlaid on top of the real (or null) host filesystem. They are
/// visible to the guest but do not exist on the host.
///
/// The VM borrows the bytes without copying them.
///
/// An overlay can borrow data for the VM's lifetime.
///
/// ```
/// # use krun::{ConfigurationError, DeviceManager, FsDevice, FsOverlay, MmioDeviceManager};
/// fn add_file<'vmm>(
///     devices: &mut MmioDeviceManager<'vmm>,
///     data: &'vmm [u8],
/// ) -> Result<(), ConfigurationError> {
///     let mut overlay = FsOverlay::new();
///     overlay.add_file(b"data", data, 0o644, false)?;
///     let mut fs = FsDevice::new_null("share")?;
///     fs.set_overlay(overlay);
///     devices.add(fs);
///     Ok(())
/// }
/// ```
///
/// A buffer local to the function would be dropped before the VM uses it.
///
/// ```compile_fail,E0597
/// # use krun::{ConfigurationError, DeviceManager, FsDevice, FsOverlay, MmioDeviceManager};
/// fn add_file<'vmm>(devices: &mut MmioDeviceManager<'vmm>) -> Result<(), ConfigurationError> {
///     let data = vec![1; 100];
///     let mut overlay = FsOverlay::new();
///     overlay.add_file(b"data", &data, 0o644, false)?;
///     let mut fs = FsDevice::new_null("share")?;
///     fs.set_overlay(overlay);
///     devices.add(fs);
///     Ok(())
/// }
/// ```
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
#[derive(Default)]
pub struct FsOverlay<'vmm> {
    entries: Vec<VirtualDirEntry<'vmm>>,
    exit_code_ioctl: bool,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        covariant('vmm),
        cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'vmm> FsOverlay<'vmm> {
    /// Create a new empty overlay.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a virtual directory entry.
    ///
    /// `path` may contain `/` separators for nested entries (e.g. `"etc/nested"`).
    /// Intermediate directories must already exist in the overlay.
    pub fn add_dir(&mut self, path: &[u8], mode: u32) -> Result<(), ConfigurationError> {
        let entry = VirtualEntry {
            mode,
            one_shot: false,
            content: VirtualEntryContent::Dir {
                children: Vec::new(),
            },
        };
        self.add_at_path(path, entry)
    }

    /// Add a virtual file entry.
    ///
    /// `path` may contain `/` separators for nested entries (e.g. `"etc/nested/file.txt"`).
    /// Intermediate directories must already exist in the overlay.
    pub fn add_file(
        &mut self,
        path: &[u8],
        data: &'vmm [u8],
        mode: u32,
        one_shot: bool,
    ) -> Result<(), ConfigurationError> {
        let entry = VirtualEntry {
            mode,
            one_shot,
            content: VirtualEntryContent::File { data },
        };
        self.add_at_path(path, entry)
    }

    /// Enable or disable the virtiofs exit-code ioctl (`0x7602`) on this overlay.
    ///
    /// Disabled by default. When enabled, the ioctl reports the VM's exit status
    /// from the mount's root directory (`/`). It accepts guest UID 0, or guest
    /// PID 1 when FUSE omits the UID because idmapped mounts are enabled.
    /// `krun-init`'s `Config::apply` enables this automatically.
    pub fn set_exit_code_ioctl(&mut self, enabled: bool) {
        self.exit_code_ioctl = enabled;
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'vmm> FsOverlay<'vmm> {
    /// Consume the overlay and return the raw virtual directory entries.
    pub(crate) fn into_entries(self) -> Vec<VirtualDirEntry<'vmm>> {
        self.entries
    }

    fn add_at_path(
        &mut self,
        path: &[u8],
        entry: VirtualEntry<'vmm>,
    ) -> Result<(), ConfigurationError> {
        let path = path.strip_prefix(b"/").unwrap_or(path);
        let components: Vec<_> = path.split(|&byte| byte == b'/').collect();
        let invalid = |why: &str| {
            ConfigurationError::invalid_arg("path", format!("overlay path {path:?} {why}"))
        };
        let (leaf, parents) = components.split_last().ok_or_else(|| invalid("is empty"))?;

        if leaf.is_empty() {
            return Err(invalid("does not end in a name"));
        }
        let leaf_name = CString::new(*leaf).map_err(|_| invalid("contains a NUL byte"))?;

        let target = resolve_parent_dirs(&mut self.entries, parents)?;
        target.push(VirtualDirEntry {
            name: leaf_name,
            entry,
        });
        Ok(())
    }
}

/// A virtio-fs (virtiofs) shared filesystem device.
///
/// Exposes a host directory to the guest as a shared filesystem.
/// The `tag` is used by the guest to mount the filesystem
/// (e.g. `mount -t virtiofs /dev/root /mnt`).
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub struct FsDevice<'vmm> {
    pub(crate) inner: Arc<Mutex<devices::virtio::Fs>>,
    #[allow(dead_code)]
    pub(crate) tag: String,
    pub(crate) shm_size: Option<usize>,
    pub(crate) overlay: Option<FsOverlay<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        send,
        covariant('vmm),
        cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'vmm> FsDevice<'vmm> {
    /// Create a new virtiofs device sharing a host directory.
    ///
    /// # Arguments
    ///
    /// - `tag`: the filesystem tag visible to the guest (e.g. `"/dev/root"`).
    /// - `host_path`: the host directory to share.
    pub fn new(tag: &str, host_path: &Path) -> Result<Self, ConfigurationError> {
        Self::new_inner(tag, Some(host_path.to_path_buf()), false)
    }

    /// Create a read-only virtiofs device sharing a host directory.
    pub fn new_read_only(tag: &str, host_path: &Path) -> Result<Self, ConfigurationError> {
        Self::new_inner(tag, Some(host_path.to_path_buf()), true)
    }

    /// Create a virtiofs device with no host directory (NullFs).
    ///
    /// The guest sees an empty filesystem. Use [`FsOverlay`] to build
    /// virtual entries and [`set_overlay`](Self::set_overlay) to attach
    /// them.
    pub fn new_null(tag: &str) -> Result<Self, ConfigurationError> {
        Self::new_inner(tag, None, false)
    }

    /// Set a pre-built [`FsOverlay`] on this device.
    ///
    /// The overlay entries are resolved (applied to the underlying
    /// virtiofs device) during [`attach`](AttachDevice::attach).
    pub fn set_overlay(&mut self, overlay: FsOverlay<'vmm>) {
        self.overlay = Some(overlay);
    }

    /// Set the size of the DAX (direct access) shared memory window.
    ///
    /// When set, the guest can memory-map files from the shared filesystem
    /// directly into its address space, avoiding data copies. If not set,
    /// no DAX window is allocated.
    pub fn set_dax_window_size(&mut self, bytes: u64) {
        self.shm_size = Some(bytes as usize);
    }

    /// Select the permission semantics before attaching this device.
    ///
    /// Defaults to `LinuxComplete`. `LinuxSimplified` disables xattrs and idmaps
    /// and disables attribute caching because ownership depends on the requester.
    /// `LinuxSimplifiedFixedOwner` also disables xattrs and idmaps, but keeps attribute
    /// caching, and needs an owner from [`set_fixed_owner`](Self::set_fixed_owner).
    /// Selecting `LinuxSimplified` on a Linux host, or `LinuxSimplifiedFixedOwner` on a host
    /// other than macOS or Linux, returns `ConfigurationError::InvalidArg` without changing the device configuration.
    /// Selecting the semantics again clears the fixed owner.
    /// A NullFs device has no host permission semantics and returns `ConfigurationError::InvalidArg`.
    pub fn set_permission_semantics(
        &mut self,
        semantics: PermissionSemantics,
    ) -> Result<(), ConfigurationError> {
        if !self
            .inner
            .lock()
            .unwrap()
            .set_permission_semantics(semantics)
        {
            return Err(ConfigurationError::invalid_arg(
                "semantics",
                format!(
                    "{semantics:?} permission semantics are not available for this device on this host"
                ),
            ));
        }
        Ok(())
    }

    /// Set the owner that `LinuxSimplifiedFixedOwner` reports for every file, before attaching
    /// this device.
    ///
    /// The guest sees `uid`:`gid` as the owner of every file, while files are created and
    /// changed on the host as the user running libkrun. Ownership changes from the guest are
    /// not kept. Attaching a device in `LinuxSimplifiedFixedOwner` without an owner fails.
    ///
    /// The guest sees every set-user-ID and set-group-ID file in the directory as owned by `uid`
    /// and `gid`, so with a `uid` of 0 such a file runs as root in the guest. Mount the share
    /// with `nosuid` unless the guest should allow that.
    ///
    /// Returns `ConfigurationError::InvalidArg` unless the permission semantics are `LinuxSimplifiedFixedOwner`.
    pub fn set_fixed_owner(&mut self, uid: u32, gid: u32) -> Result<(), ConfigurationError> {
        if !self.inner.lock().unwrap().set_fixed_owner(uid, gid) {
            return Err(ConfigurationError::invalid_arg(
                "semantics",
                "a fixed owner needs LinuxSimplifiedFixedOwner permission semantics",
            ));
        }
        Ok(())
    }

    /// Select guest file-data caching before attaching this device.
    ///
    /// Defaults to `Auto`, which uses close-to-open consistency. `Never` forwards file-data
    /// I/O to the server without caching it in the guest. `Always` keeps cached file data
    /// across opens and should only be used when the filesystem has exclusive access to
    /// the shared directory. `KeepUnchanged` keeps cached data when the host file's mtime,
    /// ctime and size match the previous open. Writes through a host shared mapping may
    /// only become visible after the host flushes the mapping. Attribute caching is controlled
    /// by the permission semantics. A NullFs device has no host-backed file data and returns
    /// `ConfigurationError::InvalidArg`.
    pub fn set_cache_policy(&mut self, policy: CachePolicy) -> Result<(), ConfigurationError> {
        if !self.inner.lock().unwrap().set_cache_policy(policy) {
            return Err(ConfigurationError::invalid_arg(
                "policy",
                "a NullFs device has no cache policy",
            ));
        }
        Ok(())
    }

    /// Set how long the guest may cache lookups and attributes, before attaching this device.
    ///
    /// Both default to 5000 ms. Files changed outside the guest can look stale until the
    /// timeouts expire: a file that grew on the host is read with its old size. Use 0 for
    /// directories the host modifies while the guest uses them, at the cost of one more
    /// request to the server per lookup or attribute read. With `LinuxSimplified`
    /// attributes are never cached, and `attr_timeout_ms` applies again after switching to
    /// another mode. A NullFs device has no host-backed entries and returns `ConfigurationError::InvalidArg`.
    pub fn set_cache_timeouts(
        &mut self,
        entry_timeout_ms: u32,
        attr_timeout_ms: u32,
    ) -> Result<(), ConfigurationError> {
        if !self.inner.lock().unwrap().set_cache_timeouts(
            std::time::Duration::from_millis(entry_timeout_ms.into()),
            std::time::Duration::from_millis(attr_timeout_ms.into()),
        ) {
            return Err(ConfigurationError::invalid_arg(
                "cache_timeouts",
                "a NullFs device has no cache timeouts",
            ));
        }
        Ok(())
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'vmm> FsDevice<'vmm> {
    fn new_inner(
        tag: &str,
        host_path: Option<PathBuf>,
        read_only: bool,
    ) -> Result<Self, ConfigurationError> {
        let fs = devices::virtio::Fs::new(
            tag.to_string(),
            PermissionSemantics::LinuxComplete,
            host_path,
            read_only,
            Vec::new(),
        )
        .map_err(|e| {
            ConfigurationError::Internal(
                format!("cannot create the virtio-fs device: {e:?}").into(),
            )
        })?;

        Ok(Self {
            inner: Arc::new(Mutex::new(fs)),
            tag: tag.to_string(),
            shm_size: None,
            overlay: None,
            _lifetime: PhantomData,
        })
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl sealed::Device for FsDevice<'_> {}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'vmm> AttachDevice<'vmm> for FsDevice<'vmm> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            fs_tag: Some(self.tag.clone()),
            shm_size: self.shm_size,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        {
            let mut fs = self.inner.lock().unwrap();
            if fs.lacks_fixed_owner() {
                return Err(ConfigurationError::invalid_arg(
                    "fixed_owner",
                    "LinuxSimplifiedFixedOwner permission semantics need an owner from set_fixed_owner",
                ));
            }
            fs.set_num_sync_queues(ctx.num_sync_queues);
            // Resolve overlay entries and opt-in exit-code ioctl
            if let Some(overlay) = self.overlay {
                if overlay.exit_code_ioctl {
                    fs.set_exit_code(ctx.exit_code().clone());
                }
                // FIXME: The VMM terminates the process on VM exit, so the
                // borrowed overlay data remains valid for the worker lifetime.
                let entries: Vec<VirtualDirEntry<'static>> =
                    unsafe { std::mem::transmute(overlay.into_entries()) };
                for entry in entries {
                    fs.add_virtual_entry(entry);
                }
            }
            // Set up SHM region if allocated
            #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
            if let Some(region) = ctx.shm_mapping() {
                fs.set_shm_mapping(Arc::clone(region));
            }
        }

        ctx.register(self.inner)
    }
}

/// The closed set of immutable Rosetta filesystem response profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RosettaProfile {
    CapturedCompatibilityV1,
}

/// Fully owned input used to construct one immutable Rosetta filesystem.
pub struct RosettaFsConfig {
    profile: RosettaProfile,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    host_root: PathBuf,
    translator_sha256: [u8; 32],
    captured_result: i32,
    captured_response: [u8; 1024],
}

impl std::fmt::Debug for RosettaFsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RosettaFsConfig")
            .field("profile", &self.profile)
            .field("host_root", &"<redacted>")
            .field("translator_sha256_len", &self.translator_sha256.len())
            .field("captured_result", &self.captured_result)
            .field("captured_response_len", &self.captured_response.len())
            .finish()
    }
}

impl RosettaFsConfig {
    pub fn new(
        profile: RosettaProfile,
        host_root: PathBuf,
        translator_sha256: &[u8],
        captured_result: i32,
        captured_response: &[u8],
    ) -> Result<Self, ConfigurationError> {
        let invalid_host_root = host_root.to_str().is_none_or(|path| {
            path.is_empty() || path.len() > 4096 || path.as_bytes().contains(&0)
        });
        if !host_root.is_absolute() || invalid_host_root {
            return Err(ConfigurationError::invalid_arg(
                "host_root",
                "expected an absolute UTF-8 path of at most 4096 bytes without NUL",
            ));
        }
        if captured_result < 0 {
            return Err(ConfigurationError::invalid_arg(
                "captured_result",
                "must be nonnegative",
            ));
        }
        Ok(Self {
            profile,
            host_root,
            translator_sha256: translator_sha256.try_into().map_err(|_| {
                ConfigurationError::invalid_arg("translator_sha256", "expected 32 bytes")
            })?,
            captured_result,
            captured_response: captured_response.try_into().map_err(|_| {
                ConfigurationError::invalid_arg("captured_response", "expected 1024 bytes")
            })?,
        })
    }
}

/// A dedicated immutable filesystem device for the `rosetta` mount tag.
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub struct RosettaFsDevice {
    #[cfg(target_os = "macos")]
    inner: Arc<Mutex<devices::virtio::Fs>>,
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl RosettaFsDevice {
    pub fn new(tag: &str, config: RosettaFsConfig) -> Result<Self, ConfigurationError> {
        if tag != "rosetta" {
            return Err(ConfigurationError::invalid_arg(
                "tag",
                "expected the reserved rosetta tag",
            ));
        }
        #[cfg(target_os = "macos")]
        {
            let profile = match config.profile {
                RosettaProfile::CapturedCompatibilityV1 => {
                    devices::virtio::fs::RosettaProfile::CapturedCompatibilityV1
                }
            };
            let config = devices::virtio::fs::RosettaFsConfig::from_host(
                profile,
                &config.host_root,
                &config.translator_sha256,
                config.captured_result,
                &config.captured_response,
            )
            .map_err(|error| {
                ConfigurationError::Internal(format!("Rosetta filesystem: {error}").into())
            })?;
            let fs =
                devices::virtio::Fs::new_rosetta(tag.to_string(), config).map_err(|error| {
                    ConfigurationError::Internal(format!("Rosetta filesystem: {error:?}").into())
                })?;
            Ok(Self {
                inner: Arc::new(Mutex::new(fs)),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = config;
            Err(ConfigurationError::invalid_arg("rosetta", "requires macOS"))
        }
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl sealed::Device for RosettaFsDevice {}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'vmm> AttachDevice<'vmm> for RosettaFsDevice {
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            fs_tag: Some("rosetta".to_owned()),
            ..Default::default()
        }
    }

    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        #[cfg(target_os = "macos")]
        {
            ctx.register(self.inner)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = ctx;
            Err(ConfigurationError::invalid_arg("rosetta", "requires macOS"))
        }
    }
}

/// A virtio multiport console device.
///
/// The console provides one or more serial ports to the guest, each
/// backed by a host file descriptor (typically a TTY). The guest kernel
/// sees these as `/dev/hvcN` devices.
///
/// File descriptors passed to the builder are borrowed. They must remain open
/// and valid until the VMM exits.
///
/// Use [`ConsoleDevice::builder`] to configure ports, then
/// [`ConsoleBuilder::build`] to finalize.
#[cfg(not(target_os = "windows"))]
pub struct ConsoleDevice<'vmm> {
    pub(crate) ports: Vec<PortDescription>,
    pub(crate) tty_fds: Vec<BorrowedFd<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg(target_os = "windows")]
pub struct ConsoleDevice<'vmm> {
    pub(crate) ports: Vec<PortDescription>,
    pub(crate) tty_fds: Vec<BorrowedHandle<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

/// Fixed terminal size reported to the guest for a console port.
#[cfg_attr(feature = "ffi", ffier::export)]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermSize {
    pub cols: u16,
    pub rows: u16,
}

/// Builder for configuring a [`ConsoleDevice`].
///
/// Add one or more ports with [`add_tty_port`](ConsoleBuilder::add_tty_port),
/// then call [`build`](ConsoleBuilder::build) to create the device.
#[cfg(not(target_os = "windows"))]
pub struct ConsoleBuilder<'vmm> {
    ports: Vec<PortDescription>,
    tty_fds: Vec<BorrowedFd<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg(target_os = "windows")]
pub struct ConsoleBuilder<'vmm> {
    ports: Vec<PortDescription>,
    tty_fds: Vec<BorrowedHandle<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, covariant('vmm)))]
impl<'vmm> ConsoleDevice<'vmm> {
    /// Create a new console builder.
    pub fn builder() -> ConsoleBuilder<'vmm> {
        ConsoleBuilder {
            ports: Vec::new(),
            tty_fds: Vec::new(),
            _lifetime: PhantomData,
        }
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(covariant('vmm))
)]
impl<'vmm> ConsoleBuilder<'vmm> {
    /// Add a TTY-backed port to the console.
    ///
    /// If the fd refers to a real terminal, raw mode will be enabled on it
    /// when the VM starts, and restored on shutdown.
    ///
    /// # Arguments
    ///
    /// - `name`: the port name visible to the guest (e.g. `"tty0"`).
    /// - `tty_fd`: borrowed fd for the host TTY. It must remain open and valid
    ///   until the VMM exits.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_tty_port(
        &mut self,
        name: &str,
        tty_fd: BorrowedFd<'vmm>,
    ) -> Result<&mut Self, ConfigurationError> {
        self.add_tty_port_inner(name, tty_fd)?;
        Ok(self)
    }

    /// Add a port with separate input/output fds; pass `None` to disable a direction.
    /// With `term_size`, the guest sees the port as a console (`/dev/hvcN`) with that fixed
    /// size; the guest numbers hvc devices by port add order.
    /// `name` is still reported to the guest, but a Linux guest does not link it to the hvc
    /// device and refuses to open `/dev/virtio-ports/<name>` for consoles. Without
    /// `term_size`, the port is a data port (`/dev/vportNpM`).
    ///
    /// The descriptors are borrowed and must remain open and valid until the VMM exits.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_inout_port(
        &mut self,
        name: &str,
        input_fd: Option<BorrowedFd<'vmm>>,
        output_fd: Option<BorrowedFd<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<&mut Self, ConfigurationError> {
        let port = Self::build_inout_port(name, input_fd, output_fd, term_size)?;
        self.ports.push(port);
        Ok(self)
    }

    /// Build the console device. At least one port must have been added.
    pub fn build(self) -> Result<ConsoleDevice<'vmm>, ConfigurationError> {
        if self.ports.is_empty() {
            return Err(ConfigurationError::invalid_arg(
                "ports",
                "the console has no ports",
            ));
        }
        Ok(ConsoleDevice {
            ports: self.ports,
            tty_fds: self.tty_fds,
            _lifetime: PhantomData,
        })
    }

    /// Set up the default console: port 0 (hvc0) plus named redirect ports.
    ///
    /// Replicates the v1 `krun_add_virtio_console_default` behaviour:
    ///
    /// - If any fd is a terminal, port 0 becomes a full TTY console
    ///   (raw mode enabled), and that fd is NOT added as a redirect port.
    /// - Otherwise, port 0 gets log output and named redirect ports
    ///   (`krun-stdin`, `krun-stdout`, `krun-stderr`) are added.
    ///
    /// The stream descriptors are borrowed and must remain open and valid until
    /// the VMM exits.
    ///
    /// Pass `None` to skip a stream.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_default_console(
        &mut self,
        stdin: Option<BorrowedFd<'vmm>>,
        stdout: Option<BorrowedFd<'vmm>>,
        stderr: Option<BorrowedFd<'vmm>>,
    ) -> Result<&mut Self, ConfigurationError> {
        let stdin_is_tty = stdin.as_ref().is_some_and(|fd| fd.is_terminal());
        let stdout_is_tty = stdout.as_ref().is_some_and(|fd| fd.is_terminal());
        let stderr_is_tty = stderr.as_ref().is_some_and(|fd| fd.is_terminal());

        let term_fd = if stdin_is_tty {
            stdin
        } else if stdout_is_tty {
            stdout
        } else if stderr_is_tty {
            stderr
        } else {
            None
        };

        let console_input = if stdin_is_tty {
            if let Some(ref fd) = stdin {
                let raw_fd = fd.as_raw_fd();
                Some(
                    port_io::input_to_raw_fd_dup(raw_fd)
                        .map_err(os_error("duplicate the input descriptor"))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let console_output = if stdout_is_tty {
            if let Some(ref fd) = stdout {
                let raw_fd = fd.as_raw_fd();
                Some(
                    port_io::output_to_raw_fd_dup(raw_fd)
                        .map_err(os_error("duplicate the output descriptor"))?,
                )
            } else {
                Some(port_io::output_to_log_as_err())
            }
        } else {
            Some(port_io::output_to_log_as_err())
        };

        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> =
            if let Some(tfd) = term_fd {
                Some(port_io::term_fd(tfd.as_raw_fd()).map_err(os_error("set up the terminal"))?)
            } else {
                Some(port_io::term_fixed_size(0, 0))
            };

        let mut ports = Vec::with_capacity(4);
        // Port 0: default console (hvc0)
        ports.push(PortDescription {
            name: "".into(),
            input: console_input,
            output: console_output,
            terminal,
        });

        // Named redirect ports for non-terminal fds
        if stdin.is_some() && !stdin_is_tty {
            ports.push(Self::build_inout_port("krun-stdin", stdin, None, None)?);
        }
        if stdout.is_some() && !stdout_is_tty {
            ports.push(Self::build_inout_port("krun-stdout", None, stdout, None)?);
        }
        if stderr.is_some() && !stderr_is_tty {
            ports.push(Self::build_inout_port("krun-stderr", None, stderr, None)?);
        }

        if let Some(tfd) = term_fd {
            self.tty_fds.push(tfd);
        }
        self.ports.extend(ports);

        Ok(self)
    }

    #[cfg(windows)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_tty_port(
        &mut self,
        name: &str,
        tty_fd: BorrowedHandle<'vmm>,
    ) -> Result<&mut Self, ConfigurationError> {
        self.add_tty_port_inner(name, tty_fd)?;
        Ok(self)
    }

    /// Add a port with separate input/output fds; pass `None` to disable a direction.
    /// With `term_size`, the guest sees the port as a console (`/dev/hvcN`) with that fixed
    /// size; the guest numbers hvc devices by port add order.
    /// `name` is still reported to the guest, but a Linux guest does not link it to the hvc
    /// device and refuses to open `/dev/virtio-ports/<name>` for consoles. Without
    /// `term_size`, the port is a data port (`/dev/vportNpM`).
    ///
    /// The descriptors are borrowed and must remain open and valid until the VMM exits.
    #[cfg(windows)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_inout_port(
        &mut self,
        name: &str,
        input_fd: Option<BorrowedHandle<'vmm>>,
        output_fd: Option<BorrowedHandle<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<&mut Self, ConfigurationError> {
        let port = Self::build_inout_port(name, input_fd, output_fd, term_size)?;
        self.ports.push(port);
        Ok(self)
    }

    #[cfg(windows)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_default_console(
        &mut self,
        stdin: Option<BorrowedHandle<'vmm>>,
        stdout: Option<BorrowedHandle<'vmm>>,
        stderr: Option<BorrowedHandle<'vmm>>,
    ) -> Result<&mut Self, ConfigurationError> {
        let stdin_is_tty = stdin.as_ref().is_some_and(|fd| fd.is_terminal());
        let stdout_is_tty = stdout.as_ref().is_some_and(|fd| fd.is_terminal());
        let stderr_is_tty = stderr.as_ref().is_some_and(|fd| fd.is_terminal());

        let term_handle = if stdout_is_tty {
            stdout
        } else if stderr_is_tty {
            stderr
        } else {
            None
        };

        let console_input = if stdin_is_tty {
            if let Some(ref fd) = stdin {
                Some(
                    port_io::input_to_handle_dup(fd.as_raw_handle())
                        .map_err(os_error("duplicate the input descriptor"))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let console_output = if stdout_is_tty {
            if let Some(ref fd) = stdout {
                Some(
                    port_io::output_to_handle_dup(fd.as_raw_handle())
                        .map_err(os_error("duplicate the output descriptor"))?,
                )
            } else {
                Some(port_io::output_to_log_as_err())
            }
        } else {
            Some(port_io::output_to_log_as_err())
        };

        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> =
            if let Some(tfd) = term_handle {
                Some(
                    port_io::term_handle(tfd.as_raw_handle())
                        .map_err(os_error("set up the terminal"))?,
                )
            } else {
                Some(port_io::term_fixed_size(0, 0))
            };

        let mut ports = Vec::with_capacity(4);
        // Port 0: default console (hvc0)
        ports.push(PortDescription {
            name: "".into(),
            input: console_input,
            output: console_output,
            terminal,
        });

        // Named redirect ports for non-terminal fds
        if stdin.is_some() && !stdin_is_tty {
            ports.push(Self::build_inout_port("krun-stdin", stdin, None, None)?);
        }
        if stdout.is_some() && !stdout_is_tty {
            ports.push(Self::build_inout_port("krun-stdout", None, stdout, None)?);
        }
        if stderr.is_some() && !stderr_is_tty {
            ports.push(Self::build_inout_port("krun-stderr", None, stderr, None)?);
        }

        if stdin_is_tty && let Some(tfd) = stdin {
            // Raw input mode applies to the console input buffer, not the
            // screen-buffer handle used above to determine window size.
            self.tty_fds.push(tfd);
        }
        self.ports.extend(ports);

        Ok(self)
    }
}

impl<'vmm> ConsoleBuilder<'vmm> {
    #[cfg(unix)]
    fn build_inout_port(
        name: &str,
        input_fd: Option<BorrowedFd<'vmm>>,
        output_fd: Option<BorrowedFd<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<PortDescription, ConfigurationError> {
        let input = input_fd
            .map(|fd| {
                port_io::input_to_raw_fd_dup(fd.as_raw_fd())
                    .map_err(os_error("duplicate the input descriptor"))
            })
            .transpose()?;
        let output = output_fd
            .map(|fd| {
                port_io::output_to_raw_fd_dup(fd.as_raw_fd())
                    .map_err(os_error("duplicate the output descriptor"))
            })
            .transpose()?;
        Ok(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal: term_size.map(|s| -> Box<dyn port_io::PortTerminalProperties> {
                port_io::term_fixed_size(s.cols, s.rows)
            }),
        })
    }

    #[cfg(windows)]
    fn build_inout_port(
        name: &str,
        input_fd: Option<BorrowedHandle<'vmm>>,
        output_fd: Option<BorrowedHandle<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<PortDescription, ConfigurationError> {
        let input = input_fd
            .map(|fd| {
                port_io::input_to_handle_dup(fd.as_raw_handle())
                    .map_err(os_error("duplicate the input descriptor"))
            })
            .transpose()?;
        let output = output_fd
            .map(|fd| {
                port_io::output_to_handle_dup(fd.as_raw_handle())
                    .map_err(os_error("duplicate the output descriptor"))
            })
            .transpose()?;
        Ok(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal: term_size.map(|s| -> Box<dyn port_io::PortTerminalProperties> {
                port_io::term_fixed_size(s.cols, s.rows)
            }),
        })
    }

    #[cfg(not(target_os = "windows"))]
    fn add_tty_port_inner(
        &mut self,
        name: &str,
        tty_fd: BorrowedFd<'vmm>,
    ) -> Result<(), ConfigurationError> {
        let raw_fd = tty_fd.as_raw_fd();

        let input = Some(
            port_io::input_to_raw_fd_dup(raw_fd)
                .map_err(os_error("duplicate the input descriptor"))?,
        );
        let output = Some(
            port_io::output_to_raw_fd_dup(raw_fd)
                .map_err(os_error("duplicate the output descriptor"))?,
        );

        let is_term = tty_fd.is_terminal();
        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> = if is_term
        {
            Some(port_io::term_fd(raw_fd).map_err(os_error("set up the terminal"))?)
        } else {
            None
        };

        if is_term {
            self.tty_fds.push(tty_fd);
        }

        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal,
        });
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn add_tty_port_inner(
        &mut self,
        name: &str,
        tty_fd: BorrowedHandle<'vmm>,
    ) -> Result<(), ConfigurationError> {
        let handle = tty_fd.as_raw_handle();

        let input = Some(
            port_io::input_to_handle_dup(handle)
                .map_err(os_error("duplicate the input descriptor"))?,
        );
        let output = Some(
            port_io::output_to_handle_dup(handle)
                .map_err(os_error("duplicate the output descriptor"))?,
        );

        let is_term = tty_fd.is_terminal();
        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> = if is_term
        {
            Some(port_io::term_handle(handle).map_err(os_error("set up the terminal"))?)
        } else {
            None
        };

        if is_term {
            self.tty_fds.push(tty_fd);
        }

        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal,
        });
        Ok(())
    }
}

impl sealed::Device for ConsoleDevice<'_> {}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'vmm> AttachDevice<'vmm> for ConsoleDevice<'vmm> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        let console_dev = Arc::new(Mutex::new(
            devices::virtio::Console::new(self.ports).map_err(|e| {
                ConfigurationError::Internal(
                    format!("cannot create the console device: {e:?}").into(),
                )
            })?,
        ));

        ctx.push_exit_observer(console_dev.clone());
        ctx.subscribe_events(console_dev.clone())?;

        #[cfg(target_os = "linux")]
        ctx.register_sigwinch(console_dev.lock().unwrap().get_sigwinch_fd())?;

        ctx.register_named(format!("hvc{}", ctx.device_index()), console_dev)?;

        for fd in self.tty_fds {
            ctx.setup_terminal_raw_mode(fd);
        }
        Ok(())
    }
}

/// A virtio balloon device for dynamic memory management.
#[cfg(not(feature = "tee"))]
pub struct BalloonDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Balloon>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl BalloonDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let balloon = devices::virtio::Balloon::new().map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the balloon device: {e:?}").into())
        })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(balloon)),
        })
    }

    /// Set how memory that the guest reports as free is given back to the host. Defaults to
    /// [`FreePageReportingMode::Default`], which madvise()s it on Linux and macOS, and
    /// discards it with DiscardVirtualMemory() on Windows.
    ///
    /// On macOS, madvise() doesn't release guest memory that the guest has written to.
    /// [`FreePageReportingMode::Replace`] has the VMM replace the reported pages with fresh
    /// memory instead, which does release them. This costs a few system calls per report, and
    /// the guest's next access to each page faults it in again. It also has the VMM map guest
    /// RAM in blocks of 2 MiB, one map entry each, and replace whole blocks only. If it can't
    /// map RAM like that, the VM starts anyway and uses [`FreePageReportingMode::Default`].
    /// Other platforms don't implement [`FreePageReportingMode::Replace`], and use
    /// [`FreePageReportingMode::Default`] instead.
    pub fn set_free_page_reporting_mode(&mut self, mode: FreePageReportingMode) {
        #[cfg(target_os = "macos")]
        self.inner
            .lock()
            .unwrap()
            .set_free_page_reporting_mode(mode);
        #[cfg(not(target_os = "macos"))]
        let _ = mode;
    }
}

#[cfg(not(feature = "tee"))]
impl sealed::Device for BalloonDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl<'vmm> AttachDevice<'vmm> for BalloonDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            #[cfg(unix)]
            untracked_only: true,
            #[cfg(target_os = "macos")]
            replaces_guest_ram: self.inner.lock().unwrap().free_page_reporting_mode()
                == FreePageReportingMode::Replace,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        #[cfg(target_os = "macos")]
        {
            let mut balloon = self.inner.lock().unwrap();
            balloon.set_guest_ram_in_blocks(ctx.guest_ram_in_blocks());
            balloon
                .set_map_sender(ctx.map_sender().expect("macOS requires map_sender"))
                .map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot set up the balloon device: {e:?}").into(),
                    )
                })?;
        }
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register(self.inner)
    }
}

/// A virtio entropy source (RNG) device.
#[cfg(not(feature = "tee"))]
pub struct RngDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Rng>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl RngDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let rng = devices::virtio::Rng::new().map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the entropy device: {e:?}").into())
        })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(rng)),
        })
    }
}

#[cfg(not(feature = "tee"))]
impl sealed::Device for RngDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl<'vmm> AttachDevice<'vmm> for RngDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register(self.inner)
    }
}

/// A virtio RTC providing UTC, TAI and monotonic clocks on Linux hosts.
///
/// Adding this device disables the legacy RTC. The guest kernel must have a
/// virtio-rtc driver. On riscv64, the VMM adds this device automatically when
/// no RTC device is supplied.
#[cfg(target_os = "linux")]
pub struct RtcDevice {
    inner: Arc<Mutex<devices::virtio::Rtc>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "target_os = \"linux\""))]
#[cfg_attr(not(feature = "ffi"), cfg(target_os = "linux"))]
impl RtcDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let rtc = devices::virtio::Rtc::new().map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the RTC device: {e:?}").into())
        })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(rtc)),
        })
    }
}

#[cfg(target_os = "linux")]
impl sealed::Device for RtcDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "target_os = \"linux\""))]
#[cfg_attr(not(feature = "ffi"), cfg(target_os = "linux"))]
impl<'vmm> AttachDevice<'vmm> for RtcDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            replaces_legacy_rtc: true,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register(self.inner)
    }
}

export_bitflags! {
    bitflags::bitflags! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct TsiFlags: u32 {
            const HIJACK_INET = 1;
            /// Hijack AF_UNIX sockets. Unsupported on macOS hosts.
            const HIJACK_UNIX = 2;
            /// Return INET TCP publication errors instead of guest-only fallback.
            /// Combine with HIJACK_INET; UNIX and UDP behavior is unchanged.
            const FAIL_ON_TCP_PUBLICATION_ERROR = 4;
        }
    }
}

/// A virtio vsock device for host-guest communication.
pub struct VsockDevice {
    cid: u64,
    tsi_flags: devices::virtio::TsiFlags,
    host_port_map: HashMap<u16, u16>,
    unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
    proxy_limit: Option<usize>,
    send_queue_budget: Option<usize>,
    #[cfg(unix)]
    unix_mux_fd: Option<OwnedFd>,
    #[cfg(unix)]
    protected_sockets: Vec<native_vsock::UnixSocketIdentity>,
}

#[cfg_attr(feature = "ffi", ffier::export(send))]
impl VsockDevice {
    /// Create a new vsock device.
    ///
    /// `tsi_features` is a bitmask of TSI flags ([`TsiFlags::empty`] to disable).
    /// On macOS, requesting [`TsiFlags::HIJACK_UNIX`] returns
    /// [`ConfigurationError::InvalidArg`]. Use [`TsiFlags::HIJACK_INET`] alone to
    /// preserve native guest UNIX sockets while enabling Internet networking.
    pub fn new(cid: u64, tsi_features: TsiFlags) -> Result<Self, ConfigurationError> {
        if cfg!(target_os = "macos") && tsi_features.contains(TsiFlags::HIJACK_UNIX) {
            return Err(ConfigurationError::invalid_arg(
                "tsi_features",
                "TSI cannot hijack UNIX sockets on macOS",
            ));
        }

        let tsi_flags = devices::virtio::TsiFlags::from_bits_truncate(tsi_features.bits());
        Ok(Self {
            cid,
            tsi_flags,
            host_port_map: HashMap::new(),
            unix_ipc_port_map: HashMap::new(),
            proxy_limit: None,
            send_queue_budget: None,
            #[cfg(unix)]
            unix_mux_fd: None,
            #[cfg(unix)]
            protected_sockets: Vec::new(),
        })
    }

    /// Add a host port forwarding from `guest_port` to `host_port`.
    /// Replaces any existing mapping for `guest_port`.
    pub fn add_port_forward(&mut self, guest_port: u16, host_port: u16) {
        self.host_port_map.insert(guest_port, host_port);
    }

    /// Add a Unix socket port mapping.
    /// Replaces any existing mapping for `port`.
    pub fn add_unix_port(&mut self, port: u32, path: &Path, listen: bool) {
        self.unix_ipc_port_map
            .insert(port, (PathBuf::from(path), listen));
    }

    /// Cap the number of simultaneously live vsock proxies.
    ///
    /// Every proxy holds a host file descriptor, so an uncooperative guest
    /// can otherwise exhaust the descriptors of the whole VMM process.
    /// The limit bounds the proxies the guest creates or requests: when the
    /// cap is reached, guest socket creation fails with `EMFILE`.
    /// Connections accepted from host peers on guest-published listeners
    /// are admitted regardless, as the guest cannot control their number.
    /// A limit of zero, the default, leaves the count unbounded.
    pub fn set_proxy_limit(&mut self, limit: u32) {
        self.proxy_limit = (limit != 0).then_some(limit as usize);
    }

    /// Cap the aggregate bytes stream connections may buffer towards slow
    /// host peers, bounding guest-driven memory growth in the VMM.
    ///
    /// Each connection may legitimately queue up to its credit window, so
    /// the cap only bites when many connections are fully backlogged at
    /// once; a connection refused here is reset, like one overflowing its
    /// own queue. A budget of zero, the default, leaves it unbounded.
    pub fn set_send_queue_budget(&mut self, budget: u64) {
        self.send_queue_budget =
            (budget != 0).then_some(usize::try_from(budget).unwrap_or(usize::MAX));
    }
}

#[cfg(unix)]
impl VsockDevice {
    /// Transfer the connected Unix control stream to the native descriptor mux.
    /// This transport is exclusive with TSI and its proxy limits.
    pub fn set_unix_mux_fd(&mut self, fd: OwnedFd) {
        self.unix_mux_fd = Some(fd);
    }

    /// Reject connection descriptors that alias this socket.
    pub fn add_unix_mux_protected_fd(
        &mut self,
        fd: BorrowedFd<'_>,
    ) -> Result<(), ConfigurationError> {
        let identity = native_vsock::unix_socket_identity(fd)
            .map_err(os_error("identify protected vsock endpoint"))?;
        self.protected_sockets.push(identity);
        Ok(())
    }

    fn into_native(self) -> Result<native_vsock::Vsock, ConfigurationError> {
        let fd = self.unix_mux_fd.ok_or_else(|| {
            ConfigurationError::invalid_arg("protected_sockets", "missing vsock mux")
        })?;
        if !self.tsi_flags.is_empty()
            || !self.host_port_map.is_empty()
            || self.proxy_limit.is_some()
            || self.send_queue_budget.is_some()
        {
            return Err(ConfigurationError::conflicting(
                "unix_mux_fd",
                "TSI",
                "the native mux cannot use TSI flags, forwarding or budgets",
            ));
        }
        let ports = (!self.unix_ipc_port_map.is_empty()).then_some(self.unix_ipc_port_map);
        let mut device = native_vsock::Vsock::new(self.cid, ports).map_err(|e| {
            ConfigurationError::Internal(format!("cannot create native vsock: {e:?}").into())
        })?;
        for identity in self.protected_sockets {
            device.add_unix_mux_protected_identity(identity);
        }
        device
            .set_unix_mux_fd(fd)
            .map_err(os_error("adopt vsock mux"))?;
        Ok(device)
    }
}

impl sealed::Device for VsockDevice {}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'vmm> AttachDevice<'vmm> for VsockDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        #[cfg(unix)]
        if self.unix_mux_fd.is_some() || !self.protected_sockets.is_empty() {
            let inner = Arc::new(Mutex::new(self.into_native()?));
            ctx.subscribe_events(inner.clone())?;
            return ctx.register(inner);
        }
        let host_port_map = (!self.host_port_map.is_empty()).then_some(self.host_port_map);
        let unix_ipc_port_map =
            (!self.unix_ipc_port_map.is_empty()).then_some(self.unix_ipc_port_map);

        let vsock = devices::virtio::Vsock::new(
            self.cid,
            host_port_map,
            unix_ipc_port_map,
            self.tsi_flags,
            self.proxy_limit,
            self.send_queue_budget,
        )
        .map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the vsock device: {e:?}").into())
        })?;

        let inner = Arc::new(Mutex::new(vsock));
        ctx.subscribe_events(inner.clone())?;

        ctx.register(inner)?;

        if self
            .tsi_flags
            .contains(devices::virtio::TsiFlags::HIJACK_INET)
        {
            ctx.append_kernel_cmdline("tsi_hijack");
        }
        if self
            .tsi_flags
            .contains(devices::virtio::TsiFlags::HIJACK_UNIX)
        {
            ctx.append_kernel_cmdline("tsi_hijack_unix");
        }

        Ok(())
    }
}

/// A virtio block device backed by a disk image.
#[cfg(feature = "blk")]
pub struct BlockDevice {
    id: String,
    disk_image_path: PathBuf,
    #[cfg(unix)]
    disk_tracking_seed: Option<devices::virtio::block::DiskTrackingSeed>,
    format: DiskFormat,
    is_read_only: bool,
    direct_io: bool,
    sync_mode: SyncMode,
    parallel_reads: bool,
    read_pool_size: Option<NonZeroUsize>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "feature = \"blk\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "blk"))]
impl BlockDevice {
    /// Create a new block device.
    ///
    /// Defaults to read-write (`read_only = false`), cached I/O (`direct_io = false`),
    /// [`SyncMode::Relaxed`], and serialized reads (`parallel_reads = false`).
    pub fn new(
        id: &str,
        disk_image_path: &Path,
        format: DiskFormat,
    ) -> Result<Self, ConfigurationError> {
        Ok(Self {
            id: id.to_string(),
            disk_image_path: disk_image_path.to_path_buf(),
            #[cfg(unix)]
            disk_tracking_seed: None,
            format,
            is_read_only: false,
            direct_io: false,
            sync_mode: SyncMode::default(),
            parallel_reads: false,
            read_pool_size: None,
        })
    }

    /// Set whether the block device is read-only.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.is_read_only = read_only;
    }

    /// Set whether to bypass the host caches.
    pub fn set_direct_io(&mut self, direct_io: bool) {
        self.direct_io = direct_io;
    }

    /// Set whether to enable VIRTIO_BLK_F_FLUSH.
    ///
    /// On macOS, an additional relaxed sync mode is available, which is enabled by default,
    /// and will not ask the drive to flush its buffered data.
    pub fn set_sync_mode(&mut self, sync_mode: SyncMode) {
        self.sync_mode = sync_mode;
    }

    /// Serve guest reads on a host thread pool with out-of-order completion.
    ///
    /// Disabled by default. Writes, flushes, and discards stay on the device thread.
    /// The pool size is automatic unless overridden with [`set_read_pool_size`](Self::set_read_pool_size).
    pub fn set_parallel_reads(&mut self, enabled: bool) {
        self.parallel_reads = enabled;
    }

    /// Set the requested number of worker threads for parallel reads.
    ///
    /// Only applies when parallel reads are enabled. If the requested size is greater than the
    /// available host parallelism, or it cannot be determined, reads remain serialized. Pass 0
    /// to restore automatic pool sizing.
    pub fn set_read_pool_size(&mut self, size: u32) {
        self.read_pool_size = NonZeroUsize::new(size as usize);
    }
}

#[cfg(all(unix, feature = "blk"))]
impl BlockDevice {
    /// Adopt a local baseline binding during construction, before registration
    /// can expose a queue. Omission explicitly leaves baseline validity unknown.
    pub fn set_disk_tracking_seed(&mut self, seed: devices::virtio::block::DiskTrackingSeed) {
        self.disk_tracking_seed = Some(seed);
    }
}

#[cfg(feature = "blk")]
impl sealed::Device for BlockDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"blk\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "blk"))]
impl<'vmm> AttachDevice<'vmm> for BlockDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        use devices::virtio::CacheType;

        let block = devices::virtio::Block::new(
            self.id,
            None,
            CacheType::auto(&self.disk_image_path),
            self.disk_image_path,
            self.format,
            self.is_read_only,
            self.direct_io,
            self.sync_mode,
            self.parallel_reads,
            self.read_pool_size,
        )
        .map_err(os_error("create the block device"))?;

        #[cfg(unix)]
        let block = if let Some(seed) = self.disk_tracking_seed {
            let mut block = block;
            block
                .set_disk_tracking_seed(seed)
                .map_err(os_error("seed block tracking"))?;
            block
        } else {
            block
        };

        let id = block.id().clone();
        let inner = Arc::new(Mutex::new(block));
        ctx.register_named(id, inner)
    }
}

export_bitflags! {
    #[cfg(feature = "net")]
    bitflags::bitflags! {
        /// Flags for virtio-net device constructors.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct NetFlags: u32 {
            /// Send the vfkit magic handshake on a unixgram socket.
            const VFKIT = 1;
            /// Keep the 12-byte virtio-net header (`virtio_net_hdr_v1`) in front of
            /// each frame on a unixgram socket, instead of stripping it on transmit and
            /// zero-filling it on receive, so the peer can handle segmentation and
            /// checksum offload.
            ///
            /// Unixgram only: the unixstream constructors reject it. It can't be
            /// combined with `VFKIT`, because the vfkit protocol (gvproxy
            /// `-listen-vfkit`) expects raw Ethernet frames. The peer must read and
            /// write `virtio_net_hdr_v1`.
            ///
            /// The flag only changes the framing. The guest negotiates offloads only
            /// if the caller also passes the matching virtio-net feature bits
            /// (`VIRTIO_NET_F_HOST_TSO4`, `VIRTIO_NET_F_CSUM`, ...) in `features`.
            const VNET_HDR = 2;
        }
    }
}

/// A virtio network device.
#[cfg(feature = "net")]
pub struct NetDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Net>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
impl NetDevice {
    /// Create a net device backed by a Unix datagram socket path.
    ///
    /// Fails with `ConfigurationError::InvalidArg` if `flags` combines `VNET_HDR` and `VFKIT`.
    #[cfg(unix)]
    pub fn new_unixgram_path(
        id: &str,
        path: &Path,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        if flags.contains(NetFlags::VNET_HDR | NetFlags::VFKIT) {
            return Err(ConfigurationError::invalid_arg(
                "flags",
                "the VNET_HDR and VFKIT flags cannot be combined",
            ));
        }
        Self::new_inner(
            id,
            VirtioNetBackend::UnixgramPath(
                PathBuf::from(path),
                flags.contains(NetFlags::VFKIT),
                flags.contains(NetFlags::VNET_HDR),
            ),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix datagram socket fd.
    ///
    /// Takes ownership of `fd`; the caller must not close it after this call.
    ///
    /// libkrun doesn't change the socket buffer sizes of `fd`. On macOS the
    /// send buffer of a datagram socket limits the largest datagram, so the
    /// caller must size both ends for the largest frame: 65550 bytes by default,
    /// 65562 bytes with `VNET_HDR`, which keeps the 12-byte header in front.
    #[cfg(unix)]
    pub fn new_unixgram_fd(
        id: &str,
        fd: OwnedFd,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixgramFd(fd, flags.contains(NetFlags::VNET_HDR)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix stream socket path.
    ///
    /// Fails with `ConfigurationError::InvalidArg` if `flags` contains `VNET_HDR`.
    pub fn new_unixstream_path(
        id: &str,
        path: &Path,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::check_stream_flags(flags)?;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixstreamPath(PathBuf::from(path)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix stream socket fd.
    ///
    /// Takes ownership of `fd`; the caller must not close it after this call.
    ///
    /// Fails with `ConfigurationError::InvalidArg` if `flags` contains `VNET_HDR`.
    #[cfg(unix)]
    pub fn new_unixstream_fd(
        id: &str,
        fd: OwnedFd,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::check_stream_flags(flags)?;
        Self::new_inner(id, VirtioNetBackend::UnixstreamFd(fd), mac, features)
    }

    // FIXME: use #[cfg(target_os = "linux")] on the method once the TAP test
    // backend is Linux-gated too; it still calls this on macOS and relies on
    // the runtime stub below.
    #[cfg(unix)]
    pub fn new_tap(
        id: &str,
        tap_name: &str,
        mac: [u8; 6],
        features: u32,
    ) -> Result<Self, ConfigurationError> {
        #[cfg(target_os = "linux")]
        {
            use devices::virtio::net::device::VirtioNetBackend;
            Self::new_inner(
                id,
                VirtioNetBackend::Tap(tap_name.to_string()),
                mac,
                features,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, tap_name, mac, features);
            Err(ConfigurationError::Internal(
                "TAP devices are only available on Linux".into(),
            ))
        }
    }

    /// Create a net device from a connected Winsock socket. Ownership transfers
    /// to the device even if configuration fails.
    #[cfg(windows)]
    pub fn new_unixstream_handle(
        id: &str,
        socket: OwnedSocket,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::check_stream_flags(flags)?;
        Self::new_inner(id, VirtioNetBackend::UnixstreamFd(socket), mac, features)
    }
}

#[cfg(feature = "net")]
impl NetDevice {
    fn check_stream_flags(flags: NetFlags) -> Result<(), ConfigurationError> {
        if flags.contains(NetFlags::VNET_HDR) {
            return Err(ConfigurationError::invalid_arg(
                "flags",
                "a Unix stream backend does not support the VNET_HDR flag",
            ));
        }
        Ok(())
    }

    fn new_inner(
        id: &str,
        backend: devices::virtio::net::device::VirtioNetBackend,
        mac: [u8; 6],
        features: u32,
    ) -> Result<Self, ConfigurationError> {
        let net =
            devices::virtio::Net::new(id.to_string(), backend, mac, features).map_err(|e| {
                ConfigurationError::Internal(format!("cannot create the net device: {e:?}").into())
            })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(net)),
        })
    }
}

#[cfg(all(unix, feature = "net"))]
impl NetDevice {
    /// Adopt a connected datagram endpoint with an activation ingress fence.
    pub fn new_managed_unixgram_fd(
        id: &str,
        fd: OwnedFd,
        mac: [u8; 6],
        features: u32,
    ) -> Result<Self, ConfigurationError> {
        let net = devices::virtio::Net::new_managed(id.to_owned(), fd, mac, features)
            .map_err(|error| ConfigurationError::Internal(format!("net: {error:?}").into()))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(net)),
        })
    }
}

#[cfg(feature = "net")]
impl sealed::Device for NetDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
impl<'vmm> AttachDevice<'vmm> for NetDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        let id = self
            .inner
            .try_lock()
            .map_err(|_| ConfigurationError::Internal("net device unavailable".into()))?
            .id()
            .to_owned();
        ctx.register_named(id, self.inner)
    }
}

/// The display backend's display count, checked against the GPU's
/// scanout limit.
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
fn checked_max_displays(backend: &impl DisplayBackend) -> Result<u32, ConfigurationError> {
    let count = backend.max_displays();
    if count as usize > MAX_DISPLAYS {
        return Err(ConfigurationError::invalid_arg(
            "backend",
            format!("display backend reports {count} displays, the maximum is {MAX_DISPLAYS}"),
        ));
    }
    Ok(count)
}

export_bitflags! {
    #[cfg(feature = "gpu")]
    bitflags::bitflags! {
        /// Guest capsets for a virtio GPU.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct GpuCapset: u64 {
            /// Legacy VirGL capset for OpenGL acceleration (virglrenderer).
            const LEGACY_VIRGL       = 0x002;
            /// VirGL2 for OpenGL acceleration (virglrenderer).
            const VIRGL2             = 0x004;
            /// Both `LEGACY_VIRGL` and `VIRGL2` (virglrenderer).
            const VIRGL              = 0x006;
            /// Gfxstream Vulkan acceleration.
            const GFXSTREAM_VULKAN   = 0x008;
            /// Venus for Vulkan acceleration (virglrenderer). Enables the render server.
            const VENUS              = 0x010;
            /// Cross-domain resource sharing and configured host channels.
            const CROSS_DOMAIN       = 0x020;
            /// DRM native contexts (virglrenderer).
            const DRM                = 0x040;
            const GFXSTREAM_GLES     = 0x100;
        }
    }
}

/// Builds the GPU device for the display backend that was set and registers
/// it. Built where the backend's concrete type is known, so the device holds
/// the backend without boxing it.
#[cfg(feature = "gpu")]
struct GpuAttachArgs {
    backend_config: GpuBackendConfig,
    #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
    export_table: Option<devices::virtio::fs::ExportTable>,
}

#[cfg(feature = "gpu")]
type AttachGpu = Box<
    dyn FnOnce(&mut AttachContext<'_, '_>, GpuAttachArgs) -> Result<(), ConfigurationError> + Send,
>;

#[cfg(feature = "gpu")]
fn attach_gpu(backend: impl DisplayBackend + 'static) -> AttachGpu {
    Box::new(move |ctx, args| {
        let num_scanouts = checked_max_displays(&backend)?;
        if num_scanouts > 0
            && !backend
                .features()
                .contains(DisplayFeatures::BASIC_FRAMEBUFFER)
        {
            return Err(ConfigurationError::invalid_arg(
                "backend",
                "the built-in GPU requires BASIC_FRAMEBUFFER for display output",
            ));
        }
        let gpu = devices::virtio::Gpu::new(
            args.backend_config,
            num_scanouts,
            backend,
            #[cfg(target_os = "macos")]
            ctx.map_sender().expect("macOS requires map_sender for GPU"),
        )
        .map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the GPU device: {e:?}").into())
        })?;

        let inner = Arc::new(Mutex::new(gpu));

        if let Some(region) = ctx.gpu_shm_mapping() {
            inner.lock().unwrap().set_shm_mapping(Arc::clone(region));
        }

        #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
        if let Some(table) = args.export_table {
            inner.lock().unwrap().set_export_table(table);
        }

        ctx.register(inner)
    })
}

/// A virtio GPU device.
#[cfg(feature = "gpu")]
pub struct GpuDevice {
    backend_config: GpuBackendConfig,
    attach: AttachGpu,
    shm_size: usize,
    #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
    export_table: Option<devices::virtio::fs::ExportTable>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "feature = \"gpu\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "gpu"))]
impl GpuDevice {
    const DEFAULT_SHM_SIZE: usize = 1 << 33;

    /// Create a GPU device with the requested guest capsets and a no-op display backend.
    ///
    /// An empty mask selects Rutabaga's CPU-backed 2D backend.
    /// `CROSS_DOMAIN` can be used alone or with either renderer.
    /// Virglrenderer capsets require `gpu-virglrenderer`. Gfxstream capsets require
    /// `gpu-gfxstream`. Unknown bits, capsets from both renderers, or a renderer missing
    /// from the build return [`ConfigurationError::InvalidArg`].
    pub fn new(capsets: GpuCapset) -> Result<Self, ConfigurationError> {
        let virglrenderer = GpuCapset::VIRGL | GpuCapset::VENUS | GpuCapset::DRM;
        let gfxstream = GpuCapset::GFXSTREAM_VULKAN | GpuCapset::GFXSTREAM_GLES;
        let has_virglrenderer = capsets.intersects(virglrenderer);
        let has_gfxstream = capsets.intersects(gfxstream);
        if !GpuCapset::all().contains(capsets) {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                format!("unknown GPU capset bits {:#x}", capsets.bits()),
            ));
        }
        if has_gfxstream && has_virglrenderer {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "GPU capsets mix virglrenderer and gfxstream",
            ));
        }
        if has_virglrenderer && !cfg!(feature = "gpu-virglrenderer") {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "virglrenderer capsets need the gpu-virglrenderer feature",
            ));
        }
        if has_gfxstream && !cfg!(feature = "gpu-gfxstream") {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "gfxstream capsets need the gpu-gfxstream feature",
            ));
        }

        Ok(Self {
            backend_config: GpuBackendConfig::new(capsets.bits()),
            attach: attach_gpu(NoopDisplayBackend),
            shm_size: Self::DEFAULT_SHM_SIZE,
            #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
            export_table: None,
        })
    }

    /// Display output requires `DisplayFeatures::BASIC_FRAMEBUFFER`.
    /// The GPU takes ownership of the display backend and drops any previous
    /// backend. It creates the context on the thread that will drive it.
    pub fn set_display_backend(&mut self, backend: impl DisplayBackend + 'static) {
        self.attach = attach_gpu(backend);
    }

    /// Let `fs` hand guest-exported host file descriptors to this GPU backend.
    ///
    /// Required for cross-domain shared memory (X11 sync fences, shared
    /// `/dev/shm`): the guest exports a file from `fs` with the `EXPORT_FD`
    /// ioctl and the backend resolves it by `(fsid, handle)` when it needs the
    /// pages the guest already mapped.
    ///
    /// Requires `CROSS_DOMAIN` in the GPU's capset mask and a host-backed
    /// `FsDevice` (returns `ConfigurationError::InvalidArg` for a NullFs).
    /// The table is created on the first call and shared with every filesystem
    /// passed here, so several filesystems can export through one GPU.
    #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
    pub fn share_cross_domain_fds(
        &mut self,
        fs: &mut FsDevice<'_>,
    ) -> Result<(), ConfigurationError> {
        if !self.backend_config.cross_domain_enabled() {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "cross-domain fd sharing needs CROSS_DOMAIN",
            ));
        }
        let table = self.export_table.as_ref().cloned().unwrap_or_default();
        if fs
            .inner
            .lock()
            .unwrap()
            .set_export_table(table.clone())
            .is_none()
        {
            return Err(ConfigurationError::invalid_arg(
                "fs",
                "null filesystems cannot export host file descriptors",
            ));
        }
        if self.export_table.is_none() {
            self.export_table = Some(table);
        }
        Ok(())
    }

    /// Use EGL for the host renderer. Defaults to off.
    pub fn set_use_egl(&mut self, enable: bool) {
        self.backend_config.set_use_egl(enable);
    }

    /// Use GLES for virglrenderer's host context.
    /// For gfxstream, the GLES capset controls GLES support.
    pub fn set_use_gles(&mut self, enable: bool) {
        self.backend_config.set_use_gles(enable);
    }

    pub fn set_use_surfaceless(&mut self, enable: bool) {
        self.backend_config.set_use_surfaceless(enable);
    }

    /// Use the virglrenderer render server. Venus always enables it.
    pub fn set_render_server(&mut self, enable: bool) {
        self.backend_config.set_render_server(enable);
    }

    /// Take ownership of a virglrenderer server descriptor and enable the server.
    /// Pass `None` to clear the descriptor.
    #[cfg(not(target_os = "windows"))]
    pub fn set_render_server_fd(&mut self, fd: Option<OwnedFd>) {
        self.backend_config.set_render_server_fd(fd);
    }

    pub fn set_shm_size(&mut self, bytes: u64) {
        self.shm_size = bytes as usize;
    }

    /// Set or clear one host socket path. Setting a path requires `CROSS_DOMAIN`.
    /// Pass `None` (`KRUN_PATH(NULL)` in C) to clear the path.
    #[cfg(target_os = "linux")]
    pub fn set_cross_domain_channel_path(
        &mut self,
        channel: CrossDomainChannel,
        path: Option<&Path>,
    ) -> Result<(), ConfigurationError> {
        self.backend_config
            .set_cross_domain_channel_path(channel, path.map(Path::to_path_buf))
            .map_err(|_| {
                ConfigurationError::invalid_arg("path", "cross-domain channels need CROSS_DOMAIN")
            })
    }

    /// Discover one Wayland, X11, or PipeWire socket from the host environment.
    /// Setting a path requires `CROSS_DOMAIN`.
    #[cfg(target_os = "linux")]
    pub fn set_cross_domain_channel_from_env(
        &mut self,
        channel: CrossDomainChannel,
    ) -> Result<(), ConfigurationError> {
        self.backend_config
            .set_cross_domain_channel_from_env(channel)
            .map_err(|error| match error {
                GpuError::CrossDomainPathUnavailable => ConfigurationError::Internal(
                    format!("{channel:?} host socket path not found in the environment").into(),
                ),
                _ => ConfigurationError::invalid_arg(
                    "capsets",
                    "cross-domain channels need CROSS_DOMAIN",
                ),
            })
    }

    /// Set or clear the DRM render node for virglrenderer EGL.
    /// Setting a path requires a capset mask without `CROSS_DOMAIN`.
    #[cfg(target_os = "linux")]
    pub fn set_drm_render_node(&mut self, path: Option<&Path>) -> Result<(), ConfigurationError> {
        self.backend_config
            .set_drm_render_node(path.map(Path::to_path_buf))
            .map_err(|_| {
                ConfigurationError::invalid_arg(
                    "path",
                    "a DRM render node cannot be combined with CROSS_DOMAIN",
                )
            })
    }
}

#[cfg(feature = "gpu")]
impl sealed::Device for GpuDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"gpu\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "gpu"))]
impl<'vmm> AttachDevice<'vmm> for GpuDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            gpu_shm: Some(self.shm_size),
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        (self.attach)(
            ctx,
            GpuAttachArgs {
                backend_config: self.backend_config,
                #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
                export_table: self.export_table,
            },
        )
    }
}

/// A vhost-user device that connects to an external backend via a Unix socket.
///
/// The backend process handles device I/O on behalf of the guest. Because the
/// backend must access guest memory directly, this device requires
/// process-shareable (file-backed) guest memory — the requirement is declared
/// via [`AttachDevice::requirements`] and flows into
/// `create_guest_memory`'s `use_vhost_user` argument automatically.
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
pub struct VhostUserDevice {
    device: devices::virtio::VhostUserDevice,
    shm_size: Option<usize>,
    backend_shm_size: Option<usize>,
    attach: AttachVhostUser,
}

/// Attaches the display backend (if any) and registers the vhost-user device.
/// Built where the backend's concrete type is known.
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
type AttachVhostUser = Box<
    dyn FnOnce(
            &mut AttachContext<'_, '_>,
            devices::virtio::VhostUserDevice,
        ) -> Result<(), ConfigurationError>
        + Send,
>;

#[cfg(all(feature = "vhost-user", target_os = "linux"))]
fn register_vhost_user<F: DisplayBackend + 'static>(
    ctx: &mut AttachContext<'_, '_>,
    device: devices::virtio::VhostUserDevice<F>,
) -> Result<(), ConfigurationError> {
    let inner = Arc::new(Mutex::new(device));
    ctx.subscribe_events(inner.clone())?;
    ctx.register(inner)
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(send, cfg = "all(feature = \"vhost-user\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(feature = "vhost-user", target_os = "linux"))
)]
impl VhostUserDevice {
    /// Create a new vhost-user device.
    ///
    /// # Arguments
    ///
    /// - `device_type`: virtio device type ID (e.g. 4 for RNG, 32 for Sound).
    /// - `socket_path`: path to the vhost-user Unix domain socket.
    /// - `name`: human-readable name for logging. If empty, defaults to
    ///   `"vhost-user-{device_type}"`.
    /// - `num_queues`: number of queues (0 = query backend via MQ protocol).
    /// - `queue_sizes`: size for each queue (empty slice = use default of 256).
    pub fn new(
        device_type: u32,
        socket_path: &Path,
        name: &str,
        num_queues: u16,
        queue_sizes: &[u16],
    ) -> Result<Self, ConfigurationError> {
        let name = if name.is_empty() {
            format!("vhost-user-{device_type}")
        } else {
            name.to_string()
        };
        let device = devices::virtio::VhostUserDevice::new(
            socket_path,
            device_type,
            name,
            num_queues,
            queue_sizes,
        )
        .map_err(|e| ConfigurationError::Internal(format!("vhost-user: {e}").into()))?;

        let backend_shm_size = if device_type == devices::virtio::vhost_user::VIRTIO_ID_GPU {
            device.query_shmem_size()
        } else {
            None
        };

        Ok(Self {
            device,
            shm_size: None,
            backend_shm_size,
            attach: Box::new(register_vhost_user),
        })
    }

    /// The vhost-user GPU takes ownership of the display backend and drops
    /// any previous backend. It creates the context on the thread that will
    /// drive it.
    pub fn set_display_backend(&mut self, backend: impl DisplayBackend + 'static) {
        self.attach = Box::new(move |ctx, device| {
            checked_max_displays(&backend)?;
            register_vhost_user(ctx, device.with_display_backend(backend))
        });
    }

    pub fn set_shm_size(&mut self, _shmid: u8, size: usize) {
        self.shm_size = Some(size);
    }
}

#[cfg(all(feature = "vhost-user", target_os = "linux"))]
impl sealed::Device for VhostUserDevice {}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "all(feature = \"vhost-user\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(feature = "vhost-user", target_os = "linux"))
)]
impl<'vmm> AttachDevice<'vmm> for VhostUserDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        let gpu_shm = if self.device.device_type() == devices::virtio::vhost_user::VIRTIO_ID_GPU {
            self.shm_size.or(self.backend_shm_size)
        } else {
            None
        };

        DeviceRequirements {
            process_shareable_memory: true,
            #[cfg(any(feature = "gpu", feature = "vhost-user"))]
            gpu_shm,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        mut self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        let wants_gpu_shm = self.device.device_type() == devices::virtio::vhost_user::VIRTIO_ID_GPU
            && self.shm_size.or(self.backend_shm_size).is_some();

        #[cfg(any(feature = "gpu", feature = "vhost-user"))]
        if wants_gpu_shm && let Some(region) = ctx.resolved_gpu_shm_region() {
            self.device.set_shm_region(region.into());
        }

        (self.attach)(ctx, self.device)
    }
}

#[cfg(all(unix, feature = "input"))]
type AttachInput =
    Box<dyn FnOnce(&mut AttachContext<'_, '_>) -> Result<(), ConfigurationError> + Send>;

/// A virtio input device forwarding host input events to the guest.
#[cfg(all(unix, feature = "input"))]
pub struct InputDevice {
    attach: AttachInput,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(send, cfg = "all(feature = \"input\", unix)")
)]
#[cfg_attr(not(feature = "ffi"), cfg(all(unix, feature = "input")))]
impl InputDevice {
    /// Takes ownership of the input backend.
    pub fn new(backend: impl InputBackend + 'static) -> Self {
        Self {
            attach: Box::new(move |ctx| {
                use devices::virtio::input::Input;
                let device = Input::new(backend).map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot create the input device: {e:?}").into(),
                    )
                })?;
                ctx.register(Arc::new(Mutex::new(device)))
            }),
        }
    }

    /// Duplicates a Linux evdev descriptor and sets it to nonblocking mode.
    #[cfg(target_os = "linux")]
    pub fn new_from_fd(input_fd: BorrowedFd<'_>) -> Result<Self, ConfigurationError> {
        use devices::virtio::input::passthrough::PassthroughInputBackend;

        let backend = PassthroughInputBackend::new(input_fd)
            .map_err(os_error("set up the evdev input backend"))?;
        Ok(Self::new(backend))
    }
}

#[cfg(all(feature = "input", unix))]
impl sealed::Device for InputDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "all(feature = \"input\", unix)"))]
#[cfg_attr(not(feature = "ffi"), cfg(all(unix, feature = "input")))]
impl<'vmm> AttachDevice<'vmm> for InputDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        (self.attach)(ctx)
    }
}

/// Walk parent directory components in a virtual entry tree, returning the
/// children vec of the deepest parent.
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
fn resolve_parent_dirs<'vmm, 'b>(
    entries: &'b mut Vec<VirtualDirEntry<'vmm>>,
    parents: &[&[u8]],
) -> Result<&'b mut Vec<VirtualDirEntry<'vmm>>, ConfigurationError> {
    let mut current = entries;
    for &component in parents {
        if component.is_empty() {
            return Err(ConfigurationError::invalid_arg(
                "path",
                "an overlay path has an empty component",
            ));
        }
        let dir = current
            .iter_mut()
            .find(|e| e.name.as_c_str().to_bytes() == component)
            .ok_or_else(|| {
                ConfigurationError::invalid_arg(
                    "path",
                    format!("overlay directory {component:?} has not been added"),
                )
            })?;
        match &mut dir.entry.content {
            VirtualEntryContent::Dir { children } => current = children,
            _ => {
                return Err(ConfigurationError::invalid_arg(
                    "path",
                    format!("overlay entry {component:?} is not a directory"),
                ));
            }
        }
    }
    Ok(current)
}

#[cfg(all(unix, not(feature = "tee")))]
#[derive(Default)]
pub(crate) struct ManagedBindings {
    pub(crate) generation: Option<GenerationBinding>,
    pub(crate) balloons: Vec<BalloonBinding>,
}

/// Balloon with dirty accounting and native host reclaim.
#[cfg(all(unix, not(feature = "tee")))]
pub struct ManagedBalloonDevice {
    inner: Arc<Mutex<devices::virtio::native_balloon::Balloon>>,
}
#[cfg(all(unix, not(feature = "tee")))]
impl ManagedBalloonDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let balloon = devices::virtio::native_balloon::Balloon::new()
            .map_err(|e| ConfigurationError::Internal(format!("balloon: {e:?}").into()))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(balloon)),
        })
    }
}
#[cfg(all(unix, not(feature = "tee")))]
impl sealed::Device for ManagedBalloonDevice {}
#[cfg(all(unix, not(feature = "tee")))]
impl<'a> AttachDevice<'a> for ManagedBalloonDevice {
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            managed_only: true,
            ..Default::default()
        }
    }
    fn attach(self: Box<Self>, ctx: &mut AttachContext<'_, 'a>) -> Result<(), ConfigurationError> {
        #[cfg(target_os = "macos")]
        {
            let failure_event = ctx.vmm.exit_evt.try_clone().map_err(|error| {
                ConfigurationError::Internal(format!("balloon exit event: {error}").into())
            })?;
            let mut balloon = self
                .inner
                .lock()
                .map_err(|_| ConfigurationError::Internal("balloon lock poisoned".into()))?;
            balloon.set_failure_signal(failure_event, ctx.exit_code().clone());
        }
        ctx.subscribe_events(self.inner.clone())?;

        ctx.register_named("balloon".into(), self.inner.clone())?;
        ctx.retain_balloon_binding(BalloonBinding::new(self.inner))
    }
}
/// The config-only generation device. It has no backend worker or host DMA path.
#[cfg(all(unix, not(feature = "tee")))]
pub struct GenerationDevice {
    inner: Arc<Mutex<devices::virtio::generation::Generation>>,
}

#[cfg(all(unix, not(feature = "tee")))]
impl GenerationDevice {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(devices::virtio::generation::Generation::new())),
        }
    }
}

#[cfg(all(unix, not(feature = "tee")))]
impl Default for GenerationDevice {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(unix, not(feature = "tee")))]
impl sealed::Device for GenerationDevice {}
#[cfg(all(unix, not(feature = "tee")))]
impl<'a> AttachDevice<'a> for GenerationDevice {
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            managed_only: true,
            ..Default::default()
        }
    }
    fn attach(self: Box<Self>, ctx: &mut AttachContext<'_, 'a>) -> Result<(), ConfigurationError> {
        use devices::virtio::generation::{DEVICE_ID, DEVICE_TYPE};
        if ctx
            .vmm
            .bindings
            .as_ref()
            .is_none_or(|b| b.generation.is_some())
            || ctx
                .vmm
                .mmio_device_manager
                .quiescence
                .has_attachment_conflict(DEVICE_TYPE, DEVICE_ID)
        {
            return Err(ConfigurationError::invalid_arg(
                "generation",
                "requires a unique managed attachment",
            ));
        }
        let binding = GenerationBinding::new(self.inner.clone());
        ctx.register_named(DEVICE_ID.into(), self.inner)?;
        ctx.retain_generation_binding(binding)
    }
}

#[cfg(all(unix, not(feature = "tee")))]
#[derive(Clone)]
pub(crate) struct BalloonBinding {
    balloon: Arc<Mutex<devices::virtio::native_balloon::Balloon>>,
}

#[cfg(all(unix, not(feature = "tee")))]
impl BalloonBinding {
    pub(crate) fn new(balloon: Arc<Mutex<devices::virtio::native_balloon::Balloon>>) -> Self {
        Self { balloon }
    }

    pub(crate) fn finalize(
        &self,
        policy: devices::virtio::native_balloon::BalloonMemoryPolicy,
        observer: devices::virtio::native_balloon::ReclaimObserver,
        domain: &arch::guest_memory::MemoryDomain,
        #[cfg(target_os = "macos")] state: Arc<hvf::reclaim::ReclaimState>,
        #[cfg(target_os = "macos")] remapper: Option<Arc<hvf::remap::HostMemoryRemapper>>,
    ) -> Result<(), String> {
        let mut balloon = self
            .balloon
            .lock()
            .map_err(|_| "balloon lock poisoned".to_string())?;
        balloon
            .set_reclaim_observer(observer)
            .map_err(|error| format!("balloon reclaim observation: {error:?}"))?;
        #[cfg(target_os = "macos")]
        balloon.set_reclaim_state(state);
        balloon
            .finalize_memory_policy(policy)
            .map_err(|error| format!("balloon memory policy: {error:?}"))?;
        #[cfg(target_os = "macos")]
        balloon.set_host_memory_remapper(remapper);
        balloon.bind_reclaim_domain(domain);
        Ok(())
    }

    #[cfg(feature = "native-device-probe")]
    pub(crate) fn report_parked(
        &self,
        key: polly::event_manager::BarrierKey,
        cpu_count: usize,
    ) -> Result<(), String> {
        self.balloon
            .try_lock()
            .map_err(|_| "report witness balloon lock unavailable")?
            .pressure_report_parked(key, cpu_count)
    }
}

#[cfg(unix)]
#[derive(Clone)]
pub(crate) struct GenerationBinding {
    inner: Arc<Mutex<devices::virtio::generation::Generation>>,
}

#[cfg(unix)]
impl GenerationBinding {
    #[cfg(not(feature = "tee"))]
    pub(crate) fn bind(&self, vmm: &Vmm) -> Result<(), String> {
        use devices::virtio::generation::{DEVICE_ID, DEVICE_TYPE};
        let interrupt = vmm
            .mmio_device_manager
            .quiescence
            .interrupt_binding(DEVICE_TYPE, DEVICE_ID)
            .map_err(|error| error.to_string())?;
        self.with(|device| {
            device
                .bind_interrupt(interrupt)
                .map_err(|error| format!("{error:?}"))
        })
    }

    #[cfg(not(feature = "tee"))]
    pub(crate) fn new(inner: Arc<Mutex<devices::virtio::generation::Generation>>) -> Self {
        Self { inner }
    }

    #[cfg(any(test, not(any(feature = "tee", feature = "aws-nitro"))))]
    pub(crate) fn matches(&self, resource: &Arc<Mutex<dyn VirtioDevice>>) -> bool {
        Arc::as_ptr(&self.inner) as *const () == Arc::as_ptr(resource) as *const ()
    }

    pub(crate) fn fail(&self, cause: devices::virtio::generation::GenerationFailure) {
        let mut device = match self.inner.lock() {
            Ok(device) => device,
            Err(poisoned) => poisoned.into_inner(),
        };
        device.fail_attempt(cause);
    }

    pub(crate) fn with<T>(
        &self,
        action: impl FnOnce(&mut devices::virtio::generation::Generation) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut device = self
            .inner
            .try_lock()
            .map_err(|_| "generation device lock unavailable")?;
        action(&mut device)
    }
}

#[cfg(test)]
mod tests {
    use crate::api::device_builders::*;

    #[cfg(all(unix, not(feature = "tee")))]
    #[test]
    fn balloon_automatically_requests_reporting_qualification() {
        use devices::virtio::native_balloon::BalloonMemoryPolicy;
        let balloon = ManagedBalloonDevice::new().unwrap();
        let requirements = balloon.requirements();
        assert!(requirements.managed_only);
        assert!(!requirements.untracked_only);
        #[cfg(target_os = "macos")]
        assert!(!requirements.replaces_guest_ram);
        let mut device = balloon.inner.lock().unwrap();
        device
            .finalize_memory_policy(BalloonMemoryPolicy::Untracked)
            .unwrap();
        assert_eq!(
            device.avail_features() & (1 << 5) != 0,
            cfg!(target_os = "linux")
        );
    }

    #[cfg(all(unix, not(feature = "tee")))]
    #[test]
    fn late_balloon_binding_preserves_saved_offer_and_rejects_second_policy() {
        use arch::guest_memory::{BackingKind, MemoryDomain};
        use devices::virtio::native_balloon::{
            Balloon, BalloonMemoryPolicy, ReclaimBacking, ReclaimObserver, ReclaimReason,
        };
        use vm_memory::{GuestAddress, GuestMemoryMmap};
        let base = Balloon::new().unwrap().avail_features() & !(1 << 5);
        for offer in [base, base | (1 << 5)] {
            let balloon = Arc::new(Mutex::new(Balloon::new_restore_binding(offer).unwrap()));
            let binding = BalloonBinding::new(balloon.clone());
            let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
            let (domain, authority, mut control) =
                MemoryDomain::construct(memory, 4096, BackingKind::RestoredPrivate).unwrap();
            let epoch = authority.issue_epoch(1).unwrap();
            control.finish_tracked(authority, epoch).unwrap();
            #[cfg(target_os = "macos")]
            let state = Arc::new(hvf::reclaim::ReclaimState::new());
            let observer = ReclaimObserver::for_domain(
                &domain,
                #[cfg(target_os = "macos")]
                state.clone(),
            );
            let finalize = |policy| {
                binding.finalize(
                    policy,
                    observer.clone(),
                    &domain,
                    #[cfg(target_os = "macos")]
                    state.clone(),
                    #[cfg(target_os = "macos")]
                    None,
                )
            };
            finalize(BalloonMemoryPolicy::RestoredPrivate).unwrap();
            let status = observer.status();
            assert_eq!(status.backing, ReclaimBacking::RestoredPrivate);
            #[cfg(target_os = "linux")]
            {
                assert_eq!(status.reason, ReclaimReason::None);
                assert!(status.requested && status.effective);
            }
            #[cfg(target_os = "macos")]
            {
                assert_eq!(status.reason, ReclaimReason::RestoredPrivateMapping);
                assert!(!status.requested && !status.effective);
            }
            assert_eq!(balloon.lock().unwrap().avail_features(), offer);
            assert!(finalize(BalloonMemoryPolicy::Untracked).is_err());
            assert_eq!(observer.status(), status);
            assert_eq!(balloon.lock().unwrap().avail_features(), offer);
        }
    }

    #[test]
    fn rosetta_config_validates_all_owned_fields() {
        let valid = || {
            RosettaFsConfig::new(
                RosettaProfile::CapturedCompatibilityV1,
                PathBuf::from("/synthetic/root"),
                &[0; 32],
                0,
                &[0; 1024],
            )
        };
        assert!(valid().is_ok());
        assert!(matches!(
            RosettaFsConfig::new(
                RosettaProfile::CapturedCompatibilityV1,
                PathBuf::from("relative"),
                &[0; 32],
                0,
                &[0; 1024],
            ),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(matches!(
            RosettaFsConfig::new(
                RosettaProfile::CapturedCompatibilityV1,
                PathBuf::from("/synthetic/root"),
                &[0; 31],
                0,
                &[0; 1024],
            ),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(matches!(
            RosettaFsConfig::new(
                RosettaProfile::CapturedCompatibilityV1,
                PathBuf::from("/synthetic/root"),
                &[0; 32],
                -1,
                &[0; 1024],
            ),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(matches!(
            RosettaFsConfig::new(
                RosettaProfile::CapturedCompatibilityV1,
                PathBuf::from("/synthetic/root"),
                &[0; 32],
                0,
                &[0; 1023],
            ),
            Err(ConfigurationError::InvalidArg(_))
        ));
    }

    #[test]
    fn rosetta_config_debug_redacts_source_and_payload_fields() {
        let config = RosettaFsConfig::new(
            RosettaProfile::CapturedCompatibilityV1,
            PathBuf::from("/private/source-marker"),
            &[0x42; 32],
            7,
            &[0x5a; 1024],
        )
        .unwrap();

        let debug = format!("{config:?}");
        assert!(debug.contains("host_root: \"<redacted>\""));
        assert!(!debug.contains("source-marker"));
        assert!(!debug.contains("66, 66"));
        assert!(!debug.contains("90, 90"));
    }

    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    #[test]
    fn device_manager_rejects_duplicate_filesystem_tags_before_attachment() {
        let mut manager = MmioDeviceManager::new();
        manager.add(FsDevice::new_null("same").unwrap());
        manager.add(FsDevice::new_null("same").unwrap());
        assert!(matches!(
            validate_unique_fs_tags(&manager.devices),
            Err(ConfigurationError::InvalidArg(_))
        ));
    }

    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    #[test]
    fn fs_device_rejects_oversized_tag_without_panicking() {
        assert!(FsDevice::new(&"x".repeat(81), Path::new(".")).is_err());
    }

    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    #[test]
    fn overlay_preserves_non_utf8_names_and_rejects_invalid_paths_atomically() {
        let mut overlay = FsOverlay::new();
        overlay.add_dir(b"/etc-\xff", 0o755).unwrap();
        for path in [
            b"etc-\xff/bad\0name".as_slice(),
            b"etc-\xff//file",
            b"etc-\xff/",
        ] {
            assert!(overlay.add_file(path, b"", 0o644, false).is_err());
        }
        overlay
            .add_file(b"etc-\xff/\xfe", b"contents", 0o644, false)
            .unwrap();
        let entries = overlay.into_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_bytes(), b"etc-\xff");
        let VirtualEntryContent::Dir { children } = &entries[0].entry.content else {
            panic!()
        };
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name.as_bytes(), b"\xfe");
    }

    #[cfg(unix)]
    #[test]
    fn native_mux_owns_control_stream_and_rejects_mixed_transport_settings() {
        use devices::virtio::lifecycle::VirtioStateProvider;
        use std::io::Read;
        use std::os::fd::AsFd;
        use std::os::unix::net::{UnixDatagram, UnixStream};

        let (control, mut peer) = UnixStream::pair().unwrap();
        let mut builder = VsockDevice::new(3, TsiFlags::empty()).unwrap();
        builder.add_unix_mux_protected_fd(peer.as_fd()).unwrap();
        builder.set_unix_mux_fd(control.into());
        let native = builder.into_native().unwrap();
        assert_eq!(native.cid(), 3);
        native.preflight().unwrap();
        drop(native);
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);

        let (dgram, _) = UnixDatagram::pair().unwrap();
        let mut builder = VsockDevice::new(3, TsiFlags::empty()).unwrap();
        builder.set_unix_mux_fd(dgram.into());
        assert!(builder.into_native().is_err());
        for mut builder in [
            VsockDevice::new(3, TsiFlags::HIJACK_INET).unwrap(),
            VsockDevice::new(3, TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR).unwrap(),
            {
                let mut b = VsockDevice::new(3, TsiFlags::empty()).unwrap();
                b.set_proxy_limit(5);
                b
            },
            {
                let mut b = VsockDevice::new(3, TsiFlags::empty()).unwrap();
                b.set_send_queue_budget(4096);
                b
            },
            {
                let mut b = VsockDevice::new(3, TsiFlags::empty()).unwrap();
                b.add_port_forward(22, 2222);
                b
            },
        ] {
            let (control, _peer) = UnixStream::pair().unwrap();
            builder.set_unix_mux_fd(control.into());
            assert!(matches!(
                builder.into_native(),
                Err(ConfigurationError::Conflicting(_))
            ));
        }
    }

    #[test]
    fn test_vsock_accepts_inet_and_disabled_tsi() {
        for flags in [
            TsiFlags::empty(),
            TsiFlags::HIJACK_INET,
            TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
            TsiFlags::HIJACK_INET | TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
        ] {
            assert!(VsockDevice::new(3, flags).is_ok(), "flags={flags:?}");
        }
    }

    #[test]
    fn test_vsock_unix_hijacking_host_support() {
        for flags in [
            TsiFlags::HIJACK_UNIX,
            TsiFlags::HIJACK_UNIX | TsiFlags::HIJACK_INET,
            TsiFlags::HIJACK_UNIX | TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
            TsiFlags::all(),
        ] {
            let result = VsockDevice::new(3, flags);
            if cfg!(target_os = "macos") {
                assert!(matches!(result, Err(ConfigurationError::InvalidArg(_))));
            } else {
                assert!(result.is_ok(), "flags={flags:?}");
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_balloon_replaces_guest_ram_only_in_the_replace_mode() {
        let mut balloon = BalloonDevice::new().unwrap();
        assert!(!balloon.requirements().replaces_guest_ram);

        balloon.set_free_page_reporting_mode(FreePageReportingMode::Replace);
        assert!(balloon.requirements().replaces_guest_ram);

        balloon.set_free_page_reporting_mode(FreePageReportingMode::Default);
        assert!(!balloon.requirements().replaces_guest_ram);
    }

    #[cfg(unix)]
    #[test]
    fn test_console_add_default_console_is_atomic_on_error() {
        use std::io::pipe;
        use std::os::fd::AsFd;

        let (stdin_r, _stdin_w) = pipe().unwrap();
        let (_stdout_r, stdout_w) = pipe().unwrap();

        let mut builder = ConsoleDevice::builder();
        let bad_stderr = unsafe { BorrowedFd::borrow_raw(i32::MAX) };
        let res = builder.add_default_console(
            Some(stdin_r.as_fd()),
            Some(stdout_w.as_fd()),
            Some(bad_stderr),
        );
        assert!(res.is_err());
        assert!(builder.ports.is_empty());
        assert!(builder.tty_fds.is_empty());

        let (_stderr_r, stderr_w) = pipe().unwrap();
        builder
            .add_default_console(
                Some(stdin_r.as_fd()),
                Some(stdout_w.as_fd()),
                Some(stderr_w.as_fd()),
            )
            .unwrap();
        let console = builder.build().unwrap();
        assert_eq!(console.ports.len(), 4);
    }
}

#[cfg(all(
    test,
    feature = "gpu",
    target_os = "linux",
    not(any(feature = "tee", feature = "aws-nitro"))
))]
mod gpu_cross_domain_tests {
    use std::path::Path;
    use std::sync::Arc;

    use super::{FsDevice, GpuCapset, GpuDevice};
    use crate::api::error::ConfigurationError;

    #[test]
    fn share_cross_domain_fds_validates_capset_and_fs() {
        let mut gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
        let mut fs = FsDevice::new("/dev/root", Path::new("/")).unwrap();
        assert!(matches!(
            gpu.share_cross_domain_fds(&mut fs),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(gpu.export_table.is_none());

        let mut gpu = GpuDevice::new(GpuCapset::CROSS_DOMAIN).unwrap();
        let mut null_fs = FsDevice::new_null("null").unwrap();
        assert!(matches!(
            gpu.share_cross_domain_fds(&mut null_fs),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(gpu.export_table.is_none());

        let mut fs1 = FsDevice::new("fs1", Path::new("/")).unwrap();
        let mut fs2 = FsDevice::new("fs2", Path::new("/")).unwrap();
        gpu.share_cross_domain_fds(&mut fs1).unwrap();
        let first_table = gpu.export_table.as_ref().unwrap().clone();
        gpu.share_cross_domain_fds(&mut fs2).unwrap();
        assert!(Arc::ptr_eq(
            &first_table,
            gpu.export_table.as_ref().unwrap()
        ));
    }
}
#[cfg(all(test, feature = "net", unix))]
mod net_flags_tests {
    use super::{NetDevice, NetFlags};
    use crate::api::error::ConfigurationError;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::path::Path;

    const MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xee];

    #[test]
    fn dropping_inactive_devices_closes_their_sockets() {
        use std::io::{ErrorKind, Read};

        let (fd, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let device =
            NetDevice::new_unixstream_fd("stream", fd.into(), MAC, 0, NetFlags::empty()).unwrap();
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        drop(device);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);

        let (fd, peer) = UnixDatagram::pair().unwrap();
        let device =
            NetDevice::new_unixgram_fd("gram", fd.into(), MAC, 0, NetFlags::empty()).unwrap();
        peer.send(b"x").unwrap();
        drop(device);
        assert!(peer.send(b"x").is_err());
    }

    #[test]
    fn unixstream_rejects_vnet_hdr() {
        let (fd, _peer) = UnixStream::pair().unwrap();
        let res =
            NetDevice::new_unixstream_fd("net0", OwnedFd::from(fd), MAC, 0, NetFlags::VNET_HDR);
        assert!(matches!(res, Err(ConfigurationError::InvalidArg(_))));
        let res = NetDevice::new_unixstream_path(
            "net0",
            Path::new("/nonexistent"),
            MAC,
            0,
            NetFlags::VNET_HDR,
        );
        assert!(matches!(res, Err(ConfigurationError::InvalidArg(_))));
    }

    #[test]
    fn unixgram_path_rejects_vnet_hdr_with_vfkit() {
        let res = NetDevice::new_unixgram_path(
            "net0",
            Path::new("/nonexistent"),
            MAC,
            0,
            NetFlags::VNET_HDR | NetFlags::VFKIT,
        );
        assert!(matches!(res, Err(ConfigurationError::InvalidArg(_))));
    }

    #[test]
    fn unixgram_fd_accepts_vnet_hdr() {
        let (fd, _peer) = UnixDatagram::pair().unwrap();
        let res = NetDevice::new_unixgram_fd("net0", OwnedFd::from(fd), MAC, 0, NetFlags::VNET_HDR);
        assert!(res.is_ok());
    }
}

#[cfg(all(test, feature = "gpu", unix))]
mod gpu_tests {
    use super::{GpuCapset, GpuDevice};
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn render_server_fd_replacement_closes_previous_fd() {
        let (fd1, mut peer1) = UnixStream::pair().unwrap();
        let (fd2, mut peer2) = UnixStream::pair().unwrap();

        let mut gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
        gpu.set_render_server_fd(Some(OwnedFd::from(fd1)));
        gpu.set_render_server_fd(Some(OwnedFd::from(fd2)));

        let mut buf = [0u8; 1];
        assert_eq!(peer1.read(&mut buf).unwrap(), 0);

        gpu.set_render_server_fd(None);
        assert_eq!(peer2.read(&mut buf).unwrap(), 0);
    }
}
