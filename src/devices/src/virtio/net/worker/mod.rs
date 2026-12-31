#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::{EndpointMode, NetWorker, ParkedNetWorker, WorkerAdmission};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::NetWorker;
