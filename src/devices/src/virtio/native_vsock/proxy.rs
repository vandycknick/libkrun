use std::fmt;

use std::os::fd::OwnedFd;
use std::os::unix::io::{AsRawFd, RawFd};

use crate::virtio::native_vsock::muxer::MuxerRx;
use crate::virtio::native_vsock::packet::TxPacket;
use utils::epoll::EventSet;

#[derive(Debug)]
pub enum RecvPkt {
    Close,
    Error,
    Read(usize),
    WaitForCredit,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum ProxyError {
    CreatingSocket(std::io::Error),
    InvalidFamily,
    SettingReuseAddr(std::io::Error),
    SettingReusePort(std::io::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyKind {
    UnixStream,
    UnixListener,
}

#[derive(Eq, PartialEq, Clone, Copy, Debug)]
pub enum ProxyStatus {
    Idle,
    Connecting,
    Connected,
    Closed,
    WaitingCreditUpdate,
    ReverseInit,
    WaitingOnAccept,
    WaitingOnHost,
    SendingConnectResponse,
    PeerHalfClosed,
}

#[derive(Default)]
pub enum ProxyRemoval {
    #[default]
    Keep,
    Immediate,
    Deferred,
}

#[derive(Default)]
pub struct ProxyUpdate {
    pub signal_queue: bool,
    pub remove_proxy: ProxyRemoval,
    pub polling: Option<(u64, RawFd, EventSet)>,
    pub new_proxy: Option<(u32, OwnedFd)>,
    pub push_credit_req: Option<MuxerRx>,
}

pub struct DeferredCredit {
    request: Option<Box<MuxerRx>>,
    update: Option<Box<MuxerRx>>,
    enabled: bool,
}

impl Default for DeferredCredit {
    fn default() -> Self {
        Self {
            request: None,
            update: None,
            enabled: true,
        }
    }
}

impl DeferredCredit {
    pub fn push(&mut self, mut credit: Box<MuxerRx>, fwd_cnt: u32) -> Result<(), Box<MuxerRx>> {
        if !self.enabled {
            return Err(credit);
        }
        // Credit counters are free-running, so the current proxy counter
        // contains all information carried by an older same-kind packet.
        match credit.as_mut() {
            MuxerRx::CreditRequest {
                fwd_cnt: packet_fwd_cnt,
                ..
            } => {
                *packet_fwd_cnt = fwd_cnt;
                self.request = Some(credit);
            }
            MuxerRx::CreditUpdate {
                fwd_cnt: packet_fwd_cnt,
                ..
            } => {
                *packet_fwd_cnt = fwd_cnt;
                self.update = Some(credit);
            }
            _ => return Err(credit),
        }
        Ok(())
    }

    pub fn pop(&mut self, fwd_cnt: u32) -> Option<Box<MuxerRx>> {
        let mut credit = self.request.take().or_else(|| self.update.take())?;
        match credit.as_mut() {
            MuxerRx::CreditRequest {
                fwd_cnt: packet_fwd_cnt,
                ..
            }
            | MuxerRx::CreditUpdate {
                fwd_cnt: packet_fwd_cnt,
                ..
            } => *packet_fwd_cnt = fwd_cnt,
            _ => return None,
        }
        Some(credit)
    }

    pub fn disable(&mut self) {
        self.request = None;
        self.update = None;
        self.enabled = false;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[cfg(feature = "native-device-probe")]
    pub fn pending_count(&self) -> usize {
        usize::from(self.request.is_some()) + usize::from(self.update.is_some())
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

pub trait Proxy: Send + AsRawFd {
    fn kind(&self) -> ProxyKind;
    #[allow(dead_code)]
    fn id(&self) -> u64;
    #[allow(dead_code)]
    fn status(&self) -> ProxyStatus;
    fn confirm_connect(&mut self, _pkt: &TxPacket) -> Option<ProxyUpdate> {
        None
    }
    fn sendmsg(&mut self, pkt: &TxPacket) -> ProxyUpdate;
    fn update_peer_credit(&mut self, pkt: &TxPacket) -> ProxyUpdate;
    fn push_op_request(&self) {}
    fn process_op_response(&mut self, pkt: &TxPacket) -> ProxyUpdate;
    fn shutdown(&mut self, _pkt: &TxPacket) {}
    fn release(&mut self) -> ProxyUpdate;
    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate;
    fn admit_mux(&mut self) -> Option<ProxyUpdate> {
        None
    }
    fn fail_mux(&mut self) -> Option<ProxyUpdate> {
        None
    }
    fn is_mux(&self) -> bool {
        false
    }
    fn defer_credit(&mut self, credit: Box<MuxerRx>) -> Result<(), Box<MuxerRx>> {
        Err(credit)
    }
    fn pop_deferred_credit(&mut self) -> Option<Box<MuxerRx>> {
        None
    }
    fn disable_deferred_credit(&mut self) {}
    fn deferred_credit_enabled(&self) -> bool {
        false
    }
    #[cfg(feature = "native-device-probe")]
    fn pending_credit_count(&self) -> usize {
        0
    }
}
