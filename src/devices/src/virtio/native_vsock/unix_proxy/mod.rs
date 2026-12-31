use std::collections::VecDeque;
use std::num::Wrapping;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::virtio::native_vsock::defs;
use crate::virtio::native_vsock::defs::uapi;
use crate::virtio::native_vsock::muxer::{MuxerRx, push_packet};
use crate::virtio::native_vsock::muxer_rxq::{MuxerRxQ, RxDrainStop};
use crate::virtio::native_vsock::packet::PacketQueue as VirtQueue;
use crate::virtio::native_vsock::packet::{RxPacket, TxPacket};

use std::os::fd::OwnedFd;
use std::os::unix::io::{AsRawFd, RawFd};

use crate::virtio::native_vsock::proxy::{
    DeferredCredit, Proxy, ProxyError, ProxyStatus, ProxyUpdate, RecvPkt,
};

use crate::virtio::RuntimeGuestMemory;
use utils::epoll::EventSet;

mod unix;
use unix as sys;

// Fields are marked pub(crate) so the OS submodules can access them
pub(crate) struct UnixProxy {
    pub(crate) id: u64,
    pub(crate) cid: u64,
    pub(crate) fd: OwnedFd,
    pub status: ProxyStatus,
    pub(crate) mem: RuntimeGuestMemory,
    pub(crate) queue: Arc<Mutex<VirtQueue>>,
    pub(crate) rxq: Arc<Mutex<MuxerRxQ>>,
    pub(crate) path: PathBuf,
    pub(crate) peer_port: u32,
    pub(crate) local_port: u32,
    pub(crate) control_port: u32,
    pub(crate) peer_fwd_cnt: Wrapping<u32>,
    pub(crate) peer_buf_alloc: u32,
    pub(crate) tx_cnt: Wrapping<u32>,
    pub(crate) last_tx_cnt_sent: Wrapping<u32>,
    pub(crate) push_cnt: Wrapping<u32>,
    pub(crate) rx_cnt: Wrapping<u32>,
    pub(crate) deferred_credit: DeferredCredit,
    pub(crate) mux_transport: bool,
    pub(crate) connect_response: Option<(Vec<u8>, usize)>,
    pub(crate) pending_tx: VecDeque<Vec<u8>>,
    pub(crate) pending_tx_offset: usize,
    pub(crate) pending_tx_bytes: usize,
}

impl UnixProxy {
    pub(crate) fn connect(&mut self) -> ProxyUpdate {
        sys::do_connect(self)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        cid: u64,
        local_port: u32,
        control_port: u32,
        mem: RuntimeGuestMemory,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
        path: PathBuf,
    ) -> Result<Self, ProxyError> {
        let fd = sys::create_socket(id)?;
        Ok(UnixProxy {
            id,
            cid,
            fd,
            status: ProxyStatus::Idle,
            mem,
            queue,
            rxq,
            path,
            peer_port: 0,
            local_port,
            control_port,
            peer_fwd_cnt: Wrapping(0),
            peer_buf_alloc: 0,
            tx_cnt: Wrapping(0),
            last_tx_cnt_sent: Wrapping(0),
            push_cnt: Wrapping(0),
            rx_cnt: Wrapping(0),
            deferred_credit: DeferredCredit::default(),
            mux_transport: false,
            connect_response: None,
            pending_tx: VecDeque::new(),
            pending_tx_offset: 0,
            pending_tx_bytes: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_reverse(
        id: u64,
        cid: u64,
        local_port: u32,
        peer_port: u32,
        fd: OwnedFd,
        mem: RuntimeGuestMemory,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
    ) -> Self {
        debug!("new_reverse: id={id} local_port={local_port} peer_port={peer_port}");
        UnixProxy {
            id,
            cid,
            local_port,
            peer_port,
            control_port: 0,
            fd,
            status: ProxyStatus::ReverseInit,
            mem,
            queue,
            rxq,
            rx_cnt: Wrapping(0),
            tx_cnt: Wrapping(0),
            last_tx_cnt_sent: Wrapping(0),
            peer_buf_alloc: 0,
            peer_fwd_cnt: Wrapping(0),
            push_cnt: Wrapping(0),
            deferred_credit: DeferredCredit::default(),
            path: Default::default(),
            mux_transport: false,
            connect_response: None,
            pending_tx: VecDeque::new(),
            pending_tx_offset: 0,
            pending_tx_bytes: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_mux_reverse(
        id: u64,
        cid: u64,
        local_port: u32,
        peer_port: u32,
        fd: OwnedFd,
        mem: RuntimeGuestMemory,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
    ) -> Self {
        let mut proxy = Self::new_reverse(id, cid, local_port, peer_port, fd, mem, queue, rxq);
        proxy.mux_transport = true;
        proxy
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_waiting_on_host(
        id: u64,
        cid: u64,
        local_port: u32,
        peer_port: u32,
        fd: OwnedFd,
        mem: RuntimeGuestMemory,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
    ) -> Self {
        let mut proxy = Self::new_mux_reverse(id, cid, local_port, peer_port, fd, mem, queue, rxq);
        proxy.status = ProxyStatus::WaitingOnHost;
        proxy
    }

    pub(crate) fn push_reset(&self) {
        debug!(
            "push_reset: id: {}, peer_port: {}, local_port: {}",
            self.id, self.peer_port, self.local_port
        );

        let rx = MuxerRx::Reset {
            local_port: self.local_port,
            peer_port: self.peer_port,
        };

        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
    }

    pub(crate) fn peer_avail_credit(&self) -> usize {
        (Wrapping(self.peer_buf_alloc) - (self.rx_cnt - self.peer_fwd_cnt)).0 as usize
    }

    pub fn recv_pkt(&mut self) -> (bool, bool) {
        let mut queue = self.queue.lock().unwrap();
        let drained = self
            .rxq
            .lock()
            .unwrap()
            .drain(self.cid, &mut queue, &self.mem);
        let mut have_used = drained.used_queue;
        if drained.stop != RxDrainStop::Empty {
            return (have_used, false);
        }
        let mut wait_credit = false;

        while let Some(head) = queue.pop(&self.mem) {
            let (len, _packet) = match RxPacket::from_rx_virtq_head(&head, &mut queue.snapshot) {
                Ok(mut pkt) => {
                    let len = match sys::recv_to_pkt(self, &mut pkt) {
                        RecvPkt::WaitForCredit => {
                            wait_credit = true;
                            0
                        }
                        RecvPkt::Read(cnt) => {
                            self.rx_cnt += Wrapping(cnt as u32);
                            self.init_data_pkt(&mut pkt);
                            pkt.set_len(cnt as u32);
                            crate::virtio::native_vsock::packet::VSOCK_PKT_HDR_SIZE + cnt
                        }
                        RecvPkt::Close => {
                            {
                                self.status = if self.mux_transport {
                                    ProxyStatus::PeerHalfClosed
                                } else {
                                    ProxyStatus::Closed
                                };
                            }
                            0
                        }
                        RecvPkt::Error => 0,
                    };
                    (len, pkt)
                }
                Err(e) => {
                    debug!("recv_pkt: RX queue error: {e:?}");
                    queue.record_processing_failure();
                    have_used |= queue.add_used(&self.mem, head.index, 0).is_ok();
                    break;
                }
            };

            if len == 0 {
                if let Err(error) = queue.undo_pop(head.index) {
                    log::error!("failed to return unconsumed proxy head: {error}");
                }
                break;
            } else {
                self.push_cnt += Wrapping(len as u32);
                debug!(
                    "recv_pkt: pushing packet with {} bytes, push_cnt={}",
                    len, self.push_cnt
                );
                if let Err(e) = queue.add_used(&self.mem, head.index, len as u32) {
                    error!("failed to add used elements to the queue: {e:?}");
                    break;
                }
                have_used = true;
            }
        }

        debug!("recv_pkt: have_used={have_used}");
        (have_used, wait_credit)
    }

    pub(crate) fn init_data_pkt(&self, pkt: &mut RxPacket) {
        debug!(
            "init_data_pkt: id={}, local_port={}, peer_port={}",
            self.id, self.local_port, self.peer_port
        );

        pkt.set_op(uapi::VSOCK_OP_RW)
            .set_src_cid(uapi::VSOCK_HOST_CID)
            .set_dst_cid(self.cid)
            .set_src_port(self.local_port)
            .set_dst_port(self.peer_port)
            .set_type(uapi::VSOCK_TYPE_STREAM)
            .set_buf_alloc(defs::CONN_TX_BUF_SIZE as u32)
            .set_fwd_cnt(self.tx_cnt.0);
    }

    pub(crate) fn push_shutdown(&self) {
        push_packet(
            self.cid,
            MuxerRx::Shutdown {
                local_port: self.local_port,
                peer_port: self.peer_port,
                flags: uapi::VSOCK_FLAGS_SHUTDOWN_SEND,
            },
            &self.rxq,
            &self.queue,
            &self.mem,
        );
    }
}

impl Proxy for UnixProxy {
    fn kind(&self) -> crate::virtio::native_vsock::proxy::ProxyKind {
        crate::virtio::native_vsock::proxy::ProxyKind::UnixStream
    }

    #[cfg(feature = "native-device-probe")]
    fn pending_credit_count(&self) -> usize {
        self.deferred_credit.pending_count()
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn status(&self) -> ProxyStatus {
        self.status
    }

    fn defer_credit(&mut self, credit: Box<MuxerRx>) -> Result<(), Box<MuxerRx>> {
        self.deferred_credit.push(credit, self.tx_cnt.0)
    }

    fn pop_deferred_credit(&mut self) -> Option<Box<MuxerRx>> {
        self.deferred_credit.pop(self.tx_cnt.0)
    }

    fn disable_deferred_credit(&mut self) {
        self.deferred_credit.disable();
    }

    fn deferred_credit_enabled(&self) -> bool {
        self.deferred_credit.is_enabled()
    }

    fn confirm_connect(&mut self, pkt: &TxPacket) -> Option<ProxyUpdate> {
        sys::confirm_connect(self, pkt)
    }

    fn sendmsg(&mut self, pkt: &TxPacket) -> ProxyUpdate {
        sys::sendmsg(self, pkt)
    }

    fn update_peer_credit(&mut self, pkt: &TxPacket) -> ProxyUpdate {
        sys::update_peer_credit(self, pkt)
    }

    fn push_op_request(&self) {
        sys::push_op_request(self)
    }

    fn process_op_response(&mut self, pkt: &TxPacket) -> ProxyUpdate {
        sys::process_op_response(self, pkt)
    }

    fn shutdown(&mut self, pkt: &TxPacket) {
        sys::do_shutdown(self, pkt)
    }

    fn release(&mut self) -> ProxyUpdate {
        sys::release(self)
    }

    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate {
        sys::process_event(self, evset)
    }

    fn admit_mux(&mut self) -> Option<ProxyUpdate> {
        sys::admit_mux(self)
    }

    fn fail_mux(&mut self) -> Option<ProxyUpdate> {
        sys::fail_mux(self)
    }

    fn is_mux(&self) -> bool {
        self.mux_transport
    }
}

impl AsRawFd for UnixProxy {
    fn as_raw_fd(&self) -> RawFd {
        sys::as_raw_fd(self)
    }
}

pub struct UnixAcceptorProxy {
    id: u64,
    fd: OwnedFd,
    peer_port: u32,
}

impl UnixAcceptorProxy {
    pub fn new(id: u64, path: &PathBuf, peer_port: u32) -> Result<Self, ProxyError> {
        sys::new_acceptor_proxy(id, path, peer_port)
    }
}

impl Proxy for UnixAcceptorProxy {
    fn kind(&self) -> crate::virtio::native_vsock::proxy::ProxyKind {
        crate::virtio::native_vsock::proxy::ProxyKind::UnixListener
    }

    fn id(&self) -> u64 {
        self.id
    }
    fn status(&self) -> ProxyStatus {
        ProxyStatus::WaitingOnAccept
    }
    fn sendmsg(&mut self, _: &TxPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn update_peer_credit(&mut self, _: &TxPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn process_op_response(&mut self, _: &TxPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn release(&mut self) -> ProxyUpdate {
        unreachable!()
    }
    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate {
        sys::process_acceptor_event(self, evset)
    }
}

impl AsRawFd for UnixAcceptorProxy {
    fn as_raw_fd(&self) -> RawFd {
        sys::as_raw_acceptor_fd(self)
    }
}
