use crate::bind::bind_error;
use crate::inert::{InertHandle, InertPort};
use crate::metrics::{TransportMetrics, TransportStats};
use crate::sys;
use lanforge_types::network::bind::BindError;
use lanforge_types::network::snapshot::TransportSnapshot;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;

/// `EtherType` for `PPPoE` Active Discovery packets.
pub const ETH_P_PPP_DISC: u16 = 0x8863;
/// `EtherType` for `PPPoE` Session packets.
pub const ETH_P_PPP_SES: u16 = 0x8864;
/// Protocol constant for `PPPoE` over PPPOX.
pub const PX_PROTO_OE: u32 = 0;

/// Linux `PPPoE` sockaddr structure for `AF_PPPOX`.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct PppoeAddr {
    pub sid: u16,
    pub remote: [u8; 6],
    pub dev: [u8; 16],
}

/// Linux PPPOX generic sockaddr structure.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct SockAddrPppox {
    pub sa_family: u16,
    pub sa_protocol: u32,
    pub pppoe: PppoeAddr,
}

#[derive(Clone)]
enum PppoeDiscoveryBackend {
    Kernel(Arc<AsyncFd<OwnedFd>>),
    #[cfg(any(test, feature = "inert"))]
    Inert(InertPort<()>),
}

#[derive(Clone)]
enum PppoeSessionBackend {
    Kernel {
        io_fd: Arc<AsyncFd<OwnedFd>>,
        /// Keeps the underlying `AF_PPPOX` socket open after the session data plane
        /// is handed off to `/dev/ppp`. Closing the `AF_PPPOX` socket in the kernel
        /// triggers `pppoe_release` -> `pppox_unbind_sock`, which immediately unregisters
        /// the PPP channel and kills the session.
        _pppox_fd: Option<Arc<OwnedFd>>,
        /// The `/dev/ppp` unit: the kernel queues the NCP frames (IPCP, `IPv6CP`, any protocol
        /// below `0xc000`) of an attached channel there, not on the channel. Read and written
        /// alongside the channel, so the session keeps answering its peer's NCPs.
        ncp_fd: Option<Arc<AsyncFd<OwnedFd>>>,
    },
    #[cfg(any(test, feature = "inert"))]
    Inert(InertPort<()>),
}

struct PppoeTransportInner {
    discovery: parking_lot::RwLock<Option<PppoeDiscoveryBackend>>,
    session: parking_lot::RwLock<Option<PppoeSessionBackend>>,
    metrics: Arc<TransportMetrics>,
}

/// Test handle for rootless `PPPoE` simulation and verification.
#[derive(Clone)]
pub struct PppoeInertHandle {
    pub discovery: InertHandle<()>,
    pub session: InertHandle<()>,
}

impl PppoeInertHandle {
    /// Injects a synthetic discovery frame (e.g. PADO, PADS) to the `PPPoE` client.
    pub async fn inject_discovery(&self, frame: Vec<u8>) {
        self.discovery.inject(frame, ()).await;
    }

    /// Receives the next discovery frame sent by the `PPPoE` client (e.g. PADI, PADR, PADT).
    pub async fn recv_discovery(&self) -> Option<Vec<u8>> {
        self.discovery.recv_payload().await
    }

    /// Injects a synthetic session frame (e.g. LCP, Auth, IPCP, Echo-Reply) to the `PPPoE` client.
    pub async fn inject_session(&self, frame: Vec<u8>) {
        self.session.inject(frame, ()).await;
    }

    /// Receives the next session frame sent by the `PPPoE` client.
    pub async fn recv_session(&self) -> Option<Vec<u8>> {
        self.session.recv_payload().await
    }
}

/// Asynchronous transport abstraction for `PPPoE` Discovery and Session frames.
#[derive(Clone)]
pub struct PppoeTransport {
    inner: Arc<PppoeTransportInner>,
}

impl PppoeTransport {
    /// Binds an `AF_PACKET` raw socket to `ifindex` for `PPPoE` Active Discovery (`ETH_P_PPP_DISC`).
    ///
    /// # Errors
    /// The socket could not be opened on the interface.
    pub fn bind(ifindex: u32) -> Result<Self, BindError> {
        let async_fd = Self::open_discovery_socket(ifindex)
            .map_err(|e| bind_error(format!("ifindex {ifindex}"), e))?;

        Ok(Self {
            inner: Arc::new(PppoeTransportInner {
                discovery: parking_lot::RwLock::new(Some(PppoeDiscoveryBackend::Kernel(Arc::new(
                    async_fd,
                )))),
                session: parking_lot::RwLock::new(None),
                metrics: Arc::new(TransportMetrics::new()),
            }),
        })
    }

    /// Rebinds the `AF_PACKET` discovery socket to `ifindex` while preserving transport metrics.
    /// In inert mode, this is a no-op.
    ///
    /// # Errors
    /// The socket could not be opened on the interface.
    pub fn bind_discovery(&self, ifindex: u32) -> Result<(), BindError> {
        if self.is_inert() {
            return Ok(());
        }
        let async_fd = Self::open_discovery_socket(ifindex)
            .map_err(|e| bind_error(format!("ifindex {ifindex}"), e))?;
        *self.inner.discovery.write() = Some(PppoeDiscoveryBackend::Kernel(Arc::new(async_fd)));
        Ok(())
    }

    fn open_discovery_socket(ifindex: u32) -> io::Result<AsyncFd<OwnedFd>> {
        let fd = sys::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from((libc::ETH_P_ALL as u16).to_be()),
        )?;
        sys::bind_packet(fd.as_fd(), ifindex, ETH_P_PPP_DISC)?;
        sys::register_fd(fd)
    }

    /// Creates an inert transport for rootless testing and simulation.
    #[must_use]
    #[cfg(any(test, feature = "inert"))]
    pub fn inert() -> (PppoeInertHandle, Self) {
        let (disc_handle, disc_port) = InertPort::pair(128);
        let (sess_handle, sess_port) = InertPort::pair(128);

        let handle = PppoeInertHandle {
            discovery: disc_handle,
            session: sess_handle,
        };

        let transport = Self {
            inner: Arc::new(PppoeTransportInner {
                discovery: parking_lot::RwLock::new(Some(PppoeDiscoveryBackend::Inert(disc_port))),
                session: parking_lot::RwLock::new(Some(PppoeSessionBackend::Inert(sess_port))),
                metrics: Arc::new(TransportMetrics::new()),
            }),
        };

        (handle, transport)
    }

    /// Connects the `PPPoE` session data path using `AF_PPPOX`.
    ///
    /// # Errors
    /// Opening the `AF_PPPOX` socket fails, `ifname` is 16+ bytes or contains a NUL byte
    /// (`InvalidInput`), `connect(2)` fails (e.g. `ENODEV`), or reactor registration fails.
    pub fn connect_session(
        &self,
        ifname: &str,
        ac_mac: [u8; 6],
        session_id: u16,
    ) -> io::Result<()> {
        let is_inert = self.is_inert();
        if is_inert {
            return Ok(());
        }

        let fd = sys::socket(
            libc::AF_PPPOX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )?;

        let mut dev_bytes = [0u8; 16];
        let bytes = ifname.as_bytes();
        if bytes.len() >= 16 || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid interface name",
            ));
        }
        dev_bytes[..bytes.len()].copy_from_slice(bytes);

        let addr = SockAddrPppox {
            sa_family: libc::AF_PPPOX as u16,
            sa_protocol: PX_PROTO_OE,
            pppoe: PppoeAddr {
                sid: session_id.to_be(),
                remote: ac_mac,
                dev: dev_bytes,
            },
        };

        // SAFETY: `addr` is a `#[repr(C, packed)]` mirror of the kernel's `sockaddr_pppox`, lives for
        // the whole call, and the length passed is its exact size.
        let res = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
                size_of::<SockAddrPppox>() as libc::socklen_t,
            )
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        let async_fd = sys::register_fd(fd)?;
        *self.inner.session.write() = Some(PppoeSessionBackend::Kernel {
            io_fd: Arc::new(async_fd),
            _pppox_fd: None,
            ncp_fd: None,
        });
        Ok(())
    }

    /// Attaches an active kernel PPP channel file descriptor (`/dev/ppp` connected via `PPPIOCCONNECT`)
    /// to the transport session backend while retaining the underlying `AF_PPPOX` socket.
    ///
    /// Once the session data plane is handed off to the kernel PPP driver, control frames
    /// (such as LCP echo requests and replies) are captured and routed by the kernel through
    /// the PPP generic channel rather than the raw `AF_PPPOX` socket. This method redirects
    /// session reads and writes to the channel descriptor while keeping the `AF_PPPOX` socket
    /// alive so the kernel does not unbind the `PPPoE` channel.
    ///
    /// `unit_fd` is the PPP unit the channel is connected to, where the kernel queues the NCP
    /// frames.
    ///
    /// # Errors
    /// Duplicating the existing `AF_PPPOX` descriptor or registering `chan_fd`/`unit_fd` with the
    /// reactor fails.
    pub fn attach_kernel_channel(&self, chan_fd: OwnedFd, unit_fd: OwnedFd) -> io::Result<()> {
        let is_inert = self.is_inert();
        if is_inert {
            return Ok(());
        }

        let pppox_fd = {
            let sess = self.inner.session.read();
            match sess.as_ref() {
                Some(PppoeSessionBackend::Kernel {
                    io_fd, _pppox_fd, ..
                }) => {
                    if let Some(existing) = _pppox_fd {
                        Some(Arc::clone(existing))
                    } else {
                        Some(Arc::new(io_fd.get_ref().try_clone()?))
                    }
                }
                _ => None,
            }
        };

        let async_fd = sys::register_fd(chan_fd)?;
        *self.inner.session.write() = Some(PppoeSessionBackend::Kernel {
            io_fd: Arc::new(async_fd),
            _pppox_fd: pppox_fd,
            ncp_fd: Some(register_unit(unit_fd)?),
        });
        Ok(())
    }

    /// Takes over a session already handed to the kernel by a previous process: `pppox_fd` is its
    /// connected `AF_PPPOX` socket (kept open so the kernel keeps the channel), `chan_fd` the
    /// `/dev/ppp` channel its control frames now travel on, `unit_fd` the PPP unit its NCP
    /// frames travel on. In inert mode, this is a no-op.
    ///
    /// # Errors
    /// Registering `chan_fd` or `unit_fd` with the reactor fails.
    pub fn adopt_session(
        &self,
        pppox_fd: OwnedFd,
        chan_fd: OwnedFd,
        unit_fd: OwnedFd,
    ) -> io::Result<()> {
        if self.is_inert() {
            return Ok(());
        }
        let async_fd = sys::register_fd(chan_fd)?;
        *self.inner.session.write() = Some(PppoeSessionBackend::Kernel {
            io_fd: Arc::new(async_fd),
            _pppox_fd: Some(Arc::new(pppox_fd)),
            ncp_fd: Some(register_unit(unit_fd)?),
        });
        Ok(())
    }

    /// Closes and drops the active kernel session descriptors (`AF_PPPOX` and `/dev/ppp` channel).
    /// In inert mode, this is a no-op so simulated session channels remain reusable across reconnects.
    pub fn close_session(&self) {
        if self.is_inert() {
            return;
        }
        *self.inner.session.write() = None;
    }

    /// Sends a discovery frame (e.g. PADI, PADR, PADT) through the transport.
    ///
    /// # Errors
    /// The discovery socket is not bound (`NotConnected`), waiting for writability or `write(2)`
    /// fails, or the inert channel is closed (`BrokenPipe`).
    pub async fn send_discovery(&self, frame: &[u8]) -> io::Result<usize> {
        let backend = { self.inner.discovery.read().clone() };
        let backend = backend.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "Discovery socket not bound")
        })?;

        let res = match backend {
            PppoeDiscoveryBackend::Kernel(async_fd) => write_frame(&async_fd, frame).await,
            #[cfg(any(test, feature = "inert"))]
            PppoeDiscoveryBackend::Inert(port) => port
                .out_tx
                .send((frame.to_vec(), ()))
                .await
                .map(|_| frame.len())
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
        };

        if let Ok(n) = res {
            self.inner.metrics.record_tx(n);
        } else {
            self.inner.metrics.record_error();
        }
        res
    }

    /// Receives a discovery frame through the transport.
    ///
    /// # Errors
    /// The discovery socket is not bound (`NotConnected`), waiting for readability or `read(2)`
    /// fails, or the inert channel is closed (`UnexpectedEof`).
    pub async fn recv_discovery(&self, buf: &mut [u8]) -> io::Result<usize> {
        let backend = { self.inner.discovery.read().clone() };
        let backend = backend.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "Discovery socket not bound")
        })?;

        let res = match &backend {
            PppoeDiscoveryBackend::Kernel(async_fd) => read_frame(async_fd, buf).await,
            #[cfg(any(test, feature = "inert"))]
            PppoeDiscoveryBackend::Inert(port) => {
                let mut rx = port.in_rx.lock().await;
                match rx.recv().await {
                    Some((packet, ())) => {
                        let len = packet.len().min(buf.len());
                        buf[..len].copy_from_slice(&packet[..len]);
                        Ok(len)
                    }
                    None => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Inert PPPoE discovery channel closed",
                    )),
                }
            }
        };

        if let Ok(n) = res {
            self.inner.metrics.record_rx(n);
        } else {
            self.inner.metrics.record_error();
        }
        res
    }

    /// Sends a PPP session frame (e.g. LCP, PAP/CHAP, IPCP, Echo-Req) through the transport.
    ///
    /// # Errors
    /// The session is not connected (`NotConnected`), waiting for writability or `write(2)` fails,
    /// or the inert channel is closed (`BrokenPipe`).
    pub async fn send_session(&self, frame: &[u8]) -> io::Result<usize> {
        let backend = { self.inner.session.read().clone() };
        let backend = backend.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "PPPoE session not connected")
        })?;

        let res = match backend {
            PppoeSessionBackend::Kernel { io_fd, ncp_fd, .. } => {
                let fd = match ncp_fd {
                    Some(unit) if is_ncp_frame(frame) => unit,
                    _ => io_fd,
                };
                write_frame(&fd, frame).await
            }
            #[cfg(any(test, feature = "inert"))]
            PppoeSessionBackend::Inert(port) => port
                .out_tx
                .send((frame.to_vec(), ()))
                .await
                .map(|_| frame.len())
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
        };

        if let Ok(n) = res {
            self.inner.metrics.record_tx(n);
        } else {
            self.inner.metrics.record_error();
        }
        res
    }

    /// Receives a PPP session frame through the transport.
    ///
    /// # Errors
    /// The session is not connected (`NotConnected`), waiting for readability or `read(2)` fails,
    /// or the inert channel is closed (`UnexpectedEof`).
    pub async fn recv_session(&self, buf: &mut [u8]) -> io::Result<usize> {
        let backend = { self.inner.session.read().clone() };
        let backend = backend.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "PPPoE session not connected")
        })?;

        let res = match &backend {
            PppoeSessionBackend::Kernel {
                io_fd,
                ncp_fd: Some(unit),
                ..
            } => read_either(io_fd, unit, buf).await,
            PppoeSessionBackend::Kernel { io_fd, .. } => read_frame(io_fd, buf).await,
            #[cfg(any(test, feature = "inert"))]
            PppoeSessionBackend::Inert(port) => {
                let mut rx = port.in_rx.lock().await;
                match rx.recv().await {
                    Some((packet, ())) => {
                        let len = packet.len().min(buf.len());
                        buf[..len].copy_from_slice(&packet[..len]);
                        Ok(len)
                    }
                    None => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Inert PPPoE session channel closed",
                    )),
                }
            }
        };

        if let Ok(n) = res {
            self.inner.metrics.record_rx(n);
        } else {
            self.inner.metrics.record_error();
        }
        res
    }

    /// Returns `true` if operating in inert testing mode.
    #[must_use]
    pub fn is_inert(&self) -> bool {
        let disc = self.inner.discovery.read();
        match disc.as_ref() {
            #[cfg(any(test, feature = "inert"))]
            Some(PppoeDiscoveryBackend::Inert(_)) => true,
            _ => false,
        }
    }

    /// Returns the raw file descriptor of the connected session socket (if in kernel mode).
    #[must_use]
    pub fn session_raw_fd(&self) -> Option<RawFd> {
        let sess = self.inner.session.read();
        match sess.as_ref()? {
            PppoeSessionBackend::Kernel { io_fd, .. } => Some(io_fd.get_ref().as_raw_fd()),
            #[cfg(any(test, feature = "inert"))]
            PppoeSessionBackend::Inert(_) => None,
        }
    }

    /// Clones the owned file descriptor of the connected session socket (if in kernel mode).
    ///
    /// # Errors
    /// Duplicating the underlying session file descriptor (`dup(2)`) fails (e.g. `EMFILE`).
    pub fn try_clone_session_fd(&self) -> io::Result<Option<OwnedFd>> {
        let sess = self.inner.session.read();
        match sess.as_ref() {
            Some(PppoeSessionBackend::Kernel { io_fd, .. }) => {
                Ok(Some(io_fd.get_ref().try_clone()?))
            }
            _ => Ok(None),
        }
    }

    /// Accesses transparent traffic metrics.
    #[must_use]
    pub fn metrics(&self) -> &TransportMetrics {
        &self.inner.metrics
    }

    /// A handle on the traffic counters alone (no socket): what a status view may keep.
    #[must_use]
    pub fn metrics_handle(&self) -> Arc<TransportMetrics> {
        Arc::clone(&self.inner.metrics)
    }
}

/// Writes one frame. Readiness is cleared only on `EAGAIN`: `/dev/ppp` wakes its pollers only
/// when a frame arrives, so clearing it after a successful write would park the next write until
/// the peer speaks, and a silent peer is exactly what LCP echo has to detect.
async fn write_frame(fd: &AsyncFd<OwnedFd>, frame: &[u8]) -> io::Result<usize> {
    loop {
        let mut guard = fd.writable().await?;
        if let Ok(res) = guard.try_io(|fd| sys::write(fd.get_ref().as_fd(), frame)) {
            return res;
        }
    }
}

/// The PPP unit descriptor, made non-blocking for the reactor (`/dev/ppp` units open blocking).
fn register_unit(unit_fd: OwnedFd) -> io::Result<Arc<AsyncFd<OwnedFd>>> {
    sys::set_nonblocking(unit_fd.as_fd())?;
    Ok(Arc::new(sys::register_fd(unit_fd)?))
}

/// Whether `frame` (protocol first, optionally behind `ff 03`) is a network-layer control frame:
/// below `0xc000`, the kernel routes it through the PPP unit rather than the channel.
fn is_ncp_frame(frame: &[u8]) -> bool {
    let data = match frame {
        [0xff, 0x03, rest @ ..] => rest,
        _ => frame,
    };
    data.len() >= 2 && u16::from_be_bytes([data[0], data[1]]) < 0xc000
}

/// Reads the next frame from whichever of the channel and the unit has one.
async fn read_either(
    chan: &AsyncFd<OwnedFd>,
    unit: &AsyncFd<OwnedFd>,
    buf: &mut [u8],
) -> io::Result<usize> {
    loop {
        let res = tokio::select! {
            guard = chan.readable() => guard?.try_io(|fd| sys::read(fd.get_ref().as_fd(), buf)),
            guard = unit.readable() => guard?.try_io(|fd| sys::read(fd.get_ref().as_fd(), buf)),
        };
        if let Ok(res) = res {
            return res;
        }
    }
}

/// Reads one frame. Readiness is cleared only on `EAGAIN`, so frames queued behind this one are
/// read without waiting for another arrival.
async fn read_frame(fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut guard = fd.readable().await?;
        if let Ok(res) = guard.try_io(|fd| sys::read(fd.get_ref().as_fd(), buf)) {
            return res;
        }
    }
}

impl TransportStats for PppoeTransport {
    fn snapshot(&self) -> TransportSnapshot {
        self.inner.metrics.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::time::Duration;
    use tokio::time::timeout;

    /// A connected, non-blocking `AF_UNIX` stream pair standing in for a kernel socket.
    fn nonblocking_pair() -> (OwnedFd, OwnedFd) {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        (a.into(), b.into())
    }

    #[tokio::test]
    async fn should_preserve_pppox_fd_when_attaching_kernel_channel_and_release_on_close() {
        let (pppox_client, pppox_peer) = nonblocking_pair();
        let (chan_client, chan_peer) = nonblocking_pair();

        let async_pppox = sys::register_fd(pppox_client).unwrap();
        let transport = PppoeTransport {
            inner: Arc::new(PppoeTransportInner {
                discovery: parking_lot::RwLock::new(None),
                session: parking_lot::RwLock::new(Some(PppoeSessionBackend::Kernel {
                    io_fd: Arc::new(async_pppox),
                    _pppox_fd: None,
                    ncp_fd: None,
                })),
                metrics: Arc::new(TransportMetrics::new()),
            }),
        };

        // Attach kernel channel and unit (/dev/ppp equivalents); the unit opens blocking.
        let (unit_client, unit_peer) = UnixDatagram::pair().unwrap();
        transport
            .attach_kernel_channel(chan_client, unit_client.into())
            .unwrap();

        // Verify that the underlying pppox socket WAS NOT closed (peer read returns EAGAIN, not EOF 0)
        let mut probe = [0u8; 4];
        let n = sys::read(pppox_peer.as_fd(), &mut probe);
        assert_eq!(
            n.map_err(|e| e.kind()),
            Err(io::ErrorKind::WouldBlock),
            "Underlying AF_PPPOX socket must remain open after attach_kernel_channel"
        );

        // Verify session I/O now goes through the attached kernel channel
        let written = sys::write(chan_peer.as_fd(), &[0xc0, 0x21, 0x0a, 0x01]).unwrap();
        assert_eq!(written, 4);
        let mut rx_buf = [0u8; 8];
        let rx_n = transport.recv_session(&mut rx_buf).await.unwrap();
        assert_eq!(&rx_buf[..rx_n], &[0xc0, 0x21, 0x0a, 0x01]);

        // NCP frames go through the unit, where the kernel queues the peer's: an IPCP
        // Configure-Request there was never read, so the session could not answer it.
        let unit_peer = OwnedFd::from(unit_peer);
        sys::write(unit_peer.as_fd(), &[0x80, 0x21, 0x01, 0x07]).unwrap();
        let rx_n = timeout(Duration::from_secs(2), transport.recv_session(&mut rx_buf))
            .await
            .expect("the unit's frame is read")
            .unwrap();
        assert_eq!(&rx_buf[..rx_n], &[0x80, 0x21, 0x01, 0x07]);
        transport
            .send_session(&[0x80, 0x57, 0x02, 0x07])
            .await
            .unwrap();
        transport
            .send_session(&[0xc0, 0x21, 0x09, 0x02])
            .await
            .unwrap();
        let n = sys::read(unit_peer.as_fd(), &mut probe).unwrap();
        assert_eq!(
            &probe[..n],
            &[0x80, 0x57, 0x02, 0x07],
            "IPv6CP leaves by the unit"
        );
        let n = sys::read(chan_peer.as_fd(), &mut probe).unwrap();
        assert_eq!(
            &probe[..n],
            &[0xc0, 0x21, 0x09, 0x02],
            "LCP leaves by the channel"
        );

        // Closing the session must release both the kernel channel and the underlying pppox socket
        transport.close_session();
        let eof_pppox = sys::read(pppox_peer.as_fd(), &mut probe).unwrap();
        assert_eq!(eof_pppox, 0, "AF_PPPOX socket must close on close_session");
    }

    /// A transport whose discovery socket and session channel are connected datagram pairs, like
    /// the kernel's: frame boundaries are kept, and the epoll edge for our end comes only from the
    /// peer (`/dev/ppp` wakes its pollers only when a frame arrives). Returns the peer ends.
    fn datagram_transport() -> (PppoeTransport, OwnedFd, OwnedFd) {
        let pair = || {
            let (a, b) = UnixDatagram::pair().unwrap();
            a.set_nonblocking(true).unwrap();
            b.set_nonblocking(true).unwrap();
            (OwnedFd::from(a), OwnedFd::from(b))
        };
        let (disc, disc_peer) = pair();
        let (chan, chan_peer) = pair();
        let transport = PppoeTransport {
            inner: Arc::new(PppoeTransportInner {
                discovery: parking_lot::RwLock::new(Some(PppoeDiscoveryBackend::Kernel(Arc::new(
                    sys::register_fd(disc).unwrap(),
                )))),
                session: parking_lot::RwLock::new(Some(PppoeSessionBackend::Kernel {
                    io_fd: Arc::new(sys::register_fd(chan).unwrap()),
                    _pppox_fd: None,
                    ncp_fd: None,
                })),
                metrics: Arc::new(TransportMetrics::new()),
            }),
        };
        (transport, disc_peer, chan_peer)
    }

    const NO_HANG: Duration = Duration::from_secs(2);

    /// Regression: a successful write cleared the write readiness, so the next send waited for an
    /// epoll edge that `/dev/ppp` only raises when a frame comes in. With the access concentrator
    /// silent (fibre cut), the second LCP Echo-Request never left and the keepalive hung forever.
    #[tokio::test]
    async fn should_keep_sending_while_the_peer_stays_silent() {
        let (transport, disc_peer, chan_peer) = datagram_transport();

        for id in 1..=3u8 {
            timeout(NO_HANG, transport.send_session(&[0xc0, 0x21, 0x09, id]))
                .await
                .unwrap_or_else(|_| panic!("session send {id} hung on a silent peer"))
                .unwrap();
            timeout(NO_HANG, transport.send_discovery(&[id]))
                .await
                .unwrap_or_else(|_| panic!("discovery send {id} hung on a silent peer"))
                .unwrap();
        }

        let mut buf = [0u8; 8];
        for id in 1..=3u8 {
            let n = sys::read(chan_peer.as_fd(), &mut buf).unwrap();
            assert_eq!(&buf[..n], &[0xc0, 0x21, 0x09, id]);
            let n = sys::read(disc_peer.as_fd(), &mut buf).unwrap();
            assert_eq!(&buf[..n], &[id]);
        }
    }

    /// Frames queued together are all delivered: reading one must not wait for another arrival.
    #[tokio::test]
    async fn should_receive_every_queued_frame_without_a_new_arrival() {
        let (transport, disc_peer, chan_peer) = datagram_transport();
        for id in 1..=3u8 {
            sys::write(chan_peer.as_fd(), &[0xc0, 0x21, 0x0a, id]).unwrap();
            sys::write(disc_peer.as_fd(), &[id]).unwrap();
        }

        let mut buf = [0u8; 8];
        for id in 1..=3u8 {
            let n = timeout(NO_HANG, transport.recv_session(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("queued session frame {id} not delivered"))
                .unwrap();
            assert_eq!(&buf[..n], &[0xc0, 0x21, 0x0a, id]);
            let n = timeout(NO_HANG, transport.recv_discovery(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("queued discovery frame {id} not delivered"))
                .unwrap();
            assert_eq!(&buf[..n], &[id]);
        }
    }
}
