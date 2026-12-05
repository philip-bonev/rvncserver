// Copyright 2026 Philip Bonev
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://apache.org
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TCP listener and per-client RFB worker threads.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::framebuffer::FrameStore;
use crate::input::ClientEvent;

use super::{
    AuthLimiter, READ_POLL_INTERVAL, RfbConfig, WRITE_TIMEOUT, handle_client, is_normal_disconnect,
};

/// Bound on connections that have not completed authentication and
/// initialization. The handshake budget is separate from `max_clients` so
/// unauthenticated peers cannot occupy client slots, while still bounding
/// thread and socket use before authentication.
const MAX_PENDING_HANDSHAKES: usize = 16;

/// Bound on simultaneous handshakes from one peer address, so a single host
/// cannot occupy the whole handshake budget.
const MAX_PENDING_PER_PEER: usize = 4;

/// Bound on concurrent rejection threads. The rejection handshake waits for
/// the client's version string, so it must run off the accept loop; the bound
/// keeps a connection flood from spawning unbounded threads.
const MAX_REJECT_THREADS: usize = 4;

/// Start the RFB listener thread.
///
/// The listener is put into non-blocking mode so shutdown can be observed
/// without needing a separate wake-up connection.
pub fn spawn(
    listener: TcpListener,
    store: Arc<FrameStore>,
    config: RfbConfig,
    shutdown: Arc<AtomicBool>,
    input_tx: Option<tokio::sync::mpsc::Sender<ClientEvent>>,
    remote_clipboard_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    clipboard_tx: tokio::sync::broadcast::Sender<Vec<u8>>,
) -> io::Result<JoinHandle<()>> {
    listener.set_nonblocking(true)?;

    let config = Arc::new(config);
    thread::Builder::new()
        .name("rfb-listener".to_string())
        .spawn(move || {
            run_listener(
                listener,
                store,
                config,
                shutdown,
                input_tx,
                remote_clipboard_tx,
                clipboard_tx,
            )
        })
}

/// Connection counts, split by protocol state.
///
/// Only connections that completed authentication and initialization count
/// against `max_clients`; connections still handshaking count against the
/// handshake budget instead, so unauthenticated peers cannot occupy client
/// slots.
#[derive(Default)]
struct ClientCounts {
    established: AtomicUsize,
    handshaking: AtomicUsize,
}

impl ClientCounts {
    /// Reserve a handshake slot for `peer`, returning the RFB rejection
    /// reason when a budget is spent. The reservation counts against the
    /// handshake budget until the connection establishes or ends.
    fn reserve_handshake(
        &self,
        peers: &HandshakePeers,
        peer: IpAddr,
        max_clients: usize,
    ) -> Result<(), &'static str> {
        if self.established.load(Ordering::Acquire) >= max_clients {
            return Err("too many connected clients");
        }
        if self.handshaking.load(Ordering::Acquire) >= MAX_PENDING_HANDSHAKES {
            return Err("too many clients are connecting");
        }
        if !peers.reserve(peer) {
            return Err("too many connections from this address");
        }
        self.handshaking.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

/// Per-peer count of connections still in the handshake.
#[derive(Default)]
struct HandshakePeers {
    peers: Mutex<HashMap<IpAddr, usize>>,
}

impl HandshakePeers {
    /// Reserve a handshake slot for `peer`, or fail when the per-peer budget
    /// is already spent.
    fn reserve(&self, peer: IpAddr) -> bool {
        let mut peers = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = peers.entry(peer).or_insert(0);
        if *count >= MAX_PENDING_PER_PEER {
            return false;
        }
        *count += 1;
        true
    }

    /// Release a slot reserved by [`HandshakePeers::reserve`].
    fn release(&self, peer: IpAddr) {
        let mut peers = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = peers.get_mut(&peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                peers.remove(&peer);
            }
        }
    }
}

/// Tracks one accepted connection against the listener's budgets.
///
/// A connection counts against the handshake budget until
/// [`ClientConnection::mark_established`], and against `max_clients`
/// afterwards. Drop releases whichever budget is still charged, so worker
/// failures and panics cannot leak capacity.
struct ClientConnection {
    counts: Arc<ClientCounts>,
    peers: Arc<HandshakePeers>,
    peer: IpAddr,
    established: AtomicBool,
}

impl ClientConnection {
    fn new(counts: Arc<ClientCounts>, peers: Arc<HandshakePeers>, peer: IpAddr) -> Self {
        Self {
            counts,
            peers,
            peer,
            established: AtomicBool::new(false),
        }
    }

    /// Move the connection from the handshake budget to the client budget.
    fn mark_established(&self) {
        if !self.established.swap(true, Ordering::AcqRel) {
            self.peers.release(self.peer);
            self.counts.handshaking.fetch_sub(1, Ordering::AcqRel);
            self.counts.established.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        if self.established.load(Ordering::Acquire) {
            self.counts.established.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.peers.release(self.peer);
            self.counts.handshaking.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Reports handshake completion to the listener accounting and the optional
/// handshake watchdog thread.
pub(super) struct HandshakeCompletion<'a> {
    watchdog: Option<&'a std::sync::mpsc::Sender<()>>,
    connection: &'a ClientConnection,
}

impl<'a> HandshakeCompletion<'a> {
    fn new(
        watchdog: Option<&'a std::sync::mpsc::Sender<()>>,
        connection: &'a ClientConnection,
    ) -> Self {
        Self {
            watchdog,
            connection,
        }
    }

    /// Record that the connection completed authentication and initialization
    /// and can be served as an established client.
    pub(super) fn complete(&self) {
        self.connection.mark_established();
        if let Some(watchdog) = self.watchdog {
            let _ = watchdog.send(());
        }
    }
}

/// Keeps the frame store's client count accurate even if a worker panics.
struct ClientConnectionGuard<'a>(&'a FrameStore);

impl Drop for ClientConnectionGuard<'_> {
    fn drop(&mut self) {
        self.0.client_disconnected();
    }
}

/// Warn when a connecting client would start from a stale framebuffer.
const STALE_FRAMEBUFFER_WARNING: Duration = Duration::from_secs(5);

/// Releases a rejection thread slot when the rejection handshake ends.
struct RejectSlot(Arc<AtomicUsize>);

impl RejectSlot {
    /// Acquire one of the `MAX_REJECT_THREADS` rejection slots.
    fn try_acquire(busy: &Arc<AtomicUsize>) -> Option<Self> {
        if busy.fetch_add(1, Ordering::AcqRel) >= MAX_REJECT_THREADS {
            busy.fetch_sub(1, Ordering::AcqRel);
            None
        } else {
            Some(Self(Arc::clone(busy)))
        }
    }
}

impl Drop for RejectSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Explain a rejection to the client without stalling the accept loop.
///
/// The rejection handshake waits for the client's version string, so running
/// it inline would let a stream of rejected connections stop `accept`. When
/// every rejection slot is busy the connection is closed without the
/// protocol-level notice.
fn spawn_reject(
    stream: TcpStream,
    address: std::net::SocketAddr,
    reason: &'static str,
    shutdown: &Arc<AtomicBool>,
    busy: &Arc<AtomicUsize>,
) {
    let Some(slot) = RejectSlot::try_acquire(busy) else {
        crate::timestamped_log!(
            "rfb: closing rejected connection from {address} without a notice: {reason}"
        );
        return;
    };
    let shutdown = Arc::clone(shutdown);
    let spawned = thread::Builder::new()
        .name("rfb-reject".to_string())
        .spawn(move || {
            let _slot = slot;
            crate::rfb::reject_client(stream, address, reason, &shutdown);
        });
    if let Err(error) = spawned {
        crate::timestamped_log!("rfb: could not explain the rejection to {address}: {error}");
    }
}

fn run_listener(
    listener: TcpListener,
    store: Arc<FrameStore>,
    config: Arc<RfbConfig>,
    shutdown: Arc<AtomicBool>,
    input_tx: Option<tokio::sync::mpsc::Sender<ClientEvent>>,
    remote_clipboard_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    clipboard_tx: tokio::sync::broadcast::Sender<Vec<u8>>,
) {
    let counts = Arc::new(ClientCounts::default());
    let peers = Arc::new(HandshakePeers::default());
    let auth_limiter = Arc::new(AuthLimiter::new());
    let reject_busy = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();

    while !shutdown.load(Ordering::Acquire) {
        reap_finished_workers(&mut workers);
        match listener.accept() {
            Ok((stream, address)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                if let Err(error) = configure_stream(&stream) {
                    crate::timestamped_log!("rfb: could not configure client socket: {error}");
                    continue;
                }

                if let Err(reason) =
                    counts.reserve_handshake(&peers, address.ip(), config.max_clients)
                {
                    crate::timestamped_log!("rfb: rejecting client from {address}: {reason}");
                    spawn_reject(stream, address, reason, &shutdown, &reject_busy);
                    continue;
                }
                let connection =
                    ClientConnection::new(Arc::clone(&counts), Arc::clone(&peers), address.ip());
                let (handshake_tx, handshake_watchdog) =
                    match spawn_handshake_watchdog(&stream, address, config.handshake_timeout) {
                        Ok((done_tx, handle)) => (Some(done_tx), Some(handle)),
                        Err(error) => {
                            // Fail closed: without the watchdog a stalled
                            // handshake would hold its slot until shutdown.
                            crate::timestamped_log!(
                                "rfb: could not start handshake timeout: {error}"
                            );
                            spawn_reject(
                                stream,
                                address,
                                "the server cannot accept this connection right now",
                                &shutdown,
                                &reject_busy,
                            );
                            continue;
                        }
                    };

                let store = Arc::clone(&store);
                let config = Arc::clone(&config);
                let shutdown = Arc::clone(&shutdown);
                let auth_limiter = Arc::clone(&auth_limiter);
                let input_tx = input_tx.clone();
                let remote_clipboard_tx = remote_clipboard_tx.clone();
                let mut clipboard_rx = clipboard_tx.subscribe();
                let worker =
                    thread::Builder::new()
                        .name("rfb-client".to_string())
                        .spawn(move || {
                            crate::timestamped_log!("rfb: client connected from {address}");
                            store.client_connected();
                            if let Some(age) = store.latest_age()
                                && age >= STALE_FRAMEBUFFER_WARNING
                            {
                                crate::timestamped_log!(
                                    "rfb: newest framebuffer is {}s old; the client starts with stale content until capture delivers a new frame",
                                    age.as_secs()
                                );
                            }
                            let result = {
                                let _connection_guard = ClientConnectionGuard(store.as_ref());
                                let completion =
                                    HandshakeCompletion::new(handshake_tx.as_ref(), &connection);
                                handle_client(
                                    stream,
                                    &store,
                                    &config,
                                    &shutdown,
                                    input_tx.as_ref(),
                                    remote_clipboard_tx.as_ref(),
                                    &mut clipboard_rx,
                                    Some(&completion),
                                    &auth_limiter,
                                )
                            };
                            drop(handshake_tx);
                            if let Some(watchdog) = handshake_watchdog {
                                let _ = watchdog.join();
                            }

                            match result {
                                Ok(()) => crate::timestamped_log!("rfb: client disconnected"),
                                Err(error) if is_normal_disconnect(&error) => {
                                    crate::timestamped_log!("rfb: client disconnected: {error}");
                                }
                                Err(error) => crate::timestamped_log!("rfb: client error: {error}"),
                            }
                        });
                match worker {
                    Ok(handle) => workers.push(handle),
                    Err(error) => {
                        crate::timestamped_log!("rfb: could not start client thread: {error}");
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                crate::timestamped_log!("rfb: accept failed: {error}");
                break;
            }
        }
    }

    for worker in workers {
        if worker.join().is_err() {
            crate::timestamped_log!("rfb: client thread panicked");
        }
    }
}

/// Close a connection that has not completed authentication and initialization
/// within `timeout`. The returned sender reports completion to the watchdog.
fn spawn_handshake_watchdog(
    stream: &TcpStream,
    address: std::net::SocketAddr,
    timeout: Duration,
) -> io::Result<(std::sync::mpsc::Sender<()>, JoinHandle<()>)> {
    let handshake_stream = stream.try_clone()?;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = thread::Builder::new()
        .name("rfb-handshake".to_string())
        .spawn(move || {
            if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = done_rx.recv_timeout(timeout) {
                let _ = handshake_stream.shutdown(std::net::Shutdown::Both);
                crate::timestamped_log!(
                    "rfb: closing client from {address} after handshake timeout"
                );
            }
        })?;
    Ok((done_tx, handle))
}

/// Join client threads that have already exited so the handle list stays small.
fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>) {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            if worker.join().is_err() {
                crate::timestamped_log!("rfb: client thread panicked");
            }
        } else {
            index += 1;
        }
    }
}

pub(super) fn configure_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(READ_POLL_INTERVAL))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_nodelay(true)?;
    if let Err(error) = configure_tcp_keepalive(stream) {
        crate::timestamped_log!("rfb: could not enable TCP keepalive: {error}");
    }
    Ok(())
}

/// Detect peers that disappeared without closing the TCP connection. This is
/// best-effort so restricted environments can still serve clients.
#[cfg(target_os = "linux")]
fn configure_tcp_keepalive(stream: &TcpStream) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    const IDLE_SECONDS: libc::c_int = 60;
    const INTERVAL_SECONDS: libc::c_int = 10;
    const PROBES: libc::c_int = 3;

    fn set_option(
        fd: libc::c_int,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: `fd` is a live socket owned by the caller, and `value` points
        // to an initialized c_int with the size passed to setsockopt.
        let result = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &value as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    let fd = stream.as_raw_fd();
    set_option(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set_option(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, IDLE_SECONDS)?;
    set_option(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, INTERVAL_SECONDS)?;
    set_option(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, PROBES)
}

#[cfg(not(target_os = "linux"))]
fn configure_tcp_keepalive(_stream: &TcpStream) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framebuffer::Frame;
    use crate::rfb::RFB_VERSION;
    use crate::rfb::test_rfb_config;
    use std::io::{Read, Write};
    use std::thread;
    use std::time::Instant;

    /// Complete the RFB 3.8 handshake (security type None) through ServerInit.
    fn complete_handshake(client: &mut TcpStream) {
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        assert_eq!(&version, RFB_VERSION);
        client.write_all(RFB_VERSION).unwrap();
        let mut security = [0u8; 2];
        client.read_exact(&mut security).unwrap();
        assert_eq!(security, [1, 1], "security type None must be offered");
        client.write_all(&[1]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        assert_eq!(security_result, [0, 0, 0, 0]);
        client.write_all(&[1]).unwrap(); // ClientInit: shared
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
    }

    /// Read the version exchange and the connection-failed security
    /// negotiation sent to a rejected client.
    fn read_rejection(client: &mut TcpStream, expected: &str) {
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        assert_eq!(&version, RFB_VERSION);
        client.write_all(RFB_VERSION).unwrap();
        let mut security_types = [0u8; 1];
        client.read_exact(&mut security_types).unwrap();
        assert_eq!(security_types[0], 0, "zero security types means failure");
        let mut length = [0u8; 4];
        client.read_exact(&mut length).unwrap();
        let mut reason = vec![0u8; u32::from_be_bytes(length) as usize];
        client.read_exact(&mut reason).unwrap();
        let reason = String::from_utf8_lossy(&reason);
        assert!(reason.contains(expected), "unexpected reason: {reason}");
    }

    #[test]
    fn listener_serves_multiple_clients_concurrently() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (clipboard_tx, _) = tokio::sync::broadcast::channel(1);
        let listener_thread = spawn(
            listener,
            Arc::clone(&store),
            test_rfb_config(2),
            Arc::clone(&shutdown),
            None,
            None,
            clipboard_tx,
        )
        .unwrap();

        let mut first = TcpStream::connect(address).unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut version = [0u8; 12];
        first.read_exact(&mut version).unwrap();
        assert_eq!(&version, RFB_VERSION);

        // The first client remains connected. A serialized listener would not
        // send this version until that client disconnected.
        let mut second = TcpStream::connect(address).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut second_version = [0u8; 12];
        second.read_exact(&mut second_version).unwrap();
        assert_eq!(&second_version, RFB_VERSION);

        drop(first);
        drop(second);
        shutdown.store(true, Ordering::Release);
        listener_thread.join().unwrap();
    }

    #[test]
    fn listener_rejects_clients_above_the_configured_limit() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (clipboard_tx, _) = tokio::sync::broadcast::channel(1);
        let listener_thread = spawn(
            listener,
            Arc::clone(&store),
            test_rfb_config(1),
            Arc::clone(&shutdown),
            None,
            None,
            clipboard_tx,
        )
        .unwrap();

        // The first client completes the handshake and occupies the only
        // client slot. Connections count against `max_clients` only after
        // authentication and initialization.
        let mut first = TcpStream::connect(address).unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        complete_handshake(&mut first);

        let mut second = TcpStream::connect(address).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // The rejection follows the protocol: version exchange first, then a
        // failure security negotiation with a human-readable reason.
        read_rejection(&mut second, "too many");

        drop(first);
        shutdown.store(true, Ordering::Release);
        listener_thread.join().unwrap();
    }

    #[test]
    fn unauthenticated_connections_do_not_consume_client_slots() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (clipboard_tx, _) = tokio::sync::broadcast::channel(1);
        let listener_thread = spawn(
            listener,
            Arc::clone(&store),
            test_rfb_config(1),
            Arc::clone(&shutdown),
            None,
            None,
            clipboard_tx,
        )
        .unwrap();

        // A connection that never authenticates holds a handshake slot, not a
        // client slot, so it must not block an authenticating client.
        let stalled = TcpStream::connect(address).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !store.has_clients() {
            assert!(Instant::now() < deadline, "stalled client was not accepted");
            thread::sleep(Duration::from_millis(10));
        }

        let mut second = TcpStream::connect(address).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        complete_handshake(&mut second);

        drop(stalled);
        drop(second);
        shutdown.store(true, Ordering::Release);
        listener_thread.join().unwrap();
    }

    #[test]
    fn per_peer_handshake_budget_rejects_connections() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (clipboard_tx, _) = tokio::sync::broadcast::channel(1);
        let listener_thread = spawn(
            listener,
            Arc::clone(&store),
            test_rfb_config(10),
            Arc::clone(&shutdown),
            None,
            None,
            clipboard_tx,
        )
        .unwrap();

        // Silent connections are accepted in order and hold handshake slots;
        // one host can hold at most MAX_PENDING_PER_PEER of them.
        let mut stalled = Vec::new();
        for _ in 0..MAX_PENDING_PER_PEER {
            stalled.push(TcpStream::connect(address).unwrap());
        }

        let mut rejected = TcpStream::connect(address).unwrap();
        rejected
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        read_rejection(&mut rejected, "too many connections from this address");

        drop(stalled);
        drop(rejected);
        shutdown.store(true, Ordering::Release);
        listener_thread.join().unwrap();
    }

    #[test]
    fn reserve_handshake_enforces_the_budgets() {
        // Established clients are capped at `max_clients`.
        let counts = ClientCounts::default();
        let peers = HandshakePeers::default();
        let peer: IpAddr = "203.0.113.5".parse().unwrap();
        counts.established.store(1, Ordering::Release);
        assert_eq!(
            counts.reserve_handshake(&peers, peer, 1),
            Err("too many connected clients")
        );

        // One peer can hold only MAX_PENDING_PER_PEER handshake slots.
        let counts = ClientCounts::default();
        for _ in 0..MAX_PENDING_PER_PEER {
            counts.reserve_handshake(&peers, peer, 10).unwrap();
        }
        assert_eq!(
            counts.reserve_handshake(&peers, peer, 10),
            Err("too many connections from this address")
        );
        let other: IpAddr = "203.0.113.6".parse().unwrap();
        counts.reserve_handshake(&peers, other, 10).unwrap();

        // The handshake budget is global: distinct peers fill it together.
        let counts = ClientCounts::default();
        let mut next = 0u32;
        while counts.handshaking.load(Ordering::Acquire) < MAX_PENDING_HANDSHAKES {
            let peer = IpAddr::V4(std::net::Ipv4Addr::from(next));
            counts.reserve_handshake(&peers, peer, 10).unwrap();
            next += 1;
        }
        let peer = IpAddr::V4(std::net::Ipv4Addr::from(next));
        assert_eq!(
            counts.reserve_handshake(&peers, peer, 10),
            Err("too many clients are connecting")
        );
    }

    #[test]
    fn connection_moves_between_budgets() {
        let counts = Arc::new(ClientCounts::default());
        let peers = Arc::new(HandshakePeers::default());
        let peer: IpAddr = "203.0.113.5".parse().unwrap();

        // Establishing moves the charge from the handshake budget to the
        // client budget and frees the per-peer handshake slot.
        counts.reserve_handshake(&peers, peer, 1).unwrap();
        let connection = ClientConnection::new(Arc::clone(&counts), Arc::clone(&peers), peer);
        connection.mark_established();
        connection.mark_established();
        assert_eq!(counts.handshaking.load(Ordering::Acquire), 0);
        assert_eq!(counts.established.load(Ordering::Acquire), 1);
        assert!(peers.reserve(peer), "the per-peer slot must be released");
        peers.release(peer);

        // Drop releases the client slot exactly once.
        drop(connection);
        assert_eq!(counts.established.load(Ordering::Acquire), 0);

        // Ending before the handshake completes releases the handshake slot.
        counts.reserve_handshake(&peers, peer, 1).unwrap();
        let connection = ClientConnection::new(Arc::clone(&counts), Arc::clone(&peers), peer);
        drop(connection);
        assert_eq!(counts.handshaking.load(Ordering::Acquire), 0);
        assert!(peers.reserve(peer), "the per-peer slot must be released");
    }

    #[test]
    fn rejection_slots_are_bounded() {
        let busy = Arc::new(AtomicUsize::new(0));
        let slots: Vec<_> = (0..MAX_REJECT_THREADS)
            .map(|_| RejectSlot::try_acquire(&busy).expect("slot must be available"))
            .collect();
        assert_eq!(busy.load(Ordering::Acquire), MAX_REJECT_THREADS);
        assert!(
            RejectSlot::try_acquire(&busy).is_none(),
            "the rejection bound must hold"
        );
        drop(slots);
        assert!(
            RejectSlot::try_acquire(&busy).is_some(),
            "rejected slots must be released"
        );
    }

    #[test]
    fn stalled_rejection_does_not_block_the_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (clipboard_tx, _) = tokio::sync::broadcast::channel(1);
        let listener_thread = spawn(
            listener,
            Arc::clone(&store),
            test_rfb_config(10),
            Arc::clone(&shutdown),
            None,
            None,
            clipboard_tx,
        )
        .unwrap();

        // Fill the per-peer handshake budget so further connections are
        // rejected.
        let mut stalled = Vec::new();
        for _ in 0..MAX_PENDING_PER_PEER {
            stalled.push(TcpStream::connect(address).unwrap());
        }

        // A rejected client that never sends its version keeps one rejection
        // busy for the whole rejection deadline.
        let silent = TcpStream::connect(address).unwrap();

        // The next rejected client must still be answered promptly: the
        // rejection handshake runs off the accept loop.
        let mut rejected = TcpStream::connect(address).unwrap();
        rejected
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let started = Instant::now();
        read_rejection(&mut rejected, "too many connections from this address");
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the rejection took {:?}; the accept loop must not wait for other rejections",
            started.elapsed()
        );

        drop(stalled);
        drop(silent);
        drop(rejected);
        shutdown.store(true, Ordering::Release);
        listener_thread.join().unwrap();
    }

    #[test]
    fn handshake_watchdog_closes_stalled_connections() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        let (server_stream, peer) = listener.accept().unwrap();
        let (_done_tx, watchdog) =
            spawn_handshake_watchdog(&server_stream, peer, Duration::from_millis(100)).unwrap();
        watchdog.join().unwrap();

        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0u8; 1];
        match client.read(&mut byte) {
            Ok(0) => {}
            Ok(read) => panic!("stalled client unexpectedly received {read} bytes"),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ),
                "unexpected timeout error: {error}"
            ),
        }
    }

    #[test]
    fn handshake_watchdog_stops_after_initialization() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        let (mut server_stream, peer) = listener.accept().unwrap();
        let (done_tx, watchdog) =
            spawn_handshake_watchdog(&server_stream, peer, Duration::from_secs(5)).unwrap();
        done_tx.send(()).unwrap();
        watchdog.join().unwrap();

        // Completion must leave the connection open for normal RFB traffic.
        server_stream.write_all(&[42]).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [42]);
    }

    #[test]
    fn connection_guard_releases_frame_store_client_on_drop() {
        let store = FrameStore::new();
        assert!(!store.has_clients());
        store.client_connected();
        assert!(store.has_clients());
        drop(ClientConnectionGuard(&store));
        assert!(!store.has_clients());
    }
}
