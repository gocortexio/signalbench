// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::safety::ics_target::{Accepted, MAX_LEGS};
use crate::voltron::encrypted_channel::{FrameReceiver, FrameSender, MAX_PLAINTEXT_LEN};
use crate::voltron::handshake::{self, Handshake, HANDSHAKE_TIMEOUT, VOLTRON_PROTOCOL_VERSION};
use crate::voltron::flow::{self, Dispatches, IcsDispatch};
use crate::voltron::protocol::{
    DispatchStatus, ExecutionStatus, HeartbeatParams, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    RegisterParams, Role, RunTechniqueParams, RunTechniqueResult, TechniqueAcceptedParams, TechniqueReadyParams,
    TechniqueResultParams, technique_params, VoltronError, CAPABILITY_CONFIRMED_CONNECTION,
    CAPABILITY_ICS_DISPATCH_PORT, CAPABILITY_TECHNIQUES_1_11, METHOD_ACCEPTED, METHOD_RESULT_ACK,
};
use crate::voltron::state::{JournalError, TechniqueJournal, TechniqueRecord, TechniqueState};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

/// An endpoint whose last heartbeat is older than this is marked Timeout and
/// gets no dispatches until it heartbeats again (its connection stays open
/// until IDLE_TIMEOUT).
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(60);
const HEARTBEAT_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// Most connections the hive holds at once, authenticated or not. Lab hives
/// have tens of endpoints; each authenticated connection costs a task, a
/// 100-message queue and at most one in-flight 1 MiB frame.
pub const MAX_CONNECTIONS: usize = 256;
/// Most connections still in the handshake at once. A handshake holds its
/// slot for milliseconds normally and HANDSHAKE_TIMEOUT at worst. When the
/// pool is full a newcomer may take another handshake's slot (see try_admit),
/// never one from an address a peer has proved the key from.
pub const MAX_UNAUTHENTICATED: usize = 64;
/// Most handshakes in progress from one source address, so a single flooding
/// address takes at most an eighth of the unauthenticated pool; one more takes
/// the slot of that address's oldest.
pub const MAX_UNAUTHENTICATED_PER_SOURCE: usize = 8;

/// An authenticated connection that sends no frame for this long is closed.
/// `voltron client` sends a heartbeat every 30 s and `run` / `formed` send
/// their one request as soon as the handshake ends, so 90 s allows two lost or
/// late heartbeats (a paused VM) before the connection goes. Past
/// HEARTBEAT_TIMEOUT (60 s) the endpoint is listed Timeout and gets no
/// dispatches; its next heartbeat on the same connection makes it Connected
/// and dispatchable again. The hive writes to a connection only to
/// dispatch or reply, so without this a peer that vanished without a FIN
/// (power loss, a dropped NAT flow, a reset sent to the peer alone) held its
/// connection slot until the hive restarted.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Most addresses remembered as having proved the key. Only a peer holding the
/// PSK adds one, so this bounds memory only against a key holder churning
/// addresses; past it the address that proved it longest ago is forgotten.
const MAX_PROVEN_SOURCES: usize = 1024;

/// Pause after a failed accept() (for example EMFILE) instead of spinning.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// Refusal and handshake-failure lines: at most LOG_BURST per LOG_WINDOW.
const LOG_WINDOW: Duration = Duration::from_secs(10);
const LOG_BURST: u32 = 20;

#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    pub max_connections: usize,
    pub max_unauthenticated: usize,
    pub max_unauthenticated_per_source: usize,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        ConnectionLimits {
            max_connections: MAX_CONNECTIONS,
            max_unauthenticated: MAX_UNAUTHENTICATED,
            max_unauthenticated_per_source: MAX_UNAUTHENTICATED_PER_SOURCE,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Refusal {
    Total,
    Unauthenticated,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Total => write!(f, "connection limit reached"),
            Refusal::Unauthenticated => {
                write!(f, "limit on connections still in the handshake reached")
            }
        }
    }
}

type PendingRegistry = Arc<std::sync::Mutex<PendingHandshakes>>;

/// Handshakes in progress, by source address, oldest first. Each entry holds
/// the sender that tells its connection task to give the slot up.
#[derive(Default)]
struct PendingHandshakes {
    next_id: u64,
    count: usize,
    by_source: HashMap<IpAddr, VecDeque<(u64, oneshot::Sender<()>)>>,
    /// Addresses a peer has proved the PSK from since the hive started, each
    /// with when it last did (a number from next_id). No count of
    /// unauthenticated connections can tell a slow legitimate handshake from
    /// a flood's once the flood has more addresses than there are slots; this
    /// can, for every address that has authenticated before.
    proven: HashMap<IpAddr, u64>,
}

impl PendingHandshakes {
    fn held_by(&self, ip: &IpAddr) -> usize {
        self.by_source.get(ip).map_or(0, VecDeque::len)
    }

    fn is_proven(&self, ip: &IpAddr) -> bool {
        self.proven.contains_key(ip)
    }

    /// A peer from `ip` proved the key.
    fn prove(&mut self, ip: IpAddr) {
        let stamp = self.next_id;
        self.next_id += 1;
        if self.proven.insert(ip, stamp).is_none() && self.proven.len() > MAX_PROVEN_SOURCES {
            let stalest = self
                .proven
                .iter()
                .min_by_key(|(_, stamp)| **stamp)
                .map(|(ip, _)| *ip);
            if let Some(stalest) = stalest {
                self.proven.remove(&stalest);
            }
        }
    }

    /// Of the addresses that are (or are not) proven, the one holding the
    /// most handshakes (on a tie, the one whose oldest is oldest), if it
    /// holds more than `above`.
    fn largest_source(&self, proven: bool, above: usize) -> Option<IpAddr> {
        self.by_source
            .iter()
            .filter(|(ip, queue)| self.is_proven(ip) == proven && queue.len() > above)
            .max_by_key(|(_, queue)| {
                let oldest = queue.front().map_or(u64::MAX, |(id, _)| *id);
                (queue.len(), Reverse(oldest))
            })
            .map(|(ip, _)| *ip)
    }

    /// The address to take a slot from when the pool is full and `newcomer`
    /// wants one. An address that has never proved the key takes only from
    /// another such address holding more than it does, so a flood from any
    /// number of addresses pushes out only its own handshakes and never one
    /// from an address that has authenticated before. A proven newcomer takes
    /// from the largest unproven address, else from a proven one holding more.
    fn victim_for(&self, newcomer: &IpAddr) -> Option<IpAddr> {
        let holds = self.held_by(newcomer);
        if self.is_proven(newcomer) {
            self.largest_source(false, 0)
                .or_else(|| self.largest_source(true, holds))
        } else {
            self.largest_source(false, holds)
        }
    }

    /// Tell the oldest handshake from `ip` to close, and free its slot now.
    fn evict_oldest(&mut self, ip: IpAddr) {
        if let Some(queue) = self.by_source.get_mut(&ip) {
            if let Some((_, evict)) = queue.pop_front() {
                let _ = evict.send(());
                self.count -= 1;
            }
            if queue.is_empty() {
                self.by_source.remove(&ip);
            }
        }
    }

    /// Free handshake `id` from `ip`, unless it was evicted already.
    fn remove(&mut self, ip: IpAddr, id: u64) {
        if let Some(queue) = self.by_source.get_mut(&ip) {
            if let Some(pos) = queue.iter().position(|(entry, _)| *entry == id) {
                queue.remove(pos);
                self.count -= 1;
            }
            if queue.is_empty() {
                self.by_source.remove(&ip);
            }
        }
    }
}

/// Admission control for accepted connections. Every slot is released when
/// its guard drops, so a task that ends in any way gives its slots back.
struct ConnectionLimiter {
    total: Arc<Semaphore>,
    pending: PendingRegistry,
    max_unauthenticated: usize,
    per_source_max: usize,
}

/// Slots held by one connection: one of the total pool for its whole life,
/// plus one handshake slot until the handshake succeeds.
struct Admission {
    _total: OwnedSemaphorePermit,
    pending: Option<PendingSlot>,
    /// Fires if the hive gives this handshake's slot to another connection;
    /// the task then drops this one.
    evicted: oneshot::Receiver<()>,
}

struct PendingSlot {
    id: u64,
    ip: IpAddr,
    registry: PendingRegistry,
}

impl Admission {
    /// The peer proved the PSK: remember its address, and give back its
    /// handshake slot.
    fn authenticated(&mut self) {
        if let Some(slot) = self.pending.take() {
            slot.registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .prove(slot.ip);
            // `slot` drops here, freeing the handshake slot.
        }
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        let mut pending = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        pending.remove(self.ip, self.id);
    }
}

impl ConnectionLimiter {
    fn new(limits: ConnectionLimits) -> Self {
        ConnectionLimiter {
            total: Arc::new(Semaphore::new(limits.max_connections)),
            pending: Arc::new(std::sync::Mutex::new(PendingHandshakes::default())),
            max_unauthenticated: limits.max_unauthenticated,
            per_source_max: limits.max_unauthenticated_per_source,
        }
    }

    fn try_admit(&self, ip: IpAddr) -> Result<Admission, Refusal> {
        let total = self
            .total
            .clone()
            .try_acquire_owned()
            .map_err(|_| Refusal::Total)?;
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.held_by(&ip) >= self.per_source_max {
            // This address's own oldest gives its slot up.  Refusing the
            // newcomer let eight silent connections, reopened at each
            // deadline by any user of an endpoint, or by any host behind its
            // NAT, keep that endpoint out; its own handshake is done in
            // milliseconds, before eight more can arrive.
            pending.evict_oldest(ip);
        } else if pending.count >= self.max_unauthenticated {
            // Full. Refusing every newcomer would let a few addresses that
            // keep reopening silent connections hold the pool for as long as
            // they like. Instead the oldest handshake of the address holding
            // the most gives its slot up, if that address holds more than
            // this one, and never for an address that has not proved the key
            // when its own has (victim_for). A flood from more addresses than
            // slots can still push out a slow handshake from an address no
            // peer has authenticated from yet.
            let victim = pending
                .victim_for(&ip)
                .ok_or(Refusal::Unauthenticated)?;
            pending.evict_oldest(victim);
        }
        let id = pending.next_id;
        pending.next_id += 1;
        let (evict, evicted) = oneshot::channel();
        pending.by_source.entry(ip).or_default().push_back((id, evict));
        pending.count += 1;
        drop(pending);
        Ok(Admission {
            _total: total,
            pending: Some(PendingSlot {
                id,
                ip,
                registry: self.pending.clone(),
            }),
            evicted,
        })
    }

    #[cfg(test)]
    fn pending_handshakes(&self) -> usize {
        self.pending.lock().unwrap().count
    }
}

/// Rate limit for log lines an unauthenticated peer can trigger, so a flood
/// cannot fill the disk through stderr.
struct LogThrottle {
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
}

type SharedThrottle = Arc<std::sync::Mutex<LogThrottle>>;

impl LogThrottle {
    fn new() -> Self {
        LogThrottle {
            window_start: Instant::now(),
            emitted: 0,
            suppressed: 0,
        }
    }

    /// None: drop this line. Some(n): log it; n lines were dropped before it.
    fn admit(&mut self) -> Option<u64> {
        if self.window_start.elapsed() >= LOG_WINDOW {
            self.window_start = Instant::now();
            self.emitted = 0;
        }
        if self.emitted < LOG_BURST {
            self.emitted += 1;
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed += 1;
            None
        }
    }
}

/// Send the 11-byte busy reply to a connection the hive cannot admit, then
/// close it. The write goes through the std socket, which is non-blocking:
/// it never waits on the peer, so a refused peer cannot stall the accept
/// loop (tokio's try_write would report WouldBlock on a socket the reactor
/// has not yet seen become writable).
fn refuse(stream: TcpStream) {
    use std::io::Write;
    if let Ok(mut stream) = stream.into_std() {
        let _ = stream.write(&handshake::busy_reply());
    }
}

fn throttled_warn(throttle: &SharedThrottle, message: impl FnOnce() -> String) {
    let admitted = throttle.lock().unwrap_or_else(|e| e.into_inner()).admit();
    match admitted {
        Some(0) => log::warn!("{}", message()),
        Some(n) => log::warn!("{} ({} similar lines suppressed)", message(), n),
        None => {}
    }
}

/// Size of `request` as a frame's plaintext, if that is over the frame limit.
fn oversize_request(request: &JsonRpcRequest) -> Option<usize> {
    let len = serde_json::to_vec(request).map_or(0, |bytes| bytes.len());
    (len > MAX_PLAINTEXT_LEN).then_some(len)
}

/// What one accepted connection's tasks need to know about it.
struct Session {
    peer_addr: SocketAddr,
    /// Hive-wide number for this connection, never reused.
    connection: u64,
    idle_timeout: Duration,
    debug: bool,
}

pub enum OutboundMessage {
    Request(JsonRpcRequest),
    Response(JsonRpcResponse),
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct ClientInfo {
    pub hostname: String,
    pub ip: String,
    pub version: String,
    /// By the wall clock, for display only.
    pub last_seen: i64,
    /// The same, for the heartbeat timeout: the wall clock may be set.
    #[serde(skip)]
    pub heard: Option<Instant>,
    pub status: ClientConnectionStatus,
    #[serde(skip)]
    pub outbound_tx: Option<tokio::sync::mpsc::Sender<OutboundMessage>>,
    /// The hive's number for the connection that registered this entry, so a
    /// closing connection updates only the entry it still owns.
    #[serde(skip)]
    pub connection: u64,
    /// Whether it registered with `CAPABILITY_ICS_DISPATCH_PORT`: as an
    /// ICS attacker it goes where the dispatch sends it (only such a client
    /// is sent an ICS dispatch).  Not listed, so clients.list is unchanged.
    #[serde(skip)]
    pub ics_dispatch_port: bool,
    /// Whether it registered with `CAPABILITY_CONFIRMED_CONNECTION` (only
    /// two such clients get a peer-to-peer dispatch).  Not listed either.
    #[serde(skip)]
    pub confirmed_connection: bool,
    /// Whether it registered with `CAPABILITY_TECHNIQUES_1_11` (only two such
    /// clients get a peer-to-peer dispatch of a technique that came with
    /// 1.11.0).  Not listed either.
    #[serde(skip)]
    pub techniques_1_11: bool,
}

impl Clone for ClientInfo {
    fn clone(&self) -> Self {
        ClientInfo {
            hostname: self.hostname.clone(),
            ip: self.ip.clone(),
            version: self.version.clone(),
            last_seen: self.last_seen,
            heard: self.heard,
            status: self.status.clone(),
            outbound_tx: self.outbound_tx.clone(),
            connection: self.connection,
            ics_dispatch_port: self.ics_dispatch_port,
            confirmed_connection: self.confirmed_connection,
            techniques_1_11: self.techniques_1_11,
        }
    }
}

impl std::fmt::Debug for ClientInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientInfo")
            .field("hostname", &self.hostname)
            .field("ip", &self.ip)
            .field("version", &self.version)
            .field("last_seen", &self.last_seen)
            .field("status", &self.status)
            .field("ics_dispatch_port", &self.ics_dispatch_port)
            .field("confirmed_connection", &self.confirmed_connection)
            .field("techniques_1_11", &self.techniques_1_11)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ClientConnectionStatus {
    Connected,
    Timeout,
    Disconnected,
}

pub struct VoltronServer {
    port: u16,
    clients: Arc<RwLock<HashMap<String, ClientInfo>>>,
    journal: Arc<Mutex<TechniqueJournal>>,
    dispatches: Dispatches,
    ready_timeout: Duration,
    /// How long a client that left has to come back, and after the hive's
    /// restart one that has not come back yet, before what waits for its
    /// result is settled without it.
    return_grace: Duration,
    restart_grace: Duration,
    psk: crate::voltron::PreSharedKey,
    limits: ConnectionLimits,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    heartbeat_timeout: Duration,
    heartbeat_check_interval: Duration,
    debug: bool,
}

impl VoltronServer {
    pub fn new_with_psk(
        psk: crate::voltron::PreSharedKey,
        journal: TechniqueJournal,
        debug: bool,
    ) -> Self {
        VoltronServer {
            port: 16969,
            clients: Arc::new(RwLock::new(HashMap::new())),
            journal: Arc::new(Mutex::new(journal)),
            dispatches: Arc::new(Mutex::new(HashMap::new())),
            ready_timeout: flow::READY_TIMEOUT,
            return_grace: flow::RETURN_GRACE,
            restart_grace: flow::RESTART_GRACE,
            psk,
            limits: ConnectionLimits::default(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
            heartbeat_timeout: HEARTBEAT_TIMEOUT,
            heartbeat_check_interval: HEARTBEAT_CHECK_INTERVAL,
            debug,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(
        mut self,
        limits: ConnectionLimits,
        handshake_timeout: Duration,
    ) -> Self {
        self.limits = limits;
        self.handshake_timeout = handshake_timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_ready_timeout(mut self, ready_timeout: Duration) -> Self {
        self.ready_timeout = ready_timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_graces(mut self, returning: Duration, after_restart: Duration) -> Self {
        self.return_grace = returning;
        self.restart_grace = after_restart;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_heartbeat_timeout(
        mut self,
        timeout: Duration,
        check_interval: Duration,
    ) -> Self {
        self.heartbeat_timeout = timeout;
        self.heartbeat_check_interval = check_interval;
        self
    }

    pub async fn start(&mut self) -> Result<(), VoltronError> {
        if self.debug {
            log::debug!(
                " Server startup - binding TCP listener on 0.0.0.0:{}",
                self.port
            );
        }

        let listener = TcpListener::bind(("0.0.0.0", self.port))
            .await
            .map_err(VoltronError::Io)?;

        log::info!(" Voltron server listening on 0.0.0.0:{}", self.port);

        self.serve(listener).await
    }

    /// Accept and serve connections on `listener` until the process ends.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), VoltronError> {
        if self.debug {
            log::debug!(
                " TCP listener configured: local_addr={:?}, limits={:?}, handshake deadline {:?}, \
                 idle deadline {:?}",
                listener.local_addr(),
                self.limits,
                self.handshake_timeout,
                self.idle_timeout
            );
        }

        let hive = Hive {
            clients: self.clients.clone(),
            journal: self.journal.clone(),
            dispatches: self.dispatches.clone(),
            ready_timeout: self.ready_timeout,
            return_grace: self.return_grace,
            joined: Arc::default(),
        };
        let debug = self.debug;
        let heartbeat_timeout = self.heartbeat_timeout;
        let heartbeat_check_interval = self.heartbeat_check_interval;
        hive.follow_on(self.restart_grace).await;

        let monitored = hive.clone();
        tokio::spawn(async move {
            if debug {
                log::debug!(" Heartbeat monitor thread started");
            }
            Self::heartbeat_monitor(monitored, heartbeat_timeout, heartbeat_check_interval, debug).await;
            if debug {
                log::debug!(" Heartbeat monitor thread exiting");
            }
        });

        let limiter = ConnectionLimiter::new(self.limits);
        let throttle: SharedThrottle = Arc::new(std::sync::Mutex::new(LogThrottle::new()));
        let mut next_connection: u64 = 0;

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    throttled_warn(&throttle, || format!(" Accept error: {}", e));
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };

            let admission = match limiter.try_admit(peer_addr.ip()) {
                Ok(admission) => admission,
                Err(refusal) => {
                    refuse(stream);
                    throttled_warn(&throttle, || {
                        format!(" Refused connection from {}: {}", peer_addr, refusal)
                    });
                    continue;
                }
            };

            if self.debug {
                log::debug!(
                    " Accepted connection from {}, spawning client handler",
                    peer_addr
                );
            }

            next_connection += 1;
            let session = Session {
                peer_addr,
                connection: next_connection,
                idle_timeout: self.idle_timeout,
                debug,
            };
            let hive = hive.clone();
            let handshake = Handshake::new(self.psk.clone(), debug)
                .with_timeout(self.handshake_timeout);
            let throttle = throttle.clone();

            tokio::spawn(async move {
                Self::handle_client(stream, session, admission, handshake, hive, throttle).await;
            });
        }
    }

    async fn handle_client(
        mut stream: TcpStream,
        session: Session,
        mut admission: Admission,
        handshake: Handshake,
        hive: Hive,
        throttle: SharedThrottle,
    ) {
        let peer_addr = session.peer_addr;
        let debug = session.debug;
        if debug {
            log::debug!(" [{}] Starting server-side handshake", peer_addr);
        }

        let result = tokio::select! {
            result = handshake.server_handshake(&mut stream) => result,
            _ = &mut admission.evicted => {
                throttled_warn(&throttle, || {
                    format!(
                        " [{}] Handshake dropped: its slot went to a newer connection (from its own \
                         address, which held as many as it may, or, the pool being full, from one \
                         holding fewer)",
                        peer_addr
                    )
                });
                return;
            }
        };
        let keys = match result {
            Ok(keys) => keys,
            Err(e) => {
                throttled_warn(&throttle, || {
                    format!(" [{}] Handshake rejected: {}", peer_addr, e)
                });
                return;
            }
        };
        admission.authenticated();

        log::info!(
            " [{}] Encrypted channel established (Voltron protocol v{})",
            peer_addr,
            VOLTRON_PROTOCOL_VERSION
        );

        let (sender, receiver) = keys.into_channel(debug);
        let (read_half, write_half) = tokio::io::split(stream);

        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel::<OutboundMessage>(100);

        let writer_handle = tokio::spawn(Self::writer_task(write_half, outbound_rx, sender, debug));

        Self::reader_task(read_half, receiver, hive, outbound_tx.clone(), session).await;

        if debug {
            log::debug!(
                " [{}] Reader task finished, aborting writer task",
                peer_addr
            );
        }

        writer_handle.abort();
        // The connection's slot is released when `admission` drops here.
    }

    async fn writer_task(
        mut write_half: WriteHalf<TcpStream>,
        mut outbound_rx: tokio::sync::mpsc::Receiver<OutboundMessage>,
        mut sender: FrameSender,
        debug: bool,
    ) {
        if debug {
            log::debug!(" Writer task started");
        }

        while let Some(message) = outbound_rx.recv().await {
            let bytes = match &message {
                OutboundMessage::Request(req) => serde_json::to_vec(req),
                OutboundMessage::Response(resp) => serde_json::to_vec(resp),
            };
            let bytes = match bytes {
                Ok(b) => b,
                Err(e) => {
                    log::error!(" Failed to serialise outbound message: {}", e);
                    continue;
                }
            };

            match sender.send(&mut write_half, &bytes).await {
                Ok(()) => {}
                Err(VoltronError::MessageTooLarge(n)) => {
                    log::error!(
                        " Outbound message of {} bytes exceeds the frame limit; not sent",
                        n
                    );
                    // A reply that cannot be framed becomes an error the
                    // requester can act on, rather than leaving it waiting
                    // for an answer that never comes.
                    if let OutboundMessage::Response(response) = &message {
                        let error = JsonRpcResponse::error(
                            -32603,
                            format!(
                                "Internal error: the reply is {} bytes, over the {} byte frame limit",
                                n, MAX_PLAINTEXT_LEN
                            ),
                            response.id.clone(),
                        );
                        let sent = match serde_json::to_vec(&error) {
                            Ok(bytes) => sender.send(&mut write_half, &bytes).await,
                            Err(e) => Err(VoltronError::Serialization(e)),
                        };
                        if let Err(e) = sent {
                            log::error!(" Failed to send message: {}", e);
                            break;
                        }
                    }
                }
                Err(e) => {
                    log::error!(" Failed to send message: {}", e);
                    break;
                }
            }
        }

        if debug {
            log::debug!(" Writer task exited");
        }
    }

    async fn reader_task(
        mut read_half: ReadHalf<TcpStream>,
        mut receiver: FrameReceiver,
        hive: Hive,
        outbound_tx: tokio::sync::mpsc::Sender<OutboundMessage>,
        session: Session,
    ) {
        let clients = hive.clients.clone();
        let peer_addr = session.peer_addr.to_string();
        let debug = session.debug;
        if debug {
            log::debug!(" [{}] Reader task started", peer_addr);
        }

        let mut client_hostname: Option<String> = None;
        // As this connection registered, to take the hostname back with.
        let mut own: Option<ClientInfo> = None;

        loop {
            let received =
                tokio::time::timeout(session.idle_timeout, receiver.recv(&mut read_half)).await;
            let plaintext = match received {
                Ok(Ok(data)) => data,
                Ok(Err(VoltronError::Io(e))) => {
                    log::info!(" [{}] Client disconnected: {}", peer_addr, e);
                    break;
                }
                Ok(Err(e)) => {
                    // Out-of-sequence, unauthenticated or oversize frame.
                    log::warn!(" [{}] Closing connection: {}", peer_addr, e);
                    break;
                }
                Err(_) => {
                    log::warn!(
                        " [{}] Closing connection: no frame for {} s (clients heartbeat every 30 s)",
                        peer_addr,
                        session.idle_timeout.as_secs_f32()
                    );
                    break;
                }
            };

            if debug {
                log::debug!(
                    " [{}] Received {} bytes (decrypted)",
                    peer_addr,
                    plaintext.len()
                );
            }

            let request: JsonRpcRequest = match serde_json::from_slice(&plaintext) {
                Ok(req) => req,
                Err(e) => {
                    log::error!(" [{}] Invalid JSON-RPC: {}", peer_addr, e);
                    continue;
                }
            };

            if debug {
                log::debug!(
                    " [{}] Received request: method={}, id={:?}",
                    peer_addr,
                    request.method,
                    request.id
                );
            }

            match request.method.as_str() {
                "client.register" => {
                    let params: RegisterParams = match request.params.as_ref() {
                        Some(p) => match serde_json::from_value(p.clone()) {
                            Ok(params) => params,
                            Err(e) => {
                                log::error!(" [{}] Invalid registration params: {}", peer_addr, e);
                                continue;
                            }
                        },
                        None => {
                            log::error!(" [{}] Missing registration params", peer_addr);
                            continue;
                        }
                    };

                    if debug {
                        log::debug!(" Registration request: hostname={}, ip={}, version={}, capabilities={:?}",
                            params.hostname, peer_addr, params.version, params.capabilities);
                    }

                    client_hostname = Some(params.hostname.clone());

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64;

                    let registered_with = |capability: &str| params.capabilities.iter().any(|c| c == capability);
                    let info = ClientInfo {
                        hostname: params.hostname.clone(),
                        ip: peer_addr.clone(),
                        version: params.version.clone(),
                        last_seen: now,
                        heard: Some(Instant::now()),
                        status: ClientConnectionStatus::Connected,
                        outbound_tx: Some(outbound_tx.clone()),
                        connection: session.connection,
                        ics_dispatch_port: registered_with(CAPABILITY_ICS_DISPATCH_PORT),
                        confirmed_connection: registered_with(CAPABILITY_CONFIRMED_CONNECTION),
                        techniques_1_11: registered_with(CAPABILITY_TECHNIQUES_1_11),
                    };

                    // What the client no longer runs (it restarted) is
                    // settled first, by what it says it runs: a dispatch
                    // sent to this connection is not in that list.  Its list
                    // says nothing of what another host with its hostname,
                    // joined on another connection, runs.
                    let running = params.running.clone().unwrap_or_default();
                    let ip = session.peer_addr.ip().to_canonical();
                    let (twins, theirs) = hive.join(session.connection, &params.hostname, ip, &running);
                    if !twins.is_empty() {
                        log::warn!(
                            " Two hosts have joined as '{}': {} now, and {} on a connection still open. Nothing more \
                             is dispatched to that name while both are here. Start each client with its own --hostname",
                            params.hostname,
                            peer_addr,
                            twins.join(", ")
                        );
                    }
                    hive.lose(
                        &params.hostname,
                        "its client joined the hive again without it (it was restarted, or never got the dispatch)",
                        |id| !running.iter().any(|r| r == id) && !theirs.contains(id),
                    )
                    .await;
                    own = Some(info.clone());
                    clients.write().await.insert(params.hostname.clone(), info);
                    hive.send_waiting(&params.hostname).await;
                    hive.stop_again(&params.hostname, &running).await;

                    log::info!(
                        " Client registered: {} ({}, SignalBench {})",
                        params.hostname,
                        peer_addr,
                        params.version
                    );

                    if debug {
                        log::debug!(
                            " Clients map now contains {} clients",
                            clients.read().await.len()
                        );
                    }

                    // Note: Response to registration is not implemented in async refactor
                    // Original client doesn't wait for registration response
                }
                "client.heartbeat" => {
                    let params: HeartbeatParams = match request.params.as_ref() {
                        Some(p) => match serde_json::from_value(p.clone()) {
                            Ok(params) => params,
                            Err(e) => {
                                log::error!(" [{}] Invalid heartbeat params: {}", peer_addr, e);
                                continue;
                            }
                        },
                        None => continue,
                    };

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64;

                    match clients.write().await.get_mut(&params.hostname) {
                        // Only the connection that registered the entry
                        // refreshes it, and it gets its dispatch channel back:
                        // the heartbeat monitor takes that away when it marks
                        // the entry Timeout, but leaves the connection open
                        // until IDLE_TIMEOUT, so an endpoint that speaks again
                        // in between is still reachable on it. Without this
                        // it was listed Connected while every dispatch to it
                        // was answered "dispatched" and dropped.
                        Some(client) if client.connection == session.connection => {
                            let elapsed = now - client.last_seen;

                            if debug {
                                log::debug!(
                                    " Heartbeat from {} (seq={}): last_seen updated from {} to {} \
                                     (elapsed={}s)",
                                    params.hostname,
                                    params.sequence,
                                    client.last_seen,
                                    now,
                                    elapsed
                                );
                            }

                            if client.status != ClientConnectionStatus::Connected {
                                log::info!(
                                    " Client {} is heartbeating again after {} s; dispatching \
                                     to it again",
                                    params.hostname,
                                    elapsed
                                );
                            }
                            client.last_seen = now;
                            client.heard = Some(Instant::now());
                            client.status = ClientConnectionStatus::Connected;
                            client.outbound_tx = Some(outbound_tx.clone());
                        }
                        // The hostname registered again on another connection
                        // (two endpoints share it), and that one is gone or
                        // silent: this one registered it too, and is alive,
                        // so it has the name again, and is the one that
                        // dispatches reach.
                        Some(client)
                            if client.status != ClientConnectionStatus::Connected
                                && own.as_ref().is_some_and(|o| o.hostname == params.hostname) =>
                        {
                            if let Some(own) = &own {
                                log::info!(
                                    " Client {} is {} again: the connection from {}, which took the name, is {:?}",
                                    params.hostname,
                                    peer_addr,
                                    client.ip,
                                    client.status
                                );
                                *client = ClientInfo { last_seen: now, heard: Some(Instant::now()), ..own.clone() };
                            }
                        }
                        // That connection owns the entry and dispatches go
                        // there, so this heartbeat must not list it Connected.
                        Some(_) if debug => {
                            log::debug!(
                                " [{}] Heartbeat for {} ignored: the hostname is registered on \
                                 another connection",
                                peer_addr,
                                params.hostname
                            );
                        }
                        _ => {}
                    }

                    if debug {
                        log::debug!(
                            " [{}] Notification received ({}), no response sent",
                            peer_addr,
                            request.method
                        );
                    }
                }
                "technique.result" => {
                    let params: TechniqueResultParams = match request.params.as_ref() {
                        Some(p) => match serde_json::from_value(p.clone()) {
                            Ok(p) => p,
                            Err(e) => {
                                log::error!(
                                    " [{}] Invalid technique.result params: {}",
                                    peer_addr,
                                    e
                                );
                                continue;
                            }
                        },
                        None => {
                            log::error!(" [{}] Missing technique.result params", peer_addr);
                            continue;
                        }
                    };

                    if debug {
                        log::debug!(
                            " [{}] Technique result: technique_id={}, status={:?}",
                            peer_addr,
                            params.technique_id,
                            params.status
                        );
                    }

                    let has_it = hive.on_result(&params, client_hostname.as_deref(), &peer_addr).await;
                    if params.ack && has_it {
                        let ack = JsonRpcRequest::notification(
                            METHOD_RESULT_ACK,
                            Some(serde_json::json!({"technique_id": params.technique_id, "role": params.role})),
                        );
                        let _ = outbound_tx.send(OutboundMessage::Request(ack)).await;
                    }
                }
                "technique.ready" => {
                    match request
                        .params
                        .as_ref()
                        .map(|p| serde_json::from_value::<TechniqueReadyParams>(p.clone()))
                    {
                        Some(Ok(ready)) => hive.on_ready(&ready, client_hostname.as_deref(), &peer_addr).await,
                        _ => log::error!(" [{}] Invalid technique.ready params", peer_addr),
                    }
                }
                METHOD_ACCEPTED => {
                    match request
                        .params
                        .as_ref()
                        .map(|p| serde_json::from_value::<TechniqueAcceptedParams>(p.clone()))
                    {
                        Some(Ok(said)) => {
                            let ip = session.peer_addr.ip();
                            hive.on_accepted(&said, client_hostname.as_deref(), ip, &peer_addr).await
                        }
                        _ => log::error!(" [{}] Invalid {} params", peer_addr, METHOD_ACCEPTED),
                    }
                }
                "technique.status" | "techniques.recent" => {
                    let response = hive.query(&request).await;
                    let _ = outbound_tx.send(OutboundMessage::Response(response)).await;
                }
                "clients.list" => {
                    if debug {
                        log::debug!(" [{}] Clients list request", peer_addr);
                    }

                    let clients_snapshot: Vec<ClientInfo> =
                        clients.read().await.values().cloned().collect();

                    #[derive(serde::Serialize)]
                    struct ClientListResult {
                        clients: Vec<ClientInfo>,
                    }

                    let result = ClientListResult {
                        clients: clients_snapshot,
                    };

                    let response = JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        result: Some(serde_json::to_value(&result).unwrap()),
                        error: None,
                        id: request.id.clone(),
                    };

                    if outbound_tx
                        .send(OutboundMessage::Response(response))
                        .await
                        .is_ok()
                    {
                        if debug {
                            log::debug!(
                                " [{}] Sent clients.list response: {} clients",
                                peer_addr,
                                result.clients.len()
                            );
                        }
                    }
                }
                "technique.run" => {
                    let params: RunTechniqueParams = match request.params.as_ref() {
                        Some(p) => match serde_json::from_value(p.clone()) {
                            Ok(params) => params,
                            Err(e) => {
                                log::error!(" [{}] Invalid technique.run params: {}", peer_addr, e);

                                let error_response = JsonRpcResponse {
                                    jsonrpc: "2.0".to_string(),
                                    result: None,
                                    error: Some(JsonRpcError {
                                        code: -32602,
                                        message: format!("Invalid params: {}", e),
                                        data: None,
                                    }),
                                    id: request.id.clone(),
                                };

                                let _ = outbound_tx
                                    .send(OutboundMessage::Response(error_response))
                                    .await;
                                continue;
                            }
                        },
                        None => {
                            log::error!(" [{}] Missing technique.run params", peer_addr);
                            continue;
                        }
                    };

                    if debug {
                        log::debug!(
                            " Technique run request: technique={}, attacker={}, victim={:?}",
                            params.technique,
                            params.attacker,
                            params.victim
                        );
                    }

                    let response = hive.run(&params, &peer_addr, request.id.clone()).await;
                    let _ = outbound_tx.send(OutboundMessage::Response(response)).await;
                }
                "technique.ack" | "cleanup.response" => {
                    if debug {
                        log::debug!(" [{}] {} received", peer_addr, request.method);
                    }
                }
                _ => {
                    log::warn!(" [{}] Unknown method: {}", peer_addr, request.method);
                    if let Some(id) = request.id.clone() {
                        let response = JsonRpcResponse::error(
                            -32601,
                            format!("Method not found: {}", request.method),
                            Some(id),
                        );
                        let _ = outbound_tx.send(OutboundMessage::Response(response)).await;
                    }
                }
            }
        }

        if let Some(hostname) = client_hostname {
            // What was dispatched on this connection waits for its client to
            // be back, whoever has the hostname by now.
            hive.joined(|j| j.connections.remove(&session.connection));
            hive.await_return(hostname.clone(), session.connection);
            // The entry may belong to a newer connection by now (the client
            // reconnected and registered again before this one was reaped);
            // only the connection that owns it may mark it disconnected.
            let mut clients = clients.write().await;
            match clients.get_mut(&hostname) {
                Some(client) if client.connection == session.connection => {
                    client.status = ClientConnectionStatus::Disconnected;
                    client.outbound_tx = None;
                    log::info!(" Client {} disconnected", hostname);
                }
                _ => log::info!(
                    " [{}] Earlier connection of {} closed; it registered again on a newer one",
                    peer_addr,
                    hostname
                ),
            }
        }

        if debug {
            log::debug!(" [{}] Reader task exited", peer_addr);
        }
    }

    async fn heartbeat_monitor(
        hive: Hive,
        timeout: Duration,
        check_interval: Duration,
        debug: bool,
    ) {
        let timeout_secs = timeout.as_secs();
        let mut interval = tokio::time::interval(check_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            interval.tick().await;

            let mut silent = Vec::new();
            let mut clients_guard = hive.clients.write().await;
            let client_count = clients_guard.len();

            if debug {
                log::debug!(
                    " Heartbeat monitor check: {} clients registered, threshold={}s",
                    client_count,
                    timeout_secs
                );
            }

            for (hostname, client) in clients_guard.iter_mut() {
                // Not by last_seen: the hive's clock set forward by a
                // minute (NTP, a resumed VM) timed every client out.
                let silence = client.heard.map_or(Duration::ZERO, |heard| heard.elapsed());
                let age = silence.as_secs();

                if debug {
                    log::debug!(
                        " Client {} last_seen={}s ago, status={:?}",
                        hostname,
                        age,
                        client.status
                    );
                }

                if silence > timeout
                    && client.status == ClientConnectionStatus::Connected
                {
                    log::warn!(
                        " Client {} heartbeat timeout ({}s > {}s)",
                        hostname,
                        age,
                        timeout_secs
                    );
                    client.status = ClientConnectionStatus::Timeout;
                    client.outbound_tx = None;

                    silent.push((hostname.clone(), client.connection));
                }

                if age > 30
                    && age < timeout_secs
                    && client.status == ClientConnectionStatus::Connected
                {
                    if debug {
                        log::debug!(
                            " Client {} approaching timeout ({}s > 30s warning threshold)",
                            hostname,
                            age
                        );
                    }
                }
            }
            drop(clients_guard);
            let why = format!("no heartbeat from its client for {timeout_secs} s");
            for (hostname, connection) in silent {
                hive.lose_on(&hostname, &why, connection).await;
            }
        }
    }

    #[allow(dead_code)]
    pub async fn get_clients(&self) -> Vec<ClientInfo> {
        self.clients.read().await.values().cloned().collect()
    }
}

/// What every connection's tasks share: the endpoints, the journal, and the
/// peer-to-peer dispatches the hive follows to their verdict.
#[derive(Clone)]
struct Hive {
    clients: Arc<RwLock<HashMap<String, ClientInfo>>>,
    journal: Arc<Mutex<TechniqueJournal>>,
    dispatches: Dispatches,
    ready_timeout: Duration,
    return_grace: Duration,
    joined: Arc<std::sync::Mutex<Joined>>,
}

/// Which connection is whose, as two hosts may have one hostname (a cloned
/// VM, `localhost`): the hostname and address each open connection
/// registered with, and the connection each dispatch that has no result yet
/// was sent on, by its ID and the hostname of its end.
#[derive(Default)]
struct Joined {
    connections: HashMap<u64, (String, IpAddr)>,
    sent: HashMap<(String, String), u64>,
}

/// The ends of a peer-to-peer dispatch, as technique.run found them.
struct IcsEnds {
    technique_id: String,
    /// The technique's ID as the hive resolved the name or ID it was given.
    attack_id: String,
    group_id: String,
    attacker_addr: String,
    attacker_version: String,
    /// The attacker registered with `CAPABILITY_ICS_DISPATCH_PORT`.
    attacker_ics_dispatch_port: bool,
    /// Each end registered with `CAPABILITY_CONFIRMED_CONNECTION`.
    attacker_confirms: bool,
    victim_confirms: bool,
    /// Each end registered with `CAPABILITY_TECHNIQUES_1_11`.
    attacker_knows_1_11: bool,
    victim_knows_1_11: bool,
    victim: String,
    victim_addr: String,
    victim_version: String,
    victim_connection: u64,
    victim_tx: tokio::sync::mpsc::Sender<OutboundMessage>,
    /// Where the attacker goes (`flow::target_of`).
    target: String,
}

/// The state a dispatch with no victim ends in, by its attacker's status, and
/// that status for the log.
fn state_of(status: &ExecutionStatus) -> (TechniqueState, &'static str) {
    match status {
        ExecutionStatus::Success => (TechniqueState::Done, "SUCCESS"),
        ExecutionStatus::Partial => (TechniqueState::Done, "PARTIAL"),
        ExecutionStatus::Failed => (TechniqueState::Failed, "FAILED"),
        ExecutionStatus::Aborted => (TechniqueState::Aborted, "ABORTED"),
    }
}

fn has_ended(r: &TechniqueRecord) -> bool {
    matches!(r.state, TechniqueState::Done | TechniqueState::Failed | TechniqueState::Aborted)
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Attacker => "attacker",
        Role::Victim => "victim",
    }
}

/// A role's result as the journal keeps it, back as it was reported.
fn journaled(id: &str, role: Role, json: Option<&str>) -> Option<TechniqueResultParams> {
    let kept: serde_json::Value = serde_json::from_str(json?).ok()?;
    serde_json::from_value(serde_json::json!({
        "technique_id": id, "status": kept["status"], "artifacts": [], "telemetry": kept["telemetry"],
        "error": kept["error"], "role": role,
    }))
    .ok()
}

/// A journaled peer-to-peer dispatch as the hive followed it, with the
/// results that are in.
fn followed(r: &TechniqueRecord) -> Option<IcsDispatch> {
    let mut d: IcsDispatch = serde_json::from_str(r.dispatch.as_deref()?).ok()?;
    d.attacker_result = journaled(&r.id, Role::Attacker, r.attacker_result.as_deref());
    d.victim_result = journaled(&r.id, Role::Victim, r.victim_result.as_deref());
    Some(d)
}

fn dispatch_status(r: TechniqueRecord) -> DispatchStatus {
    let parse = |j: Option<String>| j.and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok());
    DispatchStatus {
        technique_id: r.id,
        technique: r.technique,
        state: r.state.to_string().to_string(),
        attacker: r.attacker,
        victim: r.victim,
        created_at: r.created_at.or(r.started_at),
        completed_at: r.completed_at,
        error: r.error,
        attacker_result: parse(r.attacker_result),
        victim_result: parse(r.victim_result),
        verdict: r.verdict,
        verdict_reason: r.verdict_reason,
        target: r.target,
    }
}

/// Said of an outcome given by a result that came after it was given up on.
const RETURNED: &str = " (its client returned with the result)";

/// A reason of at most `max` characters, cut between two words: the first half
/// of an address (10.200.30.10 of 10.200.30.101) would name another host.
fn brief(reason: &str, max: usize) -> String {
    let Some((end, _)) = reason.char_indices().nth(max) else {
        return reason.to_string();
    };
    let end = reason[..end].rfind(' ').unwrap_or(end);
    format!("{} ...", &reason[..end])
}

/// The outcome of a dispatch with no victim, by its attacker's first result:
/// its row and whether it had been given up on.  None if it had ended (it was
/// aborted): that stays.
fn settle_lone(
    journal: &mut TechniqueJournal,
    params: &TechniqueResultParams,
) -> Result<Option<(TechniqueRecord, bool)>, JournalError> {
    let Some(r) = journal.get_record(&params.technique_id)? else {
        return Ok(None);
    };
    let was_lost = r.lost.as_deref() == Some(role_name(Role::Attacker));
    if has_ended(&r) && !was_lost {
        return Ok(None);
    }
    let why = params.error.as_deref().map(|e| format!("attacker: {e}"));
    journal.settle_run(&r.id, state_of(&params.status).0, why.as_deref(), None)?;
    Ok(Some((r, was_lost)))
}

/// Log that outcome.
fn said(r: &TechniqueRecord, params: &TechniqueResultParams, was_lost: bool) {
    let said = params
        .error
        .as_deref()
        .or_else(|| params.telemetry.get("message").and_then(|m| m.as_str()))
        .unwrap_or("no reason given");
    let line = format!(
        " Technique {} {} on {} (target: {}): {}{} -- {}",
        r.id,
        r.technique,
        r.attacker.as_deref().unwrap_or("-"),
        r.target.as_deref().unwrap_or("-"),
        state_of(&params.status).1,
        if was_lost { RETURNED } else { "" },
        said.chars().take(1000).collect::<String>().escape_debug()
    );
    if matches!(params.status, ExecutionStatus::Success) {
        log::info!("{line}");
    } else {
        log::warn!("{line}");
    }
}

impl Hive {
    fn joined<R>(&self, f: impl FnOnce(&mut Joined) -> R) -> R {
        f(&mut self.joined.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `connection`, from `ip`, registered as `host`, running `running`: the
    /// addresses of other hosts joined under that name, and what those run.
    fn join(&self, connection: u64, host: &str, ip: IpAddr, running: &[String]) -> (Vec<String>, HashSet<String>) {
        self.joined(|j| {
            j.connections.insert(connection, (host.to_string(), ip));
            for id in running {
                j.sent.insert((id.clone(), host.to_string()), connection);
            }
            // One from the same address is this client's earlier connection,
            // which the hive has not seen close.
            let twins: HashMap<u64, IpAddr> = j
                .connections
                .iter()
                .filter(|(_, (h, at))| h == host && *at != ip)
                .map(|(c, (_, at))| (*c, *at))
                .collect();
            let theirs = j
                .sent
                .iter()
                .filter(|((_, h), c)| h == host && twins.contains_key(c))
                .map(|((id, _), _)| id.clone())
                .collect();
            (twins.values().map(IpAddr::to_string).collect(), theirs)
        })
    }

    /// The addresses of the hosts joined as `host` now, if there are two.
    fn twins(&self, host: &str) -> Option<String> {
        let mut at: Vec<String> =
            self.joined(|j| j.connections.values().filter(|(h, _)| h == host).map(|(_, ip)| ip.to_string()).collect());
        at.sort();
        at.dedup();
        (at.len() > 1).then(|| at.join(" and "))
    }

    /// Dispatch `id` goes to its end `host` on `connection`.
    fn sent_on(&self, id: &str, host: &str, connection: u64) {
        self.joined(|j| j.sent.insert((id.to_string(), host.to_string()), connection));
    }

    /// `host` has reported dispatch `id`, or is given up on.
    fn sent_no_more(&self, id: &str, host: &str) {
        self.joined(|j| j.sent.remove(&(id.to_string(), host.to_string())));
    }

    /// `lose`, for what `host` was sent on `connection` (or what is not known
    /// to have been sent on any).
    async fn lose_on(&self, host: &str, why: &str, connection: u64) {
        self.lose(host, why, |id| {
            self.joined(|j| j.sent.get(&(id.to_string(), host.to_string())).is_none_or(|c| *c == connection))
        })
        .await
    }

    /// technique.run: the dispatch, or why it was refused (nothing ran).
    /// With no victim the attacker alone runs the technique, as standalone:
    /// against the sinkhole.  With one, peer to peer (`ics_run`).
    async fn run(&self, params: &RunTechniqueParams, peer: &str, id: Option<serde_json::Value>) -> JsonRpcResponse {
        let refused = |code: i32, why: String| {
            log::warn!(" [{}] technique.run of {} refused: {}", peer, params.technique, why);
            JsonRpcResponse::error(code, why, id.clone())
        };
        // Every parameter as text, as the clients take them, or nothing
        // runs: a client that could not take one ran on its defaults.
        let params = &match technique_params(params.params.as_ref()) {
            Ok(given) => RunTechniqueParams {
                params: params.params.as_ref().map(|_| serde_json::json!(given)),
                ..params.clone()
            },
            Err(why) => return refused(-32602, format!("Invalid params: {why} -- nothing was run")),
        };
        // Its ID as resolved (the operator may name it), which says its
        // service and so the service's own port.
        let info = crate::techniques::get_technique_by_id_or_name(&params.technique).map(|t| t.info());
        if let Some(victim) = &params.victim {
            let why = flow::victim_refusal(&params.technique, info.as_ref())
                .or_else(|| flow::two_targets(victim, params.params.as_ref()));
            if let Some(why) = why {
                return refused(-32602, why);
            }
        }
        // Which of two hosts with one hostname is meant, nobody can say.
        for name in std::iter::once(&params.attacker).chain(&params.victim) {
            if let Some(both) = self.twins(name) {
                return refused(
                    -32004,
                    format!(
                        "dispatch refused: two hosts have joined as '{name}' ({both}), and either could run it -- start \
                         each client with its own --hostname (one that is gone is dropped within {} s)",
                        IDLE_TIMEOUT.as_secs()
                    ),
                );
            }
        }
        let (attacker, victim) = {
            let clients = self.clients.read().await;
            (
                clients.get(&params.attacker).cloned(),
                params.victim.as_ref().map(|v| (v.clone(), clients.get(v).cloned())),
            )
        };
        let Some(attacker) = attacker else {
            return refused(-32001, format!("Attacker client '{}' not found", params.attacker));
        };
        let live = |c: &ClientInfo| c.outbound_tx.clone().filter(|_| c.status == ClientConnectionStatus::Connected);
        let target = flow::target_of(info.as_ref(), params.victim.as_deref(), params.params.as_ref());
        let technique_id = uuid::Uuid::new_v4().to_string();
        let group_id = uuid::Uuid::new_v4().to_string();
        if let (Some((victim_name, victim)), Some(info)) = (victim, info) {
            let Some(victim) = victim else {
                return refused(-32001, format!("Victim client '{victim_name}' not found"));
            };
            // Both ends must be on the hive now: the attacker never goes
            // before the victim's device listens.
            let (Some(_), Some(victim_tx)) = (live(&attacker), live(&victim)) else {
                let (end, name, status) = if live(&attacker).is_none() {
                    ("attacker", &params.attacker, &attacker.status)
                } else {
                    ("victim", &victim_name, &victim.status)
                };
                return refused(
                    -32004,
                    format!(
                        "{} refused: the {end} {name} is not connected to the hive ({status:?}); it is made only when \
                         both ends are, the victim's device first",
                        flow::kind(&info.id).1,
                    ),
                );
            };
            let ends = IcsEnds {
                technique_id,
                attack_id: info.id,
                group_id,
                attacker_addr: attacker.ip,
                attacker_version: attacker.version,
                attacker_ics_dispatch_port: attacker.ics_dispatch_port,
                attacker_confirms: attacker.confirmed_connection,
                victim_confirms: victim.confirmed_connection,
                attacker_knows_1_11: attacker.techniques_1_11,
                victim_knows_1_11: victim.techniques_1_11,
                victim: victim_name,
                victim_addr: victim.ip,
                victim_version: victim.version,
                victim_connection: victim.connection,
                victim_tx,
                target,
            };
            return self.ics_run(params, ends, id).await;
        }
        let Some(attacker_tx) = live(&attacker) else {
            return refused(
                -32004,
                format!(
                    "dispatch refused: the attacker {} is not connected to the hive ({:?})",
                    params.attacker, attacker.status
                ),
            );
        };
        let execute = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "execute_technique".to_string(),
            params: Some(serde_json::json!({
                "technique_id": technique_id,
                "technique": params.technique,
                "role": "attacker",
                "params": params.params.clone().unwrap_or(serde_json::json!({})),
                "group_id": group_id,
            })),
            id: None,
        };
        // The forwarded request is larger than the one received (two ids and
        // a role); one that cannot be framed would be dropped by the writer
        // after "dispatched" was sent.
        if let Some(len) = oversize_request(&execute) {
            return refused(
                -32602,
                format!(
                    "Invalid params: the dispatched request would be {} bytes, over the {} byte frame limit; send \
                     smaller params",
                    len, MAX_PLAINTEXT_LEN
                ),
            );
        }
        self.sent_on(&technique_id, &params.attacker, attacker.connection);
        {
            let mut j = self.journal.lock().await;
            let kept = j
                .add_dispatch(&technique_id, &params.technique, Some(&group_id), Some(&params.attacker), None)
                .and_then(|()| j.set_target(&technique_id, &target))
                .and_then(|()| j.update_state(&technique_id, TechniqueState::Dispatched));
            if let Err(e) = kept {
                return refused(-32003, format!("Failed to create journal entry: {}", e));
            }
        }
        log::info!(
            " Technique {} dispatched: {} (attacker={}, target: {})",
            technique_id,
            params.technique,
            params.attacker,
            target
        );
        if attacker_tx.send(OutboundMessage::Request(execute)).await.is_err() {
            let why = "Failed to dispatch technique to attacker - connection closed";
            let settled =
                self.journal.lock().await.settle_run(&technique_id, TechniqueState::Failed, Some(why), None);
            if let Err(e) = settled {
                log::error!(" Failed to journal the outcome of {}: {}", technique_id, e);
            }
            return refused(-32004, why.to_string());
        }
        let result = RunTechniqueResult {
            technique_id,
            group_id,
            status: "dispatched".to_string(),
            attacker_result: None,
            victim_result: None,
            verdict_pending: false,
            target: Some(target),
        };
        JsonRpcResponse::success(serde_json::to_value(&result).unwrap_or_default(), id)
    }

    /// technique.run of an ICS technique, a malware check-in, or a lateral
    /// movement one with a victim's half (`flow::is_lateral`), with a victim:
    /// the victim's device first (with the attacker's address); the attacker's dispatch waits
    /// for its `technique.ready`.
    async fn ics_run(
        &self,
        params: &RunTechniqueParams,
        ends: IcsEnds,
        id: Option<serde_json::Value>,
    ) -> JsonRpcResponse {
        let (a_dispatch, dispatch) = flow::kind(&ends.attack_id);
        let ip = |addr: &str| addr.parse::<SocketAddr>().ok().map(|a| a.ip());
        let (Some(attacker_ip), Some(victim_ip)) = (ip(&ends.attacker_addr), ip(&ends.victim_addr)) else {
            return JsonRpcResponse::error(
                -32602,
                format!(
                    "{dispatch} refused: the hive does not know the address of {} ({}) or {} ({})",
                    params.attacker, ends.attacker_addr, ends.victim, ends.victim_addr
                ),
                id,
            );
        };
        if params.attacker == ends.victim || flow::same_address(attacker_ip, victim_ip) {
            // Two clients may be two hosts all the same: something on the
            // way to the hive has put its own address in place of theirs.
            let one = if params.attacker == ends.victim {
                "are one host"
            } else {
                "reach the server from one address: they are one host, or something on the way (a proxy, source NAT) \
                 has replaced their own addresses"
            };
            return JsonRpcResponse::error(
                -32005,
                format!(
                    "{dispatch} refused: the attacker {} ({}) and the victim {} ({}) {one} -- {a_dispatch} \
                     proves a path between two hosts, and a device serving its own address would serve any process \
                     on it",
                    params.attacker, attacker_ip, ends.victim, victim_ip
                ),
                id,
            );
        }
        if let Some(end) = flow::loopback_mismatch(attacker_ip, victim_ip) {
            let (name, addr) = if end == "the attacker" {
                (&params.attacker, attacker_ip)
            } else {
                (&ends.victim, victim_ip)
            };
            return JsonRpcResponse::error(
                -32005,
                format!(
                    "{dispatch} refused: {end} {name} joined the hive over loopback ({addr}), so its address on \
                     the other end's network is unknown -- start its client with --server <the hive's network \
                     address>:16969"
                ),
                id,
            );
        }
        // The service's own port, from the technique as resolved (not the
        // name or ID as typed): the verdict tells it from the fallback.
        let Some(service_port) = flow::service_port(&ends.attack_id) else {
            return JsonRpcResponse::error(
                -32602,
                format!(
                    "{dispatch} refused: the technique {} ({}) names no service the device answers",
                    params.technique, ends.attack_id
                ),
                id,
            );
        };
        // Only an attacker that goes where it is sent: an older one ignores
        // the port the victim's device listens on and goes to the service's
        // own -- to whatever holds it when the device could not (its
        // fallback, 102/502 in use or not bindable), so its state changes
        // would reach that, not the device.  Refused before the victim is
        // dispatched, so nothing listens for it.
        if !ends.attacker_ics_dispatch_port {
            return JsonRpcResponse::error(
                -32005,
                format!(
                    "{dispatch} refused: the attacker {} (SignalBench {}) did not register with the '{}' \
                     capability: a SignalBench older than the ICS device role ignores the port the victim's device \
                     listens on and would go to {}:{}, to whatever holds that port -- upgrade its client",
                    params.attacker,
                    ends.attacker_version.chars().take(64).collect::<String>(),
                    CAPABILITY_ICS_DISPATCH_PORT,
                    victim_ip,
                    service_port
                ),
                id,
            );
        }
        // Only two ends that confirm the connection: an older attacker sends
        // without waiting, an older victim never says what it accepted.  A
        // port forward on the way would hand the technique to whatever is
        // behind it.  Refused before the victim is told anything, too.
        let shown = |end: &str, name: &str, version: &str| {
            format!("the {end} {name} (SignalBench {})", version.chars().take(64).collect::<String>())
        };
        let without = |attacker_has: bool, victim_has: bool| {
            let mut old = Vec::new();
            if !attacker_has {
                old.push(shown("attacker", &params.attacker, &ends.attacker_version));
            }
            if !victim_has {
                old.push(shown("victim", &ends.victim, &ends.victim_version));
            }
            old
        };
        let old = without(ends.attacker_confirms, ends.victim_confirms);
        if !old.is_empty() {
            return JsonRpcResponse::error(
                -32005,
                format!(
                    "{dispatch} refused: {} did not register with the '{}' capability: with an older \
                     SignalBench at either end nobody checks that the attacker's connection reached the victim's device \
                     before the technique is sent, and a port forward would take it to other equipment -- nothing \
                     was run; upgrade the client",
                    old.join(" and "),
                    CAPABILITY_CONFIRMED_CONNECTION
                ),
                id,
            );
        }
        // Nor a technique that one of the two does not know: the other would
        // listen, or be refused, for nothing.
        let old = without(ends.attacker_knows_1_11, ends.victim_knows_1_11);
        if flow::came_with_1_11(&ends.attack_id) && !old.is_empty() {
            return JsonRpcResponse::error(
                -32005,
                format!(
                    "{dispatch} refused: {} {} not know {} -- nothing was run; upgrade the client",
                    old.join(" and "),
                    if old.len() == 1 { "does" } else { "do" },
                    ends.attack_id
                ),
                id,
            );
        }
        if self.dispatches.lock().await.len() >= flow::MAX_IN_FLIGHT {
            return JsonRpcResponse::error(
                -32006,
                format!("{dispatch} refused: {} peer-to-peer dispatches are in flight", flow::MAX_IN_FLIGHT),
                id,
            );
        }
        let technique_params = params.params.clone().unwrap_or(serde_json::json!({}));
        let victim_execute = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "execute_technique".to_string(),
            params: Some(serde_json::json!({
                "technique_id": ends.technique_id,
                "technique": params.technique,
                "role": "victim",
                "params": technique_params,
                "group_id": ends.group_id,
                "attacker_ip": attacker_ip.to_string(),
                "attacker_hostname": params.attacker,
                "own_ip": victim_ip.to_string(),
                "device_deadline_secs": flow::device_deadline(&ends.attack_id).as_secs(),
            })),
            id: None,
        };
        let attacker_params = serde_json::json!({
            "technique_id": ends.technique_id,
            "technique": params.technique,
            "role": "attacker",
            "params": technique_params,
            "group_id": ends.group_id,
            "victim_ip": victim_ip.to_string(),
            "victim_hostname": ends.victim,
        });
        let mut largest = attacker_params.clone();
        largest["target_port"] = serde_json::json!(u16::MAX);
        largest["target_ports"] = serde_json::json!(vec![u16::MAX; MAX_LEGS]);
        let largest = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "execute_technique".to_string(),
            params: Some(largest),
            id: None,
        };
        if let Some(len) = [&victim_execute, &largest].into_iter().find_map(oversize_request) {
            return JsonRpcResponse::error(
                -32602,
                format!(
                    "Invalid params: the dispatched request would be {} bytes, over the {} byte frame limit; send \
                     smaller params",
                    len, MAX_PLAINTEXT_LEN
                ),
                id,
            );
        }
        let d = IcsDispatch {
            technique_id: ends.technique_id.clone(),
            technique: params.technique.clone(),
            attack_id: ends.attack_id.clone(),
            service_port,
            attacker: params.attacker.clone(),
            victim: ends.victim.clone(),
            attacker_ip,
            victim_ip,
            port: None,
            listen: None,
            more_listen: vec![],
            attacker_request: Some(attacker_params),
            accepted: None,
            more_accepted: vec![],
            attacker_result: None,
            victim_result: None,
        };
        self.sent_on(&ends.technique_id, &ends.victim, ends.victim_connection);
        {
            let mut j = self.journal.lock().await;
            let kept = j
                .add_dispatch(
                    &ends.technique_id,
                    &params.technique,
                    Some(&ends.group_id),
                    Some(&params.attacker),
                    Some(&ends.victim),
                )
                .and_then(|()| j.set_target(&ends.technique_id, &ends.target))
                .and_then(|()| j.set_dispatch(&ends.technique_id, &serde_json::to_string(&d)?))
                .and_then(|()| j.update_state(&ends.technique_id, TechniqueState::Dispatched));
            if let Err(e) = kept {
                return JsonRpcResponse::error(-32003, format!("Failed to create journal entry: {}", e), id);
            }
        }
        self.dispatches.lock().await.insert(ends.technique_id.clone(), d);
        if ends
            .victim_tx
            .send(OutboundMessage::Request(victim_execute))
            .await
            .is_err()
        {
            let why = "the victim could not be reached (its connection closed)";
            self.conclude(&ends.technique_id, flow::Verdict::NotProven, why).await;
            return JsonRpcResponse::error(
                -32004,
                "Failed to dispatch technique to victim - connection closed".to_string(),
                id,
            );
        }
        log::info!(
            " Technique {} {} (target: {}): dispatched to the victim {} ({}) first; the attacker {} ({}) follows \
             when its device listens",
            ends.technique_id,
            params.technique,
            ends.target,
            ends.victim,
            victim_ip,
            params.attacker,
            attacker_ip
        );
        self.follow(&ends.technique_id, self.ready_timeout, flow::device_deadline(&ends.attack_id));
        let result = RunTechniqueResult {
            technique_id: ends.technique_id,
            group_id: ends.group_id,
            status: "dispatched to the victim; the attacker follows when its device listens".to_string(),
            attacker_result: None,
            victim_result: None,
            verdict_pending: true,
            target: Some(ends.target),
        };
        JsonRpcResponse::success(serde_json::to_value(&result).unwrap_or_default(), id)
    }

    /// The bounds of a followed dispatch: `ready_wait` for the victim's
    /// device to listen (and the attacker to be sent), then the device's
    /// deadline (`serves`) and the grace for the results.
    fn follow(&self, id: &str, ready_wait: Duration, serves: Duration) {
        let (hive, tid) = (self.clone(), id.to_string());
        tokio::spawn(async move {
            tokio::time::sleep(ready_wait).await;
            // Still waiting for the victim's device (checked and settled
            // under one lock, so a ready that comes now is not lost).
            hive.settle_when(&tid, true, |d| d.attacker_request.is_some()).await;
            if hive.dispatches.lock().await.contains_key(&tid) {
                tokio::time::sleep(serves + flow::RESULT_GRACE).await;
                hive.settle(&tid, true).await;
            }
        });
    }

    /// At the hive's start: follow on what an earlier hive left unfinished.
    /// The clients still run it and join again (each saying what it runs);
    /// what waits for one that does not within `grace` is settled, as is a
    /// row that cannot be followed.
    async fn follow_on(&self, grace: Duration) {
        let rows = match self.journal.lock().await.unfinished() {
            Ok(rows) => rows,
            Err(e) => {
                log::error!(" Cannot read what the journal left unfinished: {}", e);
                return;
            }
        };
        // One of 1.9.0's names no client, so none can be waited for; one with
        // its attacker's result (the hive stopped before it settled it) waits
        // for nothing.
        let (rows, done): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .partition(|r| r.attacker.is_some() && (r.victim.is_some() || r.attacker_result.is_none()));
        for r in done {
            let why = "an earlier SignalBench recorded neither its outcome nor which client ran it";
            self.settled_by_its_result(&r.id, why, None).await;
        }
        if rows.is_empty() {
            return;
        }
        log::info!(" {} dispatch(es) from before this hive's start have no outcome yet: waiting for their clients", rows.len());
        let mut hosts: Vec<String> = Vec::new();
        for r in rows {
            hosts.extend(r.attacker.clone());
            if r.victim.is_none() {
                continue;
            }
            hosts.extend(r.victim.clone());
            match followed(&r) {
                Some(mut d) => {
                    // The attacker was not sent yet, and whether the victim's
                    // device still listens is not known: something else may
                    // have its address and port by now.  The attacker goes
                    // when the victim says again that it listens (its client
                    // does, joining again, while the device is there).
                    if d.attacker_request.is_some() {
                        d.listen = None;
                        d.more_listen.clear();
                    }
                    let serves = flow::device_deadline(&d.attack_id);
                    self.dispatches.lock().await.insert(r.id.clone(), d);
                    self.follow(&r.id, grace + self.ready_timeout, serves);
                    self.settle(&r.id, false).await;
                }
                None => {
                    let why = "the hive restarted, and the journal does not say how to follow this dispatch on";
                    self.settled_without_verdict(&r, why).await;
                }
            }
        }
        hosts.sort();
        hosts.dedup();
        let hive = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            for host in hosts {
                let back = hive.clients.read().await.contains_key(&host);
                // One that came back and left again has its own timer.
                if !back {
                    let why = format!("the hive restarted and its client did not return within {} s", grace.as_secs_f32());
                    hive.lose(&host, &why, |_| true).await;
                }
            }
        });
    }

    /// The unfinished dispatch `id`, which has no victim and waits for nothing
    /// more: settled by its attacker's result if the journal has it, else
    /// FAILED (`why`).
    async fn settled_by_its_result(&self, id: &str, why: &str, lost: Option<Role>) {
        let mut journal = self.journal.lock().await;
        let Some(r) = journal.get_record(id).ok().flatten().filter(|r| !has_ended(r)) else {
            return;
        };
        let settled = match journaled(id, Role::Attacker, r.attacker_result.as_deref()) {
            Some(result) => {
                let (state, went) = state_of(&result.status);
                log::info!(" Technique {} {}: {went}, by the result the journal has", id, r.technique);
                let error = r.error.or(result.error.map(|e| format!("attacker: {e}")));
                journal.settle_run(id, state, error.as_deref(), None)
            }
            None => {
                log::warn!(" Technique {} {}: FAILED -- {}", id, r.technique, why);
                journal.settle_run(id, TechniqueState::Failed, Some(why), lost.map(role_name))
            }
        };
        if let Err(e) = settled {
            log::error!(" Failed to journal the outcome of {}: {}", id, e);
        }
    }

    /// A journaled dispatch with a victim that has no `dispatch` to follow.
    async fn settled_without_verdict(&self, r: &TechniqueRecord, why: &str) {
        log::warn!(" Technique {} {}: NOT PROVEN -- {}", r.id, r.technique, why);
        let label = flow::Verdict::NotProven.label();
        if let Err(e) = self.journal.lock().await.settle_verdict(&r.id, label, TechniqueState::Failed, why, None) {
            log::error!(" Failed to journal the verdict of {}: {}", r.id, e);
        }
    }

    /// `host`'s connection `connection` closed: unless its client is back
    /// within the grace (what it still runs is then known by its new one),
    /// what was sent on it is settled without a result.
    fn await_return(&self, host: String, connection: u64) {
        let hive = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(hive.return_grace).await;
            let why =
                format!("its client left the hive and did not return within {} s", hive.return_grace.as_secs_f32());
            hive.lose_on(&host, &why, connection).await;
        });
    }

    /// `host` will not report (`why`): every dispatch that waits for its
    /// result, and is one of `which`, is settled now without it.
    async fn lose(&self, host: &str, why: &str, which: impl Fn(&str) -> bool) {
        let lost: Vec<(IcsDispatch, Role)> = {
            let mut map = self.dispatches.lock().await;
            let ids: Vec<(String, Role)> = map
                .values()
                .filter(|d| which(&d.technique_id))
                .filter_map(|d| {
                    // An attacker not sent yet has nothing to report.
                    if d.attacker == host && d.attacker_result.is_none() && d.attacker_request.is_none() {
                        Some((d.technique_id.clone(), Role::Attacker))
                    } else if d.victim == host && d.victim_result.is_none() {
                        Some((d.technique_id.clone(), Role::Victim))
                    } else {
                        None
                    }
                })
                .collect();
            ids.into_iter().filter_map(|(id, role)| map.remove(&id).map(|d| (d, role))).collect()
        };
        for (d, role) in lost {
            let reason = flow::without(&d, role, why);
            self.finish(&d, flow::Verdict::NotProven, &reason, Some(role)).await;
            self.sent_no_more(&d.technique_id, host);
        }
        let unfinished = self.journal.lock().await.unfinished().unwrap_or_default();
        for r in unfinished {
            if r.victim.is_some() || r.attacker.as_deref() != Some(host) || !which(&r.id) {
                continue;
            }
            let reason = format!("no result from the attacker {host}: {why}");
            self.settled_by_its_result(&r.id, &reason, Some(Role::Attacker)).await;
            self.sent_no_more(&r.id, host);
        }
    }

    /// The dispatches whose victim's device listens and whose attacker,
    /// `host`, was away: sent now.  One that was sent, and whose connection
    /// the victim's device accepted since, may have missed that: told again.
    async fn send_waiting(&self, host: &str) {
        let of_host: Vec<IcsDispatch> = self
            .dispatches
            .lock()
            .await
            .values()
            .filter(|d| d.attacker == host && d.listen.is_some() && d.attacker_result.is_none())
            .cloned()
            .collect();
        for d in of_host {
            if d.attacker_request.is_some() {
                self.send_attacker(&d.technique_id).await;
            } else {
                self.pass_on(&d, d.words().cloned().collect()).await;
            }
        }
    }

    /// The devices `host` still serves (`running`: what it says it runs, joining
    /// again) though the attacker is done with them, or the verdict is given:
    /// told to stop.  Its client was told when that came, or was away and
    /// missed it, and the device would listen to its deadline.
    async fn stop_again(&self, host: &str, running: &[String]) {
        for id in running {
            let followed = self.dispatches.lock().await.get(id).map(|d| d.victim == host && d.stops_with_the_attacker());
            let why = match followed {
                Some(true) => "the attacker is done",
                Some(false) => continue,
                None => {
                    let row = self.journal.lock().await.get_record(id).ok().flatten();
                    let settled = |r: &TechniqueRecord| {
                        r.victim.as_deref() == Some(host) && r.verdict.is_some() && r.victim_result.is_none()
                    };
                    if !row.as_ref().is_some_and(settled) {
                        continue;
                    }
                    "the hive has given its verdict"
                }
            };
            self.stop_device(id, host, why).await;
        }
    }

    /// `d`'s attacker, if it is connected: only the host the dispatch was
    /// made for, as another may have its hostname by now.
    async fn attacker_of(&self, d: &IcsDispatch) -> Option<ClientInfo> {
        let is_it = |c: &&ClientInfo| {
            c.status == ClientConnectionStatus::Connected
                && c.ip.parse::<SocketAddr>().is_ok_and(|a| flow::same_address(a.ip(), d.attacker_ip))
        };
        self.clients.read().await.get(&d.attacker).filter(is_it).cloned()
    }

    /// Tell `d`'s attacker which connections (`words`) the victim's device
    /// accepted: false if there are any and the attacker is not connected.
    async fn pass_on(&self, d: &IcsDispatch, words: Vec<TechniqueAcceptedParams>) -> bool {
        if words.is_empty() {
            return true;
        }
        let Some(tx) = self.attacker_of(d).await.and_then(|c| c.outbound_tx) else {
            return false;
        };
        for said in words {
            let message = JsonRpcRequest::notification(METHOD_ACCEPTED, serde_json::to_value(said).ok());
            if tx.send(OutboundMessage::Request(message)).await.is_err() {
                return false;
            }
        }
        true
    }

    /// Send `id`'s attacker to the victim's device, which listens: false if
    /// the attacker is not connected (its request is kept).
    async fn send_attacker(&self, id: &str) -> bool {
        let waits = |d: &IcsDispatch| d.listen.is_some() && d.attacker_result.is_none() && d.attacker_request.is_some();
        let Some(d) = self.dispatches.lock().await.get(id).filter(|d| waits(d)).cloned() else {
            return true;
        };
        let client = self.attacker_of(&d).await;
        // A dispatch from before this hive was upgraded, or a client put
        // back to an older release since: it would send without waiting.
        if let Some(old) = client.as_ref().filter(|c| !c.confirmed_connection) {
            let why = format!(
                "the attacker {} joined with SignalBench {}, which does not wait for the victim's device to confirm \
                 its connection: not dispatched",
                d.attacker,
                old.version.chars().take(64).collect::<String>()
            );
            self.conclude(id, flow::Verdict::NotProven, &why).await;
            return true;
        }
        let Some((tx, connection)) = client.and_then(|c| c.outbound_tx.map(|tx| (tx, c.connection))) else {
            return false;
        };
        // Marked as sent, and on which connection, under one lock: in between,
        // the grace of a connection this client had before would run out on
        // it (`lose_on`), as on one that was sent there.
        let (d, request) = {
            let mut map = self.dispatches.lock().await;
            let Some(d) = map.get_mut(id).filter(|d| waits(d)) else {
                return true;
            };
            let Some(request) = d.attacker_request.take() else {
                return true;
            };
            self.sent_on(id, &d.attacker, connection);
            (d.clone(), request)
        };
        let execute = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "execute_technique".to_string(),
            params: Some(request.clone()),
            id: None,
        };
        // Journaled before it goes: a hive that stops in between must not take
        // one that went for one that did not -- it would send it again, and
        // ignore what the device accepted.  One that never went is not among
        // those its client says it runs.
        self.keep(&d).await;
        if tx.send(OutboundMessage::Request(execute)).await.is_err() {
            self.keep(&IcsDispatch { attacker_request: Some(request.clone()), ..d }).await;
            if let Some(d) = self.dispatches.lock().await.get_mut(id) {
                d.attacker_request = Some(request);
            }
            return false;
        }
        log::info!(
            " Technique {} {}: the victim {}'s device listens on {}; dispatched to the attacker {}",
            d.technique_id,
            d.technique,
            d.victim,
            d.listens().collect::<Vec<_>>().join(" and "),
            d.attacker
        );
        true
    }

    /// Journal a followed dispatch as it is now.
    async fn keep(&self, d: &IcsDispatch) {
        let kept = match serde_json::to_string(d) {
            Ok(json) => self.journal.lock().await.set_dispatch(&d.technique_id, &json),
            Err(e) => Err(e.into()),
        };
        if let Err(e) = kept {
            log::error!(" Failed to journal {}: {}", d.technique_id, e);
        }
    }

    /// technique.ready from a victim: its device listens, so the attacker
    /// is dispatched, with that port.  Only the dispatch's own victim may
    /// say so, once.
    async fn on_ready(&self, ready: &TechniqueReadyParams, from: Option<&str>, peer: &str) {
        let d = {
            let mut map = self.dispatches.lock().await;
            let Some(d) = map.get_mut(&ready.technique_id) else {
                log::warn!(" [{}] technique.ready for {}: no ICS dispatch waits for it", peer, ready.technique_id);
                return;
            };
            if from != Some(d.victim.as_str()) || ready.role != Role::Victim {
                log::warn!(
                    " [{}] technique.ready for {} from {:?} ({:?}), which is not its victim {}: ignored",
                    peer,
                    ready.technique_id,
                    from,
                    ready.role,
                    d.victim
                );
                return;
            }
            // Sent already, or said already (a client says it again when it
            // joins again) and the attacker is away.
            if d.attacker_request.is_none() || d.listen.is_some() {
                return;
            }
            // The attacker is sent to the victim as the hive sees it: only
            // if the device listens there (else NAT sits between them, and
            // the attacker's traffic would go to whatever that address is).
            let elsewhere = |listen: &String| match listen.parse::<SocketAddr>() {
                Err(_) => Some(format!("the victim's device reported listening on '{listen}', not an address")),
                Ok(a) if !flow::same_address(a.ip(), d.victim_ip) => Some(format!(
                    "the victim's device listens on {}, but the hive sees the victim as {} (NAT between them?): the \
                     attacker would be sent to {}, not to the device, so it was not dispatched",
                    a, d.victim_ip, d.victim_ip
                )),
                Ok(_) => None,
            };
            let legs = flow::legs_of(&d.attack_id).len().max(1);
            let why = if 1 + ready.more.len() != legs {
                Some(format!(
                    "the victim's device listens for {} service(s), but the technique has {legs}: is it another \
                     SignalBench than the hive's?",
                    1 + ready.more.len()
                ))
            } else {
                std::iter::once(&ready.listen).chain(&ready.more).find_map(elsewhere)
            };
            if let Some(why) = why {
                d.attacker_request = None;
                let d = map.remove(&ready.technique_id);
                drop(map);
                if let Some(d) = d {
                    self.finish(&d, flow::Verdict::NotProven, &why, None).await;
                }
                return;
            }
            let port = |listen: &String| listen.parse::<SocketAddr>().map(|a| a.port()).unwrap_or_default();
            if let Some(request) = d.attacker_request.as_mut() {
                request["target_port"] = serde_json::json!(port(&ready.listen));
                if !ready.more.is_empty() {
                    request["target_ports"] = serde_json::json!(ready.more.iter().map(port).collect::<Vec<_>>());
                }
            }
            d.port = Some(port(&ready.listen));
            d.listen = Some(ready.listen.clone());
            d.more_listen = ready.more.clone();
            d.clone()
        };
        self.keep(&d).await;
        log::info!(
            " Technique {} {}: the victim {}'s {} device listens on {}{}",
            d.technique_id,
            d.technique,
            d.victim,
            ready.protocol,
            d.listens().collect::<Vec<_>>().join(" and "),
            ready.note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default()
        );
        if !self.send_attacker(&d.technique_id).await {
            log::warn!(
                " Technique {} {}: the attacker {} is not connected; it is dispatched if it returns within {} s",
                d.technique_id,
                d.technique,
                d.attacker,
                self.return_grace.as_secs_f32()
            );
            let hive = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(hive.return_grace).await;
                hive.settle_when(&d.technique_id, true, |d| d.attacker_request.is_some()).await;
            });
        }
    }

    /// technique.accepted from a victim: a connection its device accepted,
    /// without which the attacker sends nothing on it.  Taken only from the
    /// dispatch's own victim (its client, at its address), once for each of
    /// the connections the technique opens, when the attacker was sent, and
    /// only for a connection from the attacker's address to where the device
    /// said it listens; then passed on as it is.  The ports are the attacker's
    /// to compare: only it knows its own.
    async fn on_accepted(&self, said: &TechniqueAcceptedParams, from: Option<&str>, ip: IpAddr, peer: &str) {
        let ignored = |why: String| log::warn!(" [{}] {} for {}: {}: ignored", peer, METHOD_ACCEPTED, said.technique_id, why);
        let d = {
            let mut map = self.dispatches.lock().await;
            let Some(d) = map.get_mut(&said.technique_id) else {
                return ignored("no peer-to-peer dispatch waits for it".to_string());
            };
            if from != Some(d.victim.as_str()) || said.role != Role::Victim || !flow::same_address(ip, d.victim_ip) {
                return ignored(format!("from {from:?} ({:?}), which is not its victim {} ({})", said.role, d.victim, d.victim_ip));
            }
            // Said already: a client says it again when it joins again.
            if d.words().any(|word| word.number == said.number) {
                return;
            }
            let planned = flow::connections(&d.attack_id);
            if said.number >= planned {
                return ignored(format!("its connection {} of the technique's {planned}", said.number.saturating_add(1)));
            }
            if d.listen.is_none() || d.attacker_request.is_some() {
                return ignored("its attacker has not been sent".to_string());
            }
            let came = Accepted::parse(&said.peer, &said.listen)
                .filter(|a| flow::same_address(a.peer.ip(), d.attacker_ip))
                .filter(|a| d.listens().any(|listen| Accepted::parse(&said.peer, listen) == Some(*a)));
            if came.is_none() {
                return ignored(format!(
                    "a connection from {} on {}, not one from the attacker {} on {}",
                    said.peer,
                    said.listen,
                    d.attacker_ip,
                    d.listens().collect::<Vec<_>>().join(" or ")
                ));
            }
            if said.number == 0 {
                d.accepted = Some(said.clone());
            } else {
                d.more_accepted.push(said.clone());
            }
            d.clone()
        };
        self.keep(&d).await;
        log::info!(
            " Technique {} {}: the victim {}'s device accepted {} on {}",
            d.technique_id,
            d.technique,
            d.victim,
            said.peer,
            said.listen
        );
        if !self.pass_on(&d, vec![said.clone()]).await {
            log::warn!(
                " Technique {} {}: the attacker {} is not connected; it is told if it returns in time",
                d.technique_id,
                d.technique,
                d.attacker
            );
        }
    }

    /// technique.result: journaled per role (with its evidence and error),
    /// and the dispatch's outcome, or verdict, settled when it can be.  One
    /// from a host that is neither end, or a role's second, changes nothing.
    /// Whether the client may forget it (false: the journal failed).
    async fn on_result(&self, params: &TechniqueResultParams, from: Option<&str>, peer: &str) -> bool {
        let record = match self.journal.lock().await.get_record(&params.technique_id) {
            Ok(record) => record,
            Err(e) => {
                log::warn!(" [{}] Cannot read the dispatch {} a result is for: {}", peer, params.technique_id, e);
                return false;
            }
        };
        let role = params.role.or_else(|| {
            let r = record.as_ref()?;
            if from.is_some() && from == r.attacker.as_deref() {
                Some(Role::Attacker)
            } else if from.is_some() && from == r.victim.as_deref() {
                Some(Role::Victim)
            } else {
                None
            }
        });
        let Some(role) = role else {
            log::warn!(" [{}] technique.result for {}: which end it is is unknown", peer, params.technique_id);
            return true;
        };
        let name = role_name(role);
        if let Some(r) = &record {
            let expected = match role {
                Role::Attacker => r.attacker.as_deref(),
                Role::Victim => r.victim.as_deref(),
            };
            // Only an end the dispatch has, from the client that is it.
            if expected.is_none() || expected != from {
                log::warn!(
                    " [{}] technique.result for {} as its {} from {:?}, which is not its {} {:?}: not recorded",
                    peer,
                    params.technique_id,
                    name,
                    from,
                    name,
                    expected
                );
                return true;
            }
        }
        let json = serde_json::json!({
            "status": params.status,
            "error": params.error,
            "telemetry": params.telemetry,
        });
        // A dispatch with no victim ends with its attacker's result: the two
        // are one commit, so a hive that stops in between leaves neither.
        let lone = record.as_ref().filter(|r| r.victim.is_none());
        let kept = self.journal.lock().await.in_one_commit(|j| {
            let first = j.record_role_result(&params.technique_id, name, &json, params.error.as_deref())?;
            let ended = if first && lone.is_some() { settle_lone(j, params)? } else { None };
            Ok((first, ended))
        });
        if kept.is_ok() {
            self.sent_no_more(&params.technique_id, from.unwrap_or_default());
        }
        match kept {
            Ok((true, _)) if lone.is_none() => {}
            Ok((true, ended)) => {
                if let Some((r, was_lost)) = ended {
                    said(&r, params, was_lost);
                }
                return true;
            }
            Ok((false, _)) => {
                if lone.is_some() {
                    // Reported to a hive that did not settle it.
                    self.settled_by_its_result(&params.technique_id, "", None).await;
                }
                log::info!(
                    " [{}] technique.result for {} as its {} ({:?}): it reported already, not recorded",
                    peer,
                    params.technique_id,
                    name,
                    params.status
                );
                return true;
            }
            Err(e) => {
                log::warn!(" [{}] Failed to journal the {} result of {}: {}", peer, name, params.technique_id, e);
                return false;
            }
        }
        let mut waits = None;
        let known = {
            let mut map = self.dispatches.lock().await;
            match map.get_mut(&params.technique_id) {
                Some(d) => {
                    let slot = match role {
                        Role::Attacker => &mut d.attacker_result,
                        Role::Victim => &mut d.victim_result,
                    };
                    if slot.is_none() {
                        *slot = Some(params.clone());
                    }
                    waits = d.stops_with_the_attacker().then(|| d.victim.clone());
                    true
                }
                None => false,
            }
        };
        if known {
            // Whatever the verdict comes to: the device ends now, not at its
            // deadline, and reports what it saw.
            if let Some(victim) = waits {
                self.stop_device(&params.technique_id, &victim, "the attacker is done").await;
            }
            self.settle(&params.technique_id, false).await;
        } else {
            self.on_awaited_result(&params.technique_id, role).await;
        }
        true
    }

    /// The first result of `role` to a peer-to-peer dispatch the hive no
    /// longer follows: if it was settled without that end, it is settled again.
    async fn on_awaited_result(&self, id: &str, role: Role) {
        let row = self.journal.lock().await.get_record(id).ok().flatten();
        let Some(d) = row.filter(|r| r.lost.as_deref() == Some(role_name(role))).as_ref().and_then(followed) else {
            return;
        };
        if let Some((verdict, reason)) = flow::decide(&d, true) {
            self.finish(&d, verdict, &format!("{reason}{RETURNED}"), d.missing()).await;
        }
    }

    /// The verdict, if it can be given now (`now_final`: wait no longer).
    async fn settle(&self, id: &str, now_final: bool) {
        self.settle_when(id, now_final, |_| true).await
    }

    /// The verdict, if the dispatch is still as `when` wants it and the
    /// verdict can be given: checked, decided and taken under one lock.
    async fn settle_when(&self, id: &str, now_final: bool, when: impl FnOnce(&IcsDispatch) -> bool) {
        let decided = {
            let mut map = self.dispatches.lock().await;
            let verdict = map
                .get(id)
                .filter(|d| when(d))
                .and_then(|d| flow::decide(d, now_final));
            verdict.and_then(|v| map.remove(id).map(|d| (v, d)))
        };
        if let Some(((verdict, reason), d)) = decided {
            // Given up on (`now_final`): the end that did not report may yet.
            let lost = d.missing().filter(|_| now_final);
            self.finish(&d, verdict, &reason, lost).await;
        }
    }

    /// The verdict `verdict`, once: the dispatch taken from those followed.
    async fn conclude(&self, id: &str, verdict: flow::Verdict, reason: &str) {
        let d = self.dispatches.lock().await.remove(id);
        if let Some(d) = d {
            self.finish(&d, verdict, reason, None).await;
        }
    }

    /// The verdict of a dispatch no longer followed; `lost` is the end it is
    /// given without.  That end's result may have come since the dispatch was
    /// taken from those followed, and before the journal said it was missed:
    /// it is there then, and nothing else would look at it again.
    async fn finish(&self, d: &IcsDispatch, verdict: flow::Verdict, reason: &str, lost: Option<Role>) {
        self.give(d, verdict, reason, lost).await;
        let Some(role) = lost else { return };
        let row = self.journal.lock().await.get_record(&d.technique_id).ok().flatten();
        let Some(now) = row.as_ref().and_then(followed) else { return };
        let came = match role {
            Role::Attacker => now.attacker_result.is_some(),
            Role::Victim => now.victim_result.is_some(),
        };
        if let Some((verdict, reason)) = flow::decide(&now, true).filter(|_| came) {
            self.give(&now, verdict, &format!("{reason}{RETURNED}"), now.missing()).await;
        }
    }

    /// Journal and log a verdict, and the state it means.  A victim that has
    /// not reported is told to stop (its device then ends and still reports
    /// what it saw).
    async fn give(&self, d: &IcsDispatch, verdict: flow::Verdict, reason: &str, lost: Option<Role>) {
        let state = match verdict {
            flow::Verdict::NotProven => TechniqueState::Failed,
            flow::Verdict::Proven | flow::Verdict::ProvenOnFallbackPort => TechniqueState::Done,
        };
        let settled = self.journal.lock().await.settle_verdict(
            &d.technique_id,
            verdict.label(),
            state,
            reason,
            lost.map(role_name),
        );
        if let Err(e) = settled {
            log::error!(" Failed to journal the verdict of {}: {}", d.technique_id, e);
        }
        self.keep(&IcsDispatch { attacker_request: None, ..d.clone() }).await;
        let what = format!("{} {} (target: peer {})", d.technique_id, d.technique, d.victim);
        if verdict == flow::Verdict::NotProven {
            log::warn!(" Technique {}: NOT PROVEN -- {}", what, reason);
        } else {
            log::info!(" Technique {}: {} -- {}", what, verdict.label(), reason);
        }
        if d.victim_result.is_none() {
            let why = format!("{}: {}", verdict.label(), brief(reason, 200));
            self.stop_device(&d.technique_id, &d.victim, &why).await;
        }
    }

    /// Tell `victim` to end the device of the dispatch `id` (it still
    /// reports), and why.
    async fn stop_device(&self, id: &str, victim: &str, why: &str) {
        let tx = self.clients.read().await.get(victim).and_then(|c| c.outbound_tx.clone());
        if let Some(tx) = tx {
            let abort = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                method: "abort_technique".to_string(),
                params: Some(serde_json::json!({ "technique_id": id, "reason": why })),
                id: None,
            };
            let _ = tx.send(OutboundMessage::Request(abort)).await;
        }
    }

    /// technique.status {technique_id} and techniques.recent {limit}: the
    /// journal's rows, each role's result and the verdict.
    async fn query(&self, request: &JsonRpcRequest) -> JsonRpcResponse {
        let id = request.id.clone();
        let params = request.params.clone().unwrap_or(serde_json::json!({}));
        let journal = self.journal.lock().await;
        if request.method == "technique.status" {
            let Some(tid) = params.get("technique_id").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::error(-32602, "Invalid params: technique_id".to_string(), id);
            };
            return match journal.get_record(tid) {
                Ok(Some(r)) => JsonRpcResponse::success(serde_json::to_value(dispatch_status(r)).unwrap_or_default(), id),
                Ok(None) => JsonRpcResponse::error(-32001, format!("No dispatch {}", tid), id),
                Err(e) => JsonRpcResponse::error(-32003, format!("Journal error: {}", e), id),
            };
        }
        // At most MAX_RECENT rows: each holds up to 2 x 16 KiB of results, its
        // error and its reason, and the reply must fit one frame.
        let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, flow::MAX_RECENT as u64) as usize;
        match journal.get_recent_techniques(limit) {
            Ok(rows) => {
                let list: Vec<DispatchStatus> = rows.into_iter().map(dispatch_status).collect();
                JsonRpcResponse::success(serde_json::json!({ "dispatches": list }), id)
            }
            Err(e) => JsonRpcResponse::error(-32003, format!("Journal error: {}", e), id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voltron::handshake::connect_and_handshake;
    use crate::voltron::test_support::Recorder;
    use crate::voltron::PreSharedKey;
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct TestHive {
        addr: SocketAddr,
        psk: PreSharedKey,
        task: tokio::task::JoinHandle<()>,
        dir: Arc<tempfile::TempDir>,
    }

    impl Drop for TestHive {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_hive(limits: ConnectionLimits, handshake_timeout: Duration) -> TestHive {
        spawn_hive_with(limits, handshake_timeout, IDLE_TIMEOUT).await
    }

    async fn spawn_hive_with(
        limits: ConnectionLimits,
        handshake_timeout: Duration,
        idle_timeout: Duration,
    ) -> TestHive {
        spawn_configured(|server| {
            server
                .with_limits(limits, handshake_timeout)
                .with_idle_timeout(idle_timeout)
        })
        .await
    }

    async fn spawn_configured(configure: impl FnOnce(VoltronServer) -> VoltronServer) -> TestHive {
        spawn_on(Arc::new(tempfile::tempdir().unwrap()), PreSharedKey::generate(), configure).await
    }

    /// A hive on the journal in `dir`: another on the same one is that hive
    /// restarted.
    async fn spawn_on(
        dir: Arc<tempfile::TempDir>,
        psk: PreSharedKey,
        configure: impl FnOnce(VoltronServer) -> VoltronServer,
    ) -> TestHive {
        let journal = TechniqueJournal::new(dir.path().join("voltron.db")).unwrap();
        let server = configure(VoltronServer::new_with_psk(psk.clone(), journal, false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });
        TestHive { addr, psk, task, dir }
    }

    struct Conn {
        stream: TcpStream,
        tx: FrameSender,
        rx: FrameReceiver,
    }

    impl Conn {
        async fn send(&mut self, message: Value) {
            let bytes = serde_json::to_vec(&message).unwrap();
            self.tx.send(&mut self.stream, &bytes).await.unwrap();
        }

        async fn next(&mut self, limit: Duration) -> Option<Value> {
            match tokio::time::timeout(limit, self.rx.recv(&mut self.stream)).await {
                Ok(Ok(bytes)) => Some(serde_json::from_slice(&bytes).unwrap()),
                Ok(Err(e)) => panic!("receive failed: {e}"),
                Err(_) => None,
            }
        }

        async fn call(&mut self, message: Value) -> Value {
            self.send(message).await;
            self.next(Duration::from_secs(5)).await.expect("hive reply")
        }
    }

    async fn try_dial(hive: &TestHive) -> Result<Conn, VoltronError> {
        let (stream, keys) = connect_and_handshake(&hive.addr.to_string(), &hive.psk, false).await?;
        let (tx, rx) = keys.into_channel(false);
        Ok(Conn { stream, tx, rx })
    }

    async fn dial(hive: &TestHive) -> Conn {
        try_dial(hive).await.unwrap()
    }

    /// Dial until the hive admits us; only "busy" may be retried.
    async fn dial_when_admitted(hive: &TestHive, limit: Duration) -> Conn {
        let started = Instant::now();
        loop {
            match try_dial(hive).await {
                Ok(conn) => return conn,
                Err(VoltronError::HiveBusy(_)) if started.elapsed() < limit => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(e) => panic!("not admitted within {limit:?}: {e}"),
            }
        }
    }

    fn clients_list() -> Value {
        json!({"jsonrpc": "2.0", "method": "clients.list", "id": 1})
    }

    fn register(hostname: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "client.register",
            "params": {"hostname": hostname, "version": "test", "capabilities": ["attacker"]},
            "id": null
        })
    }

    /// A registration with `capabilities` (`register` is an attacker's of
    /// old; main's 1.10.0 sends ["attacker", "victim"]).
    fn register_with(hostname: &str, capabilities: &[&str]) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "client.register",
            "params": {"hostname": hostname, "version": "test", "capabilities": capabilities},
            "id": null
        })
    }

    /// As this release's client registers.
    fn register_current(hostname: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "client.register",
            "params": {"hostname": hostname, "version": "test",
                       "capabilities": crate::voltron::protocol::client_capabilities()},
            "id": null
        })
    }

    fn heartbeat(hostname: &str, sequence: u64) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "client.heartbeat",
            "params": {
                "hostname": hostname, "sequence": sequence, "timestamp": 0,
                "status": "Ready", "running_techniques": [], "version": "test"
            },
            "id": null
        })
    }

    fn run_on(attacker: &str, technique: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "technique.run",
            "params": {"technique": technique, "attacker": attacker, "victim": null, "params": null},
            "id": 1
        })
    }

    /// The entry clients.list shows for `hostname`.
    async fn entry(hive: &TestHive, hostname: &str) -> Value {
        let reply = dial(hive).await.call(clients_list()).await;
        reply["result"]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["hostname"] == hostname)
            .cloned()
            .unwrap_or_else(|| panic!("{hostname} is not listed: {reply}"))
    }

    /// Read until the hive closes the connection (EOF or reset).
    async fn read_until_closed(stream: &mut TcpStream, limit: Duration) -> (Vec<u8>, Duration) {
        let started = Instant::now();
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let left = limit.saturating_sub(started.elapsed());
            match tokio::time::timeout(left, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Err(_) => panic!("the hive did not close the connection within {limit:?}"),
            }
        }
        (out, started.elapsed())
    }

    async fn wait_for_client(hive: &TestHive, hostname: &str) {
        let started = Instant::now();
        loop {
            let reply = dial(hive).await.call(clients_list()).await;
            let listed = reply["result"]["clients"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["hostname"] == hostname);
            if listed {
                return;
            }
            assert!(started.elapsed() < Duration::from_secs(3), "{hostname} never registered");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn hive_serves_an_authenticated_peer() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let reply = dial(&hive).await.call(clients_list()).await;
        assert_eq!(reply["result"]["clients"], json!([]));
    }

    #[tokio::test]
    async fn hive_answers_an_unknown_method_with_method_not_found() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut conn = dial(&hive).await;
        let reply = conn
            .call(json!({"jsonrpc": "2.0", "method": "no.such.method", "id": 7}))
            .await;
        assert_eq!(reply["error"]["code"], -32601);
        assert_eq!(reply["id"], 7);
        // The connection stays usable.
        assert!(conn.call(clients_list()).await["result"].is_object());
    }

    #[tokio::test]
    async fn hive_closes_a_silent_connection_at_the_handshake_deadline() {
        let hive = spawn_hive(ConnectionLimits::default(), Duration::from_millis(300)).await;
        let mut silent = TcpStream::connect(hive.addr).await.unwrap();
        let (sent, elapsed) = read_until_closed(&mut silent, Duration::from_secs(5)).await;
        assert!(sent.is_empty());
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
    }

    #[tokio::test]
    async fn timed_out_handshake_gives_its_slot_back() {
        let limits = ConnectionLimits {
            max_connections: 1,
            max_unauthenticated: 8,
            max_unauthenticated_per_source: 1,
        };
        let hive = spawn_hive(limits, Duration::from_millis(300)).await;
        let mut silent = TcpStream::connect(hive.addr).await.unwrap();

        let err = try_dial(&hive).await.err().expect("refused while the slot is held");
        assert!(matches!(err, VoltronError::HiveBusy(_)), "{err}");

        read_until_closed(&mut silent, Duration::from_secs(5)).await;
        let reply = dial_when_admitted(&hive, Duration::from_secs(2))
            .await
            .call(clients_list())
            .await;
        assert!(reply["result"].is_object());
    }

    #[tokio::test]
    async fn authenticated_peers_do_not_hold_handshake_slots() {
        // One handshake slot per source: after the first peer authenticates,
        // its slot is free for the next one from the same address.
        let limits = ConnectionLimits {
            max_connections: 8,
            max_unauthenticated: 1,
            max_unauthenticated_per_source: 1,
        };
        let hive = spawn_hive(limits, HANDSHAKE_TIMEOUT).await;
        let mut first = dial(&hive).await;
        assert!(first.call(clients_list()).await["result"].is_object());
        let mut second = dial(&hive).await;
        assert!(second.call(clients_list()).await["result"].is_object());
        assert!(first.call(clients_list()).await["result"].is_object());
    }

    #[tokio::test]
    async fn hive_closes_an_idle_authenticated_connection_and_frees_its_slot() {
        let limits = ConnectionLimits {
            max_connections: 1,
            max_unauthenticated: 1,
            max_unauthenticated_per_source: 1,
        };
        let hive = spawn_hive_with(limits, HANDSHAKE_TIMEOUT, Duration::from_millis(400)).await;

        // Authenticated, registered, then silent: how a peer lost without a
        // FIN looks to the hive.
        let mut lost = dial(&hive).await;
        lost.send(register("lost-peer")).await;
        let err = try_dial(&hive).await.err().expect("the only slot is held");
        assert!(matches!(err, VoltronError::HiveBusy(_)), "{err}");

        let (sent, elapsed) = read_until_closed(&mut lost.stream, Duration::from_secs(5)).await;
        assert!(sent.is_empty());
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");

        let mut next = dial_when_admitted(&hive, Duration::from_secs(2)).await;
        let reply = next.call(clients_list()).await;
        assert_eq!(reply["result"]["clients"][0]["hostname"], "lost-peer");
        assert_eq!(reply["result"]["clients"][0]["status"], "Disconnected");
    }

    #[tokio::test]
    async fn hive_keeps_a_connection_that_keeps_sending() {
        // The deadline is per frame, not per connection.
        let hive = spawn_hive_with(
            ConnectionLimits::default(),
            HANDSHAKE_TIMEOUT,
            Duration::from_millis(400),
        )
        .await;
        let mut alive = dial(&hive).await;
        alive.send(register("alive-peer")).await;
        for sequence in 1..=8 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            alive.send(heartbeat("alive-peer", sequence)).await;
        }
        assert!(alive.call(clients_list()).await["result"].is_object());
    }

    #[tokio::test]
    async fn closing_a_stale_connection_keeps_the_newer_registration() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;

        let mut old = dial(&hive).await;
        old.send(register("moved")).await;
        old.call(clients_list()).await; // the hive has processed the registration
        let mut new = dial(&hive).await;
        new.send(register("moved")).await;
        new.call(clients_list()).await;
        let new_addr = new.stream.local_addr().unwrap().to_string();
        assert_eq!(entry(&hive, "moved").await["ip"], new_addr);

        // The old connection closes (as the idle deadline closes a stale one).
        drop(old);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let current = entry(&hive, "moved").await;
        assert_eq!(current["status"], "Connected", "{current}");
        assert_eq!(current["ip"], new_addr);

        // Dispatches for the hostname still reach the newer connection.
        let reply = dial(&hive).await.call(run_on("moved", "T0000-STALE-TEST")).await;
        assert_eq!(reply["result"]["status"], "dispatched", "{reply}");
        let dispatched = new
            .next(Duration::from_secs(2))
            .await
            .expect("the dispatch reaches the newer connection");
        assert_eq!(dispatched["params"]["technique"], "T0000-STALE-TEST");
    }

    /// Poll clients.list until `hostname` shows `status`.
    async fn wait_for_status(hive: &TestHive, hostname: &str, status: &str) {
        let started = Instant::now();
        loop {
            let current = entry(hive, hostname).await;
            if current["status"] == status {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{hostname} never became {status}: {current}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn an_endpoint_back_from_a_heartbeat_timeout_gets_its_dispatches_again() {
        // The monitor marks an endpoint whose heartbeats stop Timeout and
        // stops dispatching to it, but its connection lives until the idle
        // deadline. One that speaks again before then (a VM paused for 60-90
        // s at the real timeouts) is listed Connected again, so its
        // dispatches must reach it: before, technique.run answered
        // "dispatched" and sent nothing, for as long as it stayed connected
        // (review R1).
        let hive = spawn_configured(|server| {
            server.with_heartbeat_timeout(Duration::from_secs(1), Duration::from_millis(100))
        })
        .await;
        let mut endpoint = dial(&hive).await;
        endpoint.send(register("paused-peer")).await;
        endpoint.call(clients_list()).await; // the hive has processed the registration
        wait_for_status(&hive, "paused-peer", "Timeout").await;

        endpoint.send(heartbeat("paused-peer", 1)).await;
        wait_for_status(&hive, "paused-peer", "Connected").await;
        let reply = dial(&hive).await.call(run_on("paused-peer", "T0000-RESUMED-TEST")).await;
        assert_eq!(reply["result"]["status"], "dispatched", "{reply}");
        let dispatched = endpoint
            .next(Duration::from_secs(2))
            .await
            .expect("the dispatch reaches the endpoint that came back");
        assert_eq!(dispatched["params"]["technique"], "T0000-RESUMED-TEST");
    }

    #[tokio::test]
    async fn a_heartbeat_refreshes_only_the_entry_its_connection_registered() {
        // Two connections with one hostname: the later registration owns the
        // entry, and the other's heartbeat changes nothing. Once the later
        // one closes the entry is Disconnected; a heartbeat from the other,
        // which registered the name too, takes it back, and dispatches reach
        // it. One from a connection that never registered the name does not.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut first = dial(&hive).await;
        first.send(register("twin")).await;
        first.call(clients_list()).await;
        let mut second = dial(&hive).await;
        second.send(register("twin")).await;
        second.call(clients_list()).await;
        first.send(heartbeat("twin", 1)).await;
        first.call(clients_list()).await; // the hive has processed the heartbeat
        let owner = second.stream.local_addr().unwrap().to_string();
        assert_eq!(entry(&hive, "twin").await["ip"], owner);
        drop(second);
        wait_for_status(&hive, "twin", "Disconnected").await;

        let mut stranger = dial(&hive).await;
        stranger.send(heartbeat("twin", 1)).await;
        stranger.call(clients_list()).await;
        assert_eq!(entry(&hive, "twin").await["status"], "Disconnected");
        first.send(heartbeat("twin", 2)).await;
        first.call(clients_list()).await;
        let current = entry(&hive, "twin").await;
        assert_eq!(current["status"], "Connected", "{current}");
        assert_eq!(current["ip"], first.stream.local_addr().unwrap().to_string());
        let reply = dial(&hive).await.call(run_on("twin", "T0000-TWIN-TEST")).await;
        assert_eq!(reply["result"]["status"], "dispatched", "{reply}");
        assert_eq!(first.next(Duration::from_secs(2)).await.unwrap()["params"]["technique"], "T0000-TWIN-TEST");
    }

    /// Two hosts with one hostname (cloned VMs): what the first runs is its
    /// own, whatever the second does, and nothing goes to either while both
    /// are here.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_second_host_with_a_hostname_does_not_settle_what_the_first_runs() {
        let hive = spawn_configured(|s| s.with_graces(SHORT, LONG)).await;
        let mut first = dial(&hive).await;
        first.send(register_current("clone")).await;
        wait_for_client(&hive, "clone").await;
        let id = sent_alone(&hive, &mut first, "clone", "T0858-S7").await;
        let lost = sent_alone(&hive, &mut first, "clone", "T0888-S7").await;
        let state = |id: String| {
            let hive = &hive;
            async move { dial(hive).await.call(status_of(&id)).await["result"]["state"].clone() }
        };
        let mut second = try_dial_from(&hive, [127, 0, 0, 3]).await.unwrap();
        second.send(register_running("clone", &[])).await;
        second.call(clients_list()).await;
        assert_eq!(state(id.clone()).await, "DISPATCHED", "settled by another host's registration");
        for request in [run_on("clone", "T0858-S7"), ics_run("T0858-S7", "another", "clone")] {
            let e = dial(&hive).await.call(request).await;
            let e = e["error"]["message"].as_str().unwrap_or_else(|| panic!("{e}")).to_string();
            assert!(e.contains("two hosts have joined as 'clone' (127.0.0.1 and 127.0.0.3)") && e.contains("--hostname"), "{e}");
        }
        assert!(second.next(Duration::from_millis(200)).await.is_none(), "dispatched to the second host");
        // The second leaves: past the grace the first's still run, and it has
        // the name again at its next heartbeat.
        drop(second);
        wait_for_status(&hive, "clone", "Disconnected").await;
        tokio::time::sleep(SHORT * 2).await;
        assert_eq!(state(id.clone()).await, "DISPATCHED", "settled by another host's leaving");
        first.send(heartbeat("clone", 1)).await;
        first.call(clients_list()).await;
        assert_eq!(entry(&hive, "clone").await["status"], "Connected");
        first.send(result(&id, Some("Attacker"), "Success", json!({}), None)).await;
        assert_eq!(row_when(&hive, &id, |r| r["state"] != "DISPATCHED").await["state"], "DONE");
        // The first leaves while the second is here: what it ran is settled.
        let mut second = try_dial_from(&hive, [127, 0, 0, 3]).await.unwrap();
        second.send(register_running("clone", &[])).await;
        second.call(clients_list()).await;
        assert_eq!(state(lost.clone()).await, "DISPATCHED");
        drop(first);
        let row = row_when(&hive, &lost, |r| r["state"] != "DISPATCHED").await;
        assert!(row["error"].as_str().unwrap().contains("its client left the hive and did not return"), "{row}");
        assert!(dial(&hive).await.call(run_on("clone", "T0858-S7")).await["error"].is_null());
    }

    /// The hive's clock set forward (NTP, a resumed VM) times nobody out.
    #[tokio::test]
    async fn the_heartbeat_timeout_does_not_go_by_the_wall_clock() {
        let dir = tempfile::tempdir().unwrap();
        let hive = bare_hive(&dir);
        let client = |last_seen: i64, silent: u64| ClientInfo {
            hostname: "h".into(),
            ip: "127.0.0.1:1".into(),
            version: "test".into(),
            last_seen,
            heard: Instant::now().checked_sub(Duration::from_secs(silent)),
            status: ClientConnectionStatus::Connected,
            outbound_tx: None,
            connection: 1,
            ics_dispatch_port: true,
            confirmed_connection: true,
            techniques_1_11: true,
        };
        hive.clients.write().await.insert("jumped".into(), client(0, 0));
        hive.clients.write().await.insert("silent".into(), client(i64::MAX / 2, 5));
        let monitor = VoltronServer::heartbeat_monitor(hive.clone(), Duration::from_secs(3), Duration::from_millis(20), false);
        let _ = tokio::time::timeout(Duration::from_millis(300), monitor).await;
        let clients = hive.clients.read().await;
        assert_eq!(clients["jumped"].status, ClientConnectionStatus::Connected);
        assert_eq!(clients["silent"].status, ClientConnectionStatus::Timeout);
    }

    #[tokio::test]
    async fn legacy_client_is_dropped_at_once_and_the_hive_keeps_serving() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        // SignalBench 1.9.0 opens with a bare 32-byte salt.
        let mut old = TcpStream::connect(hive.addr).await.unwrap();
        old.write_all(&[0x42u8; 32]).await.unwrap();
        let (sent, elapsed) = read_until_closed(&mut old, Duration::from_secs(2)).await;
        assert!(sent.is_empty());
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");

        assert!(dial(&hive).await.call(clients_list()).await["result"].is_object());
    }

    /// Dial from a chosen loopback address (Linux routes all of 127/8).
    #[cfg(target_os = "linux")]
    async fn try_dial_from(hive: &TestHive, from: [u8; 4]) -> Result<Conn, VoltronError> {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::from((from, 0))).unwrap();
        let mut stream = socket.connect(hive.addr).await?;
        let keys = Handshake::new(hive.psk.clone(), false)
            .client_handshake(&mut stream)
            .await?;
        let (tx, rx) = keys.into_channel(false);
        Ok(Conn { stream, tx, rx })
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_flood_from_many_addresses_does_not_lock_out_a_new_address() {
        use tokio::net::TcpSocket;

        // Four addresses with two silent connections each fill the
        // eight-slot handshake pool, and each reopens as soon as the hive
        // closes it (the review's reproduction used 8 x 8 at the default
        // caps; same shape). The deadline is the real 10 s, so a pool that
        // refused every newcomer would keep a new address out for all of it.
        let limits = ConnectionLimits {
            max_connections: 64,
            max_unauthenticated: 8,
            max_unauthenticated_per_source: 2,
        };
        let hive = spawn_hive(limits, HANDSHAKE_TIMEOUT).await;
        let addr = hive.addr;
        let mut flood = Vec::new();
        for n in 10..14u8 {
            for _ in 0..2 {
                flood.push(tokio::spawn(async move {
                    loop {
                        let socket = TcpSocket::new_v4().unwrap();
                        socket.bind(SocketAddr::from(([127, 0, 0, n], 0))).unwrap();
                        if let Ok(mut held) = socket.connect(addr).await {
                            let mut buf = [0u8; 64];
                            while matches!(held.read(&mut buf).await, Ok(len) if len > 0) {}
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }));
            }
        }

        // Wait until every flooding address holds its two slots (they reopen,
        // and push a further connection from it out), so the pool is full.
        for n in 10..14u8 {
            let started = Instant::now();
            loop {
                let socket = TcpSocket::new_v4().unwrap();
                socket.bind(SocketAddr::from(([127, 0, 0, n], 0))).unwrap();
                let mut probe = socket.connect(addr).await.unwrap();
                // An admitted connection hears nothing until it speaks, and
                // is not closed for 10 s; one pushed out is closed at once.
                let mut buf = [0u8; 16];
                let read = tokio::time::timeout(Duration::from_millis(500), probe.read(&mut buf));
                let pushed_out = matches!(read.await, Ok(Ok(0) | Err(_)));
                drop(probe);
                if pushed_out {
                    break;
                }
                assert!(started.elapsed() < Duration::from_secs(3), "flood never filled");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        // A new address gets in on every attempt, without retrying.
        for attempt in 0..5 {
            let mut conn = try_dial_from(&hive, [127, 0, 0, 20])
                .await
                .unwrap_or_else(|e| panic!("attempt {attempt} refused during the flood: {e}"));
            assert!(conn.call(clients_list()).await["result"].is_object());
        }
        for task in flood {
            task.abort();
        }
    }

    /// Like try_dial_from, but the connection sits silent for `pause` after
    /// the hive accepts it (and so holds a handshake slot) before the
    /// handshake starts: a distant or loaded endpoint.
    #[cfg(target_os = "linux")]
    async fn slow_dial_from(
        hive: &TestHive,
        from: [u8; 4],
        pause: Duration,
    ) -> Result<Conn, VoltronError> {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::from((from, 0))).unwrap();
        let mut stream = socket.connect(hive.addr).await?;
        tokio::time::sleep(pause).await;
        let keys = Handshake::new(hive.psk.clone(), false)
            .client_handshake(&mut stream)
            .await?;
        let (tx, rx) = keys.into_channel(false);
        Ok(Conn { stream, tx, rx })
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_flood_from_more_addresses_than_slots_cannot_displace_a_proven_address() {
        use tokio::net::TcpSocket;

        // 24 addresses each keep one silent connection open and reopen it
        // as soon as the hive closes it. The 8-slot pool is then all single
        // handshakes, so every newcomer takes the oldest slot, and a
        // handshake that needs longer than a few admissions -- milliseconds
        // here -- is pushed out for as long as the flood lasts (review R2).
        let limits = ConnectionLimits {
            max_connections: 64,
            max_unauthenticated: 8,
            max_unauthenticated_per_source: 8,
        };
        let hive = spawn_hive(limits, HANDSHAKE_TIMEOUT).await;
        let proven = [127, 0, 0, 40];
        let mut before = try_dial_from(&hive, proven).await.unwrap();
        assert!(before.call(clients_list()).await["result"].is_object());
        drop(before);

        let addr = hive.addr;
        let flood: Vec<_> = (100..124u8)
            .map(|n| {
                tokio::spawn(async move {
                    loop {
                        let socket = TcpSocket::new_v4().unwrap();
                        socket.bind(SocketAddr::from(([127, 0, 0, n], 0))).unwrap();
                        if let Ok(mut held) = socket.connect(addr).await {
                            let mut buf = [0u8; 64];
                            while matches!(held.read(&mut buf).await, Ok(len) if len > 0) {}
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The flood is real: a 300 ms handshake from an address that has
        // never proved the key is pushed out...
        let pause = Duration::from_millis(300);
        assert!(
            slow_dial_from(&hive, [127, 0, 0, 41], pause).await.is_err(),
            "the flood should displace a slow handshake from a new address"
        );
        // ...and the same from an address that has is not, on every attempt.
        for attempt in 0..3 {
            let mut conn = slow_dial_from(&hive, proven, pause)
                .await
                .unwrap_or_else(|e| panic!("attempt {attempt} displaced by the flood: {e}"));
            assert!(conn.call(clients_list()).await["result"].is_object());
        }
        for task in flood {
            task.abort();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_evicted_handshake_is_closed_at_once() {
        let limits = ConnectionLimits {
            max_connections: 8,
            max_unauthenticated: 2,
            max_unauthenticated_per_source: 8,
        };
        let hive = spawn_hive(limits, HANDSHAKE_TIMEOUT).await;
        // Two silent connections from 127.0.0.1 fill the pool.
        let mut oldest = TcpStream::connect(hive.addr).await.unwrap();
        let _newer = TcpStream::connect(hive.addr).await.unwrap();
        let mut probe = TcpStream::connect(hive.addr).await.unwrap();
        let (sent, _) = read_until_closed(&mut probe, Duration::from_secs(2)).await;
        assert_eq!(sent, handshake::busy_reply(), "the pool is full");

        // A connection from another address takes the oldest slot, and the
        // hive closes that connection now, not at the 10 s deadline.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::from(([127, 0, 0, 3], 0))).unwrap();
        let _newcomer = socket.connect(hive.addr).await.unwrap();
        let (sent, elapsed) = read_until_closed(&mut oldest, Duration::from_secs(5)).await;
        assert!(sent.is_empty());
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_flooding_source_does_not_lock_out_another_source() {
        let limits = ConnectionLimits {
            max_connections: 32,
            max_unauthenticated: 4,
            max_unauthenticated_per_source: 2,
        };
        let hive = spawn_hive(limits, HANDSHAKE_TIMEOUT).await;

        // The flooder on 127.0.0.1 holds its two slots with silent
        // connections; every further one takes its own oldest one's.
        let mut held = VecDeque::new();
        for _ in 0..2 {
            held.push_back(TcpStream::connect(hive.addr).await.unwrap());
        }
        for _ in 0..4 {
            held.push_back(TcpStream::connect(hive.addr).await.unwrap());
            let mut oldest = held.pop_front().unwrap();
            let (sent, elapsed) = read_until_closed(&mut oldest, Duration::from_secs(2)).await;
            assert!(sent.is_empty() && elapsed < Duration::from_secs(1), "{sent:?} after {elapsed:?}");
        }

        // A legitimate peer on another address gets in, and so does one on
        // the flooder's: any user of an endpoint could keep it out else.
        let mut conn = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        assert!(conn.call(clients_list()).await["result"].is_object());
        let mut conn = try_dial(&hive).await.expect("shut out by its own address's silent connections");
        assert!(conn.call(clients_list()).await["result"].is_object());
        drop(held);
    }

    #[tokio::test]
    async fn connection_cap_counts_authenticated_peers() {
        let limits = ConnectionLimits {
            max_connections: 2,
            max_unauthenticated: 2,
            max_unauthenticated_per_source: 2,
        };
        let hive = spawn_hive(limits, HANDSHAKE_TIMEOUT).await;
        let mut a = dial(&hive).await;
        let mut b = dial(&hive).await;
        assert!(a.call(clients_list()).await["result"].is_object());
        assert!(b.call(clients_list()).await["result"].is_object());

        let err = try_dial(&hive).await.err().expect("third connection refused");
        assert!(matches!(err, VoltronError::HiveBusy(_)), "{err}");

        drop(a);
        let mut c = dial_when_admitted(&hive, Duration::from_secs(2)).await;
        assert!(c.call(clients_list()).await["result"].is_object());
    }

    #[tokio::test]
    async fn oversize_frame_closes_the_connection_and_the_hive_keeps_serving() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut conn = dial(&hive).await;
        conn.stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let (sent, elapsed) = read_until_closed(&mut conn.stream, Duration::from_secs(2)).await;
        assert!(sent.is_empty());
        assert!(elapsed < Duration::from_secs(1));

        assert!(dial(&hive).await.call(clients_list()).await["result"].is_object());
    }

    #[tokio::test]
    async fn a_reply_too_large_for_a_frame_becomes_an_error() {
        // The clients map is never pruned, so clients.list outgrows the
        // frame cap after about 9,500 hostnames; two long ones do it here.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut conn = dial(&hive).await;
        conn.send(register(&"a".repeat(MAX_PLAINTEXT_LEN / 2))).await;
        conn.send(register(&"b".repeat(MAX_PLAINTEXT_LEN / 2))).await;
        let reply = conn.call(clients_list()).await;
        assert_eq!(reply["error"]["code"], -32603, "{}", reply["error"]);
        assert_eq!(reply["id"], 1);
        // The connection stays usable.
        let next = conn
            .call(json!({"jsonrpc": "2.0", "method": "no.such.method", "id": 2}))
            .await;
        assert_eq!(next["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn a_dispatch_too_large_for_a_frame_is_refused_not_dropped() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut endpoint = dial(&hive).await;
        endpoint.send(register("big-target")).await;
        wait_for_client(&hive, "big-target").await;

        // A technique.run that just fits; the execute_technique the hive
        // would forward (two ids and a role more) does not.
        let run_with = |filler: &str| {
            json!({
                "jsonrpc": "2.0",
                "method": "technique.run",
                "params": {
                    "technique": "T0000-BIG", "attacker": "big-target",
                    "victim": null, "params": {"filler": filler}
                },
                "id": 1
            })
        };
        let base = serde_json::to_vec(&run_with("")).unwrap().len();
        let run = run_with(&"x".repeat(MAX_PLAINTEXT_LEN - base));
        assert_eq!(serde_json::to_vec(&run).unwrap().len(), MAX_PLAINTEXT_LEN);

        let reply = dial(&hive).await.call(run).await;
        assert_eq!(reply["error"]["code"], -32602, "{}", reply["error"]);
        let message = reply["error"]["message"].as_str().unwrap();
        assert!(message.contains("frame limit"), "{message}");
        assert!(
            endpoint.next(Duration::from_millis(500)).await.is_none(),
            "nothing reaches the endpoint"
        );
    }

    #[tokio::test]
    async fn replayed_frame_closes_the_connection() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let stream = TcpStream::connect(hive.addr).await.unwrap();
        let mut rec = Recorder::new(stream);
        let keys = Handshake::new(hive.psk.clone(), false)
            .client_handshake(&mut rec)
            .await
            .unwrap();
        let handshake_len = rec.written().len();
        let (mut tx, mut rx) = keys.into_channel(false);
        tx.send(&mut rec, &serde_json::to_vec(&clients_list()).unwrap())
            .await
            .unwrap();
        rx.recv(&mut rec).await.unwrap();

        // Send the same frame again on the same connection.
        let frame = rec.written()[handshake_len..].to_vec();
        rec.write_all(&frame).await.unwrap();
        let mut sent = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(2), rec.read_to_end(&mut sent)).await;
        assert!(read.is_ok(), "the hive must close the connection");
        assert!(sent.is_empty(), "no answer to a replayed frame");
    }

    #[tokio::test]
    async fn replayed_run_session_dispatches_nothing() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;

        // A stand-in endpoint registers as the attacker and records what
        // the hive sends it. It executes nothing.
        let mut endpoint = dial(&hive).await;
        endpoint.send(register("replay-target")).await;
        wait_for_client(&hive, "replay-target").await;

        // The original dispatch, with every byte the dispatcher sends recorded.
        let stream = TcpStream::connect(hive.addr).await.unwrap();
        let mut rec = Recorder::new(stream);
        let keys = Handshake::new(hive.psk.clone(), false)
            .client_handshake(&mut rec)
            .await
            .unwrap();
        let (mut tx, mut rx) = keys.into_channel(false);
        let run = json!({
            "jsonrpc": "2.0",
            "method": "technique.run",
            "params": {"technique": "T0000-REPLAY-TEST", "attacker": "replay-target", "victim": null, "params": null},
            "id": 1
        });
        tx.send(&mut rec, &serde_json::to_vec(&run).unwrap())
            .await
            .unwrap();
        let reply: Value = serde_json::from_slice(&rx.recv(&mut rec).await.unwrap()).unwrap();
        assert_eq!(reply["result"]["status"], "dispatched");
        let captured = rec.written().to_vec();

        let first = endpoint
            .next(Duration::from_secs(2))
            .await
            .expect("the original dispatch reaches the endpoint");
        assert_eq!(first["method"], "execute_technique");
        assert_eq!(first["params"]["technique"], "T0000-REPLAY-TEST");

        // Replay the whole captured session on a new connection.
        let mut replay = TcpStream::connect(hive.addr).await.unwrap();
        replay.write_all(&captured).await.unwrap();
        let (sent, _) = read_until_closed(&mut replay, Duration::from_secs(3)).await;
        assert!(
            sent.len() <= 75,
            "the hive sends at most its ServerHello, got {} bytes",
            sent.len()
        );

        assert!(
            endpoint.next(Duration::from_secs(1)).await.is_none(),
            "a replayed session must not dispatch again"
        );
    }

    fn source(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    /// Not told to give its slot up (the sender is still waiting).
    fn kept(admission: &mut Admission) -> bool {
        matches!(
            admission.evicted.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        )
    }

    fn evicted(admission: &mut Admission) -> bool {
        admission.evicted.try_recv().is_ok()
    }

    #[test]
    fn limiter_counts_slots_and_gives_them_back() {
        let limiter = ConnectionLimiter::new(ConnectionLimits {
            max_connections: 3,
            max_unauthenticated: 2,
            max_unauthenticated_per_source: 1,
        });
        let (a, b, c) = (source(1), source(2), source(3));

        // One more from an address that holds as many as it may takes the
        // slot of its own oldest, never another address's.
        let mut oldest = limiter.try_admit(a).unwrap();
        let mut first = limiter.try_admit(a).unwrap();
        assert!(evicted(&mut oldest) && kept(&mut first));
        assert_eq!(limiter.pending_handshakes(), 1);
        drop(oldest);
        assert_eq!(limiter.pending_handshakes(), 1);
        let _second = limiter.try_admit(b).unwrap();
        assert_eq!(limiter.pending_handshakes(), 2);

        // Authenticating frees the handshake and per-source slots but keeps
        // the connection slot.
        first.authenticated();
        assert_eq!(limiter.pending_handshakes(), 1);
        let _third = limiter.try_admit(a).unwrap();
        assert_eq!(limiter.try_admit(c).err(), Some(Refusal::Total));
        drop(first);
        let _fourth = limiter.try_admit(c).unwrap();
        assert_eq!(limiter.pending_handshakes(), 2);
    }

    #[test]
    fn full_handshake_pool_takes_the_oldest_slot_of_the_largest_source() {
        let limiter = ConnectionLimiter::new(ConnectionLimits {
            max_connections: 16,
            max_unauthenticated: 4,
            max_unauthenticated_per_source: 3,
        });
        let (a, b, c, d) = (source(1), source(2), source(3), source(4));
        let mut a1 = limiter.try_admit(a).unwrap();
        let mut a2 = limiter.try_admit(a).unwrap();
        let mut a3 = limiter.try_admit(a).unwrap();
        let mut b1 = limiter.try_admit(b).unwrap();

        // Full, a holding 3 and b 1: a newcomer from c takes a's oldest.
        let mut c1 = limiter.try_admit(c).unwrap();
        assert!(evicted(&mut a1));
        assert!(kept(&mut a2) && kept(&mut a3) && kept(&mut b1) && kept(&mut c1));
        assert_eq!(limiter.pending_handshakes(), 4);

        // a (2) still holds the most, so b's second takes a's next oldest.
        let mut b2 = limiter.try_admit(b).unwrap();
        assert!(evicted(&mut a2));
        assert!(kept(&mut a3) && kept(&mut b1) && kept(&mut c1));

        // Now a 1, b 2, c 1. b holds the most: it is refused rather than
        // pushing out itself or a smaller source.
        assert_eq!(limiter.try_admit(b).err(), Some(Refusal::Unauthenticated));
        assert!(kept(&mut a3) && kept(&mut b1) && kept(&mut b2) && kept(&mut c1));

        // An evicted handshake that ends later frees nothing a second time.
        drop(a1);
        drop(a2);
        assert_eq!(limiter.pending_handshakes(), 4);
        let mut d1 = limiter.try_admit(d).unwrap();
        assert!(evicted(&mut b1), "b's oldest goes, the pool was still full");
        assert!(kept(&mut a3) && kept(&mut b2) && kept(&mut c1) && kept(&mut d1));
    }

    #[test]
    fn full_pool_of_single_handshakes_takes_the_oldest() {
        // One handshake per address everywhere and none proven: a new
        // address takes the oldest slot. A flood from more addresses than
        // slots therefore pushes out any handshake that takes longer than a
        // pool's worth of its admissions -- milliseconds -- unless that
        // handshake's address has proved the key before (the next tests).
        let limiter = ConnectionLimiter::new(ConnectionLimits {
            max_connections: 16,
            max_unauthenticated: 3,
            max_unauthenticated_per_source: 3,
        });
        let mut first = limiter.try_admit(source(1)).unwrap();
        let mut second = limiter.try_admit(source(2)).unwrap();
        let mut third = limiter.try_admit(source(3)).unwrap();
        let mut fourth = limiter.try_admit(source(4)).unwrap();
        assert!(evicted(&mut first));
        assert!(kept(&mut second) && kept(&mut third) && kept(&mut fourth));
    }

    #[test]
    fn a_flood_of_new_addresses_never_displaces_a_proven_address() {
        let limiter = ConnectionLimiter::new(ConnectionLimits {
            max_connections: 512,
            max_unauthenticated: 4,
            max_unauthenticated_per_source: 4,
        });
        // A peer on source(1) proved the key earlier.
        limiter.try_admit(source(1)).unwrap().authenticated();
        let mut legit = limiter.try_admit(source(1)).unwrap();

        // Any number of addresses that have not: each newcomer is still
        // admitted, taking a slot from the flood, never from source(1).
        let mut flood = Vec::new();
        for n in 2..=250u8 {
            flood.push(limiter.try_admit(source(n)).expect("a new address is admitted"));
            assert!(kept(&mut legit), "displaced after {} flood admissions", n - 1);
        }
        assert_eq!(limiter.pending_handshakes(), 4);
    }

    #[test]
    fn an_unproven_newcomer_cannot_displace_a_proven_address() {
        let limiter = ConnectionLimiter::new(ConnectionLimits {
            max_connections: 16,
            max_unauthenticated: 2,
            max_unauthenticated_per_source: 2,
        });
        let (proven, new) = (source(1), source(2));
        limiter.try_admit(proven).unwrap().authenticated();
        let mut p1 = limiter.try_admit(proven).unwrap();
        let mut p2 = limiter.try_admit(proven).unwrap();
        // The count rule alone would give `new` p1's slot (2 > 0).
        assert_eq!(limiter.try_admit(new).err(), Some(Refusal::Unauthenticated));
        assert!(kept(&mut p1) && kept(&mut p2));
    }

    #[test]
    fn a_proven_newcomer_displaces_an_unproven_handshake() {
        let limiter = ConnectionLimiter::new(ConnectionLimits {
            max_connections: 16,
            max_unauthenticated: 2,
            max_unauthenticated_per_source: 2,
        });
        let (proven, new) = (source(1), source(2));
        limiter.try_admit(proven).unwrap().authenticated();
        let mut p1 = limiter.try_admit(proven).unwrap();
        let mut n1 = limiter.try_admit(new).unwrap();
        // Full, one each: the count rule alone would refuse `proven` (the
        // other address holds no more than it does).
        let mut p2 = limiter
            .try_admit(proven)
            .expect("an address that proved the key outranks one that has not");
        assert!(evicted(&mut n1));
        assert!(kept(&mut p1) && kept(&mut p2));
    }

    #[test]
    fn proven_addresses_are_bounded_and_the_stalest_is_forgotten() {
        let mut pending = PendingHandshakes::default();
        let address = |n: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
        for n in 0..MAX_PROVEN_SOURCES as u32 {
            pending.prove(address(n));
        }
        pending.prove(address(0)); // proved again: now the freshest
        pending.prove(address(MAX_PROVEN_SOURCES as u32));
        assert_eq!(pending.proven.len(), MAX_PROVEN_SOURCES);
        assert!(pending.is_proven(&address(0)));
        assert!(!pending.is_proven(&address(1)), "the stalest is forgotten");
        assert!(pending.is_proven(&address(MAX_PROVEN_SOURCES as u32)));
    }

    #[test]
    fn log_throttle_caps_lines_per_window() {
        let mut throttle = LogThrottle::new();
        for _ in 0..LOG_BURST {
            assert_eq!(throttle.admit(), Some(0));
        }
        assert_eq!(throttle.admit(), None);
        assert_eq!(throttle.admit(), None);
        throttle.window_start -= LOG_WINDOW;
        assert_eq!(throttle.admit(), Some(2));
    }

    // --- ICS dispatches: the victim's device first, then the verdict ------
    //
    // The attacker joins from 127.0.0.1 and the victim from 127.0.0.2, as two
    // hosts would from two addresses: an attacker's and a victim's address
    // swapped anywhere fails these (Linux routes all of 127/8).

    const ATTACKER_IP: &str = "127.0.0.1";
    const VICTIM_IP: &str = "127.0.0.2";

    fn ics_run(technique: &str, attacker: &str, victim: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "technique.run",
            "params": {"technique": technique, "attacker": attacker, "victim": victim, "params": null},
            "id": 1
        })
    }

    fn ready(id: &str, listen: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "technique.ready",
            "params": {"technique_id": id, "role": "Victim", "listen": listen, "protocol": "S7comm",
                       "note": "the fallback port 10102: 102 may not be bound"},
            "id": null
        })
    }

    fn result(id: &str, role: Option<&str>, status: &str, telemetry: Value, error: Option<&str>) -> Value {
        let mut params = json!({"technique_id": id, "status": status, "artifacts": [], "telemetry": telemetry,
                                "error": error});
        if let Some(r) = role {
            params["role"] = json!(r);
        }
        json!({"jsonrpc": "2.0", "method": "technique.result", "params": params, "id": null})
    }

    fn device_seen(peer: &str, requests: u32, listen: &str) -> Value {
        json!({"role": "victim", "device": {
            "protocol": "S7comm", "listen": listen, "port_note": "the fallback port 10102",
            "expected_peer": ATTACKER_IP, "peer": peer, "requests": requests,
            "operations": [["COTP Connection Request", 1], ["PLC STOP", 1]], "state_changes": ["PLC STOP (RUN -> STOP)"],
            "refused": [], "refused_total": 0, "ended": "the peer closed the connection, or was idle", "listened_ms": 900
        }})
    }

    fn attack_record(remote: Option<&str>, answered: bool) -> Value {
        json!({"role": "attacker", "ics": {
            "technique": "T0858-S7", "local": "127.0.0.1:40312", "remote": remote, "requests": 7, "replies": 7,
            "state_changes": ["Stop (PLC STOP (P_PROGRAM))"], "answered": answered, "partial": false,
            "identity": null, "summary": "RUN -> PLC STOP -> STOP -> ... -> RUN", "trace": []
        }})
    }

    fn status_of(id: &str) -> Value {
        json!({"jsonrpc": "2.0", "method": "technique.status", "params": {"technique_id": id}, "id": 3})
    }

    /// The journal's row for `id` once the hive gave its verdict, whose
    /// state never says otherwise.
    async fn verdict_of(hive: &TestHive, id: &str) -> Value {
        let started = Instant::now();
        loop {
            let reply = dial(hive).await.call(status_of(id)).await;
            if !reply["result"]["verdict"].is_null() {
                let row = reply["result"].clone();
                let state = if row["verdict"] == "NOT PROVEN" { "FAILED" } else { "DONE" };
                assert_eq!(row["state"], state, "{row}");
                return row;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "no verdict: {reply}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The journal's row for `id` once `ready` says so.
    async fn row_when(hive: &TestHive, id: &str, ready: impl Fn(&Value) -> bool) -> Value {
        let started = Instant::now();
        loop {
            let row = dial(hive).await.call(status_of(id)).await["result"].clone();
            if ready(&row) {
                return row;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "never so: {row}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[cfg(target_os = "linux")]
    async fn two_ends(hive: &TestHive) -> (Conn, Conn) {
        let mut attacker = dial(hive).await;
        attacker.send(register_current("ics-attacker")).await;
        let mut victim = try_dial_from(hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_current("ics-victim")).await;
        wait_for_client(hive, "ics-attacker").await;
        wait_for_client(hive, "ics-victim").await;
        (attacker, victim)
    }

    /// An ICS dispatch to the two ends, through the victim's ready: its id.
    #[cfg(target_os = "linux")]
    async fn dispatched(hive: &TestHive, attacker: &mut Conn, victim: &mut Conn, technique: &str, listen: &str) -> String {
        dispatched_to(hive, attacker, victim, technique, listen, ("ics-attacker", "ics-victim")).await
    }

    /// The same, of two ends with other names.
    #[cfg(target_os = "linux")]
    async fn dispatched_to(
        hive: &TestHive,
        attacker: &mut Conn,
        victim: &mut Conn,
        technique: &str,
        listen: &str,
        names: (&str, &str),
    ) -> String {
        let reply = dial(hive).await.call(ics_run(technique, names.0, names.1)).await;
        let id = reply["result"]["technique_id"].as_str().unwrap_or_else(|| panic!("{reply}")).to_string();
        assert_eq!(victim.next(Duration::from_secs(2)).await.unwrap()["method"], "execute_technique");
        victim.send(ready(&id, listen)).await;
        assert_eq!(attacker.next(Duration::from_secs(2)).await.unwrap()["method"], "execute_technique");
        id
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_ics_dispatch_gives_the_victim_the_attacker_and_proves_the_flow() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        assert_eq!(reply["result"]["verdict_pending"], true, "{reply}");
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        // The victim first, told who the attacker is -- the attacker's
        // address, not its own -- and how the hive sees the victim.
        let v = victim.next(Duration::from_secs(2)).await.expect("the victim's dispatch");
        assert_eq!(v["method"], "execute_technique");
        assert_eq!(v["params"]["role"], "victim");
        assert_eq!(v["params"]["attacker_ip"], ATTACKER_IP);
        assert_eq!(v["params"]["attacker_hostname"], "ics-attacker");
        assert_eq!(v["params"]["own_ip"], VICTIM_IP);
        assert_eq!(v["params"]["device_deadline_secs"], 120);
        // The attacker waits for the device; a ready from anyone but the
        // victim changes nothing.
        assert!(attacker.next(Duration::from_millis(400)).await.is_none(), "dispatched before the device listened");
        attacker.send(ready(&id, "127.0.0.2:102")).await;
        assert!(attacker.next(Duration::from_millis(400)).await.is_none(), "a ready from the attacker dispatched it");
        victim.send(ready(&id, "127.0.0.2:102")).await;
        let a = attacker.next(Duration::from_secs(2)).await.expect("the attacker's dispatch");
        assert_eq!(a["params"]["role"], "attacker");
        assert_eq!(a["params"]["victim_ip"], VICTIM_IP);
        assert_eq!(a["params"]["victim_hostname"], "ics-victim");
        assert_eq!(a["params"]["target_port"], 102);
        // A second ready dispatches nothing more.
        victim.send(ready(&id, "127.0.0.2:102")).await;
        assert!(attacker.next(Duration::from_millis(300)).await.is_none());
        // Both ends report; the victim as an older client would, with no role.
        victim.send(result(&id, None, "Success", device_seen("127.0.0.1:40312", 7, "127.0.0.2:102"), None)).await;
        attacker
            .send(result(&id, Some("Attacker"), "Success", attack_record(Some("127.0.0.2:102"), true), None))
            .await;
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "FLOW PROVEN", "{row}");
        let why = row["verdict_reason"].as_str().unwrap();
        assert!(why.starts_with("ics-attacker 127.0.0.1:40312 -> ics-victim 127.0.0.2:102"), "{why}");
        assert!(why.contains("served 7 request(s) from 127.0.0.1:40312"), "{why}");
        assert!(why.ends_with("both ends saw the same connection"), "{why}");
        assert_eq!(row["attacker"], "ics-attacker");
        assert_eq!(row["victim"], "ics-victim");
        assert_eq!(row["victim_result"]["telemetry"]["device"]["requests"], 7);
        assert_eq!(row["attacker_result"]["telemetry"]["ics"]["remote"], "127.0.0.2:102");
        let recent = dial(&hive)
            .await
            .call(json!({"jsonrpc": "2.0", "method": "techniques.recent", "params": {"limit": 5}, "id": 4}))
            .await;
        assert_eq!(recent["result"]["dispatches"][0]["verdict"], "FLOW PROVEN", "{recent}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_flow_on_the_devices_fallback_port_is_proven_there_only() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let id = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:10102").await;
        victim
            .send(result(&id, Some("Victim"), "Success", device_seen("127.0.0.1:40312", 7, "127.0.0.2:10102"), None))
            .await;
        attacker
            .send(result(&id, Some("Attacker"), "Success", attack_record(Some("127.0.0.2:10102"), true), None))
            .await;
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "FLOW PROVEN ON FALLBACK PORT", "{row}");
        assert!(row["verdict_reason"].as_str().unwrap().contains("the path on 102/tcp was not tested"), "{row}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_technique_dispatched_by_name_is_judged_on_its_services_port() {
        // technique.run takes a name as well as an ID (either form): the
        // service's port is the resolved technique's, never the typed text's.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        for (typed, listen, wanted, standard) in [
            ("Change Operating Mode (S7comm)", "127.0.0.2:10102", "FLOW PROVEN ON FALLBACK PORT", 102),
            ("change_operating_mode_(s7comm)", "127.0.0.2:10102", "FLOW PROVEN ON FALLBACK PORT", 102),
            ("Change Operating Mode (Modbus TCP)", "127.0.0.2:5020", "FLOW PROVEN ON FALLBACK PORT", 502),
            ("Change Operating Mode (S7comm)", "127.0.0.2:102", "FLOW PROVEN", 102),
        ] {
            let id = dispatched(&hive, &mut attacker, &mut victim, typed, listen).await;
            victim
                .send(result(&id, Some("Victim"), "Success", device_seen("127.0.0.1:40312", 7, listen), None))
                .await;
            attacker
                .send(result(&id, Some("Attacker"), "Success", attack_record(Some(listen), true), None))
                .await;
            let row = verdict_of(&hive, &id).await;
            assert_eq!(row["verdict"], wanted, "{typed} on {listen}: {row}");
            let why = row["verdict_reason"].as_str().unwrap();
            let fallback_text = format!("the path on {standard}/tcp was not tested");
            assert_eq!(why.contains(&fallback_text), wanted != "FLOW PROVEN", "{typed} on {listen}: {why}");
            assert_eq!(row["technique"], typed, "the journal keeps what the operator typed");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_attacker_that_does_not_go_to_the_dispatched_port_is_never_sent_an_ics_dispatch() {
        // Main's 1.10.0 registers ["attacker", "victim"] and ignores
        // target_port: it would go to the victim's 102/502, to whatever
        // holds it when the device fell back.  Refused before the victim
        // is told anything.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut old = dial(&hive).await;
        old.send(register_with("ics-attacker", &["attacker", "victim"])).await;
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_current("ics-victim")).await;
        wait_for_client(&hive, "ics-attacker").await;
        wait_for_client(&hive, "ics-victim").await;
        for (typed, port) in [("T0858-S7", 102), ("Change Operating Mode (Modbus TCP)", 502)] {
            let reply = dial(&hive).await.call(ics_run(typed, "ics-attacker", "ics-victim")).await;
            assert_eq!(reply["error"]["code"], -32005, "{reply}");
            let e = reply["error"]["message"].as_str().unwrap_or_else(|| panic!("{reply}"));
            assert!(
                e.starts_with(
                    "ICS dispatch refused: the attacker ics-attacker (SignalBench test) did not register with the \
                     'ics-dispatch-port' capability"
                ),
                "{e}"
            );
            assert!(e.contains(&format!("would go to 127.0.0.2:{port}, to whatever holds that port")), "{e}");
        }
        assert!(victim.next(Duration::from_millis(400)).await.is_none(), "the victim was dispatched");
        assert!(old.next(Duration::from_millis(100)).await.is_none(), "the attacker was dispatched");
        let recent = dial(&hive)
            .await
            .call(json!({"jsonrpc": "2.0", "method": "techniques.recent", "params": {"limit": 5}, "id": 4}))
            .await;
        assert_eq!(recent["result"]["dispatches"], json!([]), "{recent}");
        // With no victim it is dispatched to it: it goes to the sinkhole.
        sent_alone(&hive, &mut old, "ics-attacker", "T0858-S7").await;
        // The same host upgraded (registered as this release's client): sent.
        let mut current = dial(&hive).await;
        current.send(register_current("ics-attacker")).await;
        let started = Instant::now();
        let reply = loop {
            let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
            if reply["error"]["code"] != -32005 || started.elapsed() > Duration::from_secs(5) {
                break reply;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(reply["result"]["verdict_pending"], true, "{reply}");
        let v = victim.next(Duration::from_secs(2)).await.expect("the victim's dispatch");
        assert_eq!(v["params"]["attacker_ip"], ATTACKER_IP);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_device_that_saw_another_source_is_not_proven() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let id = dispatched(&hive, &mut attacker, &mut victim, "T0888-MODBUS", "127.0.0.2:5020").await;
        victim
            .send(result(&id, Some("Victim"), "Success", device_seen("10.0.0.9:5555", 3, "127.0.0.2:5020"), None))
            .await;
        attacker
            .send(result(&id, Some("Attacker"), "Success", attack_record(Some("127.0.0.2:5020"), true), None))
            .await;
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "NOT PROVEN");
        assert!(row["verdict_reason"].as_str().unwrap().contains("saw no connection from the attacker 127.0.0.1"), "{row}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_attacker_reaches_the_hive_with_its_reason_and_stops_the_victim() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let id = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:10102").await;
        let refusal = "Failed to execute technique: ICS traffic refused: the dispatch names port 22";
        attacker
            .send(result(&id, Some("Attacker"), "Failed", json!({"role": "attacker"}), Some(refusal)))
            .await;
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "NOT PROVEN");
        assert!(row["verdict_reason"].as_str().unwrap().starts_with("the attacker never connected"), "{row}");
        assert_eq!(row["error"], format!("attacker: {refusal}"));
        assert_eq!(row["attacker_result"]["error"], refusal);
        // The victim's device is told to stop listening, and why.
        let stop = victim.next(Duration::from_secs(2)).await.expect("the victim's abort");
        assert_eq!(stop["method"], "abort_technique");
        assert_eq!(stop["params"]["technique_id"], id.as_str());
        assert!(stop["params"]["reason"].as_str().unwrap().starts_with("NOT PROVEN: the attacker never connected"), "{stop}");
        // Stopped, it still reports what it saw: kept, though the verdict is
        // in; then a late abort's result (the task had finished) changes
        // nothing -- each role reports once.
        let mut seen = device_seen("127.0.0.1:1", 0, "127.0.0.2:10102");
        seen["device"]["peer"] = Value::Null;
        seen["device"]["refused_total"] = json!(2);
        seen["device"]["ended"] = json!("stopped by the hive (NOT PROVEN: ...) with no connection from 127.0.0.1");
        victim.send(result(&id, Some("Victim"), "Failed", seen, Some("no connection from 127.0.0.1 was served"))).await;
        victim
            .send(result(&id, Some("Victim"), "Aborted", json!({"role": "victim"}), Some("Aborted by server request")))
            .await;
        let row = row_when(&hive, &id, |r| !r["victim_result"].is_null()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let row2 = dial(&hive).await.call(status_of(&id)).await["result"].clone();
        assert_eq!(row["victim_result"], row2["victim_result"]);
        assert_eq!(row2["victim_result"]["telemetry"]["device"]["refused_total"], 2, "{row2}");
        assert_eq!(row2["error"], format!("attacker: {refusal}; victim: no connection from 127.0.0.1 was served"));
        assert_eq!(row2["state"], "FAILED", "{row2}");
    }

    fn accepted(id: &str, role: &str, peer: &str, listen: &str) -> Value {
        json!({"jsonrpc": "2.0", "method": METHOD_ACCEPTED, "id": null,
               "params": {"technique_id": id, "role": role, "peer": peer, "listen": listen}})
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_attacker_hears_only_what_the_dispatchs_own_victim_accepted_and_once() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let mut other = try_dial_from(&hive, [127, 0, 0, 3]).await.unwrap();
        other.send(register_current("ics-other")).await;
        wait_for_client(&hive, "ics-other").await;
        let mut stranger = dial(&hive).await;
        // One at the victim's address under another name.
        let mut neighbour = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        neighbour.send(register_current("ics-neighbour")).await;
        wait_for_client(&hive, "ics-neighbour").await;
        let quiet = Duration::from_millis(300);
        // Before its device has said it listens, a victim has accepted nobody.
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap_or_else(|| panic!("{reply}")).to_string();
        victim.next(Duration::from_secs(2)).await.expect("the victim's dispatch");
        let right = accepted(&id, "Victim", "127.0.0.1:40312", "127.0.0.2:102");
        victim.send(right.clone()).await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        assert_eq!(attacker.next(Duration::from_secs(2)).await.unwrap()["method"], "execute_technique");
        assert!(attacker.next(quiet).await.is_none(), "told of a connection from before it was sent");
        // Another client, one at the victim's address, one under its name at
        // another address, the attacker itself, and one that never registered.
        let mut twin = try_dial_from(&hive, [127, 0, 0, 9]).await.unwrap();
        twin.send(register_current("ics-victim")).await;
        for (who, conn) in [
            ("another client", &mut other),
            ("another client at its address", &mut neighbour),
            ("a host that joined under its name", &mut twin),
            ("a stranger", &mut stranger),
        ] {
            conn.send(right.clone()).await;
            conn.call(clients_list()).await;
            assert!(attacker.next(quiet).await.is_none(), "told by {who}");
        }
        attacker.send(right.clone()).await;
        assert!(attacker.next(quiet).await.is_none(), "told by itself");
        // The victim, of a connection that is not the attacker's, or not one
        // to its device; or for a dispatch that is none.
        for wrong in [
            accepted(&id, "Attacker", "127.0.0.1:40312", "127.0.0.2:102"),
            accepted(&id, "Victim", "127.0.0.9:40312", "127.0.0.2:102"),
            accepted(&id, "Victim", "127.0.0.1:40312", "127.0.0.2:10102"),
            accepted(&id, "Victim", "127.0.0.1:40312", "127.0.0.9:102"),
            accepted(&id, "Victim", "127.0.0.1", "127.0.0.2:102"),
            accepted("another", "Victim", "127.0.0.1:40312", "127.0.0.2:102"),
        ] {
            victim.send(wrong.clone()).await;
            victim.call(clients_list()).await;
            assert!(attacker.next(quiet).await.is_none(), "told of {wrong}");
        }
        // Its own: passed on as it is, once.
        victim.send(right.clone()).await;
        let told = attacker.next(Duration::from_secs(2)).await.expect("what the victim's device accepted");
        assert_eq!((told["method"].as_str(), &told["params"]), (Some(METHOD_ACCEPTED), &right["params"]));
        victim.send(right).await;
        victim.send(accepted(&id, "Victim", "127.0.0.1:40313", "127.0.0.2:102")).await;
        victim.call(clients_list()).await;
        assert!(attacker.next(quiet).await.is_none(), "told twice");
        for bystander in [&mut victim, &mut other, &mut neighbour, &mut twin, &mut stranger] {
            assert!(bystander.next(Duration::from_millis(100)).await.is_none());
        }
    }

    /// A technique of three connections: word of each is passed on under its
    /// number, once, of no fourth, and the device is told when the attacker
    /// is done.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_attacker_hears_of_each_of_several_connections_and_the_device_that_it_is_done() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let quiet = Duration::from_millis(300);
        let at = "127.0.0.2:2404";
        let numbered = |id: &str, number: u32, peer: &str| {
            let mut said = accepted(id, "Victim", peer, at);
            if number > 0 {
                said["params"]["number"] = json!(number);
            }
            said
        };
        // A device that listens for another number of services than the
        // technique has is another release's: the attacker is not sent.
        let reply = dial(&hive).await.call(ics_run("T1692.001-IEC104", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap_or_else(|| panic!("{reply}")).to_string();
        let sent = victim.next(Duration::from_secs(2)).await.expect("the victim's dispatch");
        assert_eq!(sent["params"]["device_deadline_secs"], 180);
        let mut two = ready(&id, at);
        two["params"]["more"] = json!(["127.0.0.2:102"]);
        victim.send(two).await;
        let row = verdict_of(&hive, &id).await;
        assert!(row["verdict_reason"].as_str().unwrap().contains("listens for 2 service(s), but the technique has 1"), "{row}");
        assert_eq!(victim.next(Duration::from_secs(2)).await.expect("its stop")["method"], "abort_technique");
        assert!(attacker.next(quiet).await.is_none(), "the attacker was sent");

        // Several services: as many as the technique has, each at the victim's
        // address.  A second one that is elsewhere would take the attacker's
        // second connection there.
        let two = ["127.0.0.2:21", "127.0.0.2:23"];
        let three = ["127.0.0.2:2404", "127.0.0.2:102", "127.0.0.2:3128"];
        let elsewhere = "the victim's device listens on 127.0.0.9:";
        let wrong: [(&str, &[&str], &str); 5] = [
            ("T1694.001-SEL", &two[..1], "listens for 1 service(s), but the technique has 2"),
            ("T1694.001-SEL", &["127.0.0.2:21", "127.0.0.9:23"], elsewhere),
            ("T1694.001-SEL", &["127.0.0.2:21", "nowhere"], "reported listening on 'nowhere', not an address"),
            ("T1692.001-INDUSTROYER", &three[..2], "listens for 2 service(s), but the technique has 3"),
            ("T1692.001-INDUSTROYER", &[three[0], three[1], "127.0.0.9:3128"], elsewhere),
        ];
        for (technique, listens, wanted) in wrong {
            let reply = dial(&hive).await.call(ics_run(technique, "ics-attacker", "ics-victim")).await;
            let id = reply["result"]["technique_id"].as_str().unwrap_or_else(|| panic!("{reply}")).to_string();
            victim.next(Duration::from_secs(2)).await.expect("the victim's dispatch");
            let mut said = ready(&id, listens[0]);
            said["params"]["more"] = json!(&listens[1..]);
            victim.send(said).await;
            let row = verdict_of(&hive, &id).await;
            assert_eq!(row["verdict"], "NOT PROVEN", "{technique} {listens:?}: {row}");
            assert!(row["verdict_reason"].as_str().unwrap().contains(wanted), "{technique} {listens:?}: {row}");
            assert_eq!(victim.next(Duration::from_secs(2)).await.expect("its stop")["method"], "abort_technique");
            assert!(attacker.next(quiet).await.is_none(), "{technique} {listens:?}: the attacker was sent");
        }

        let id = dispatched(&hive, &mut attacker, &mut victim, "T1692.001-IEC104", at).await;
        for (number, port) in [(0, 40001), (1, 40002), (2, 40003)] {
            let said = numbered(&id, number, &format!("127.0.0.1:{port}"));
            victim.send(said.clone()).await;
            let told = attacker.next(Duration::from_secs(2)).await.expect("what the victim's device accepted");
            assert_eq!((told["method"].as_str(), &told["params"]), (Some(METHOD_ACCEPTED), &said["params"]));
        }
        // Again, another under a number that is taken, one more than the
        // technique opens, and a number that is none.
        for (number, port) in [(1, 40002), (2, 40009), (3, 40004), (u32::MAX, 40005)] {
            victim.send(numbered(&id, number, &format!("127.0.0.1:{port}"))).await;
            victim.call(clients_list()).await;
            assert!(attacker.next(quiet).await.is_none(), "told of {number}");
        }
        assert!(victim.next(quiet).await.is_none(), "stopped before the attacker was done");
        let mut record = attack_record(Some(at), true);
        record["ics"]["legs"] = json!([{"service": "IEC 104", "port": 2404, "remote": at, "connections": 3,
                                        "requests": 7, "replies": 7, "answered": true}]);
        attacker.send(result(&id, Some("Attacker"), "Success", record, None)).await;
        let stop = victim.next(Duration::from_secs(2)).await.expect("the device's stop");
        assert_eq!(stop["method"], "abort_technique");
        assert_eq!(stop["params"], json!({"technique_id": id.clone(), "reason": "the attacker is done"}));
        let mut seen = device_seen("127.0.0.1:40001", 7, at);
        seen["device"]["legs"] = json!([{"service": "IEC 104", "port": 2404, "listen": at, "port_note": null,
                                         "connections": 3, "planned": 3, "requests": 7, "ended": "closed"}]);
        victim.send(result(&id, Some("Victim"), "Success", seen, None)).await;
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "FLOW PROVEN", "{row}");
        assert!(row["verdict_reason"].as_str().unwrap().contains("IEC 104 (2404/tcp): 3 connection(s), 7 request(s) served"), "{row}");
        assert!(victim.next(quiet).await.is_none(), "stopped twice");
    }

    /// The device of a victim that was away when the attacker was done with
    /// it, or when the verdict was given: told to stop when its client is
    /// back, not left listening to its deadline.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_victim_that_was_away_as_its_device_was_to_stop_is_told_when_it_returns() {
        let hive = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let at = "127.0.0.2:2404";
        let several = dispatched(&hive, &mut attacker, &mut victim, "T1692.001-IEC104", at).await;
        let settled = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        let running = dispatched(&hive, &mut attacker, &mut victim, "T0868-S7", "127.0.0.2:102").await;
        let unsent = dispatched(&hive, &mut attacker, &mut victim, "T0846-MODBUS", "127.0.0.2:502").await;
        drop(victim);
        wait_for_status(&hive, "ics-victim", "Disconnected").await;
        // One attacker is done, its verdict waiting for the victim's report;
        // another never connected, which is a verdict.
        let mut record = attack_record(Some(at), true);
        record["ics"]["legs"] = json!([{"service": "IEC 104", "port": 2404, "remote": at, "connections": 2,
                                        "requests": 7, "replies": 7, "answered": true}]);
        attacker.send(result(&several, Some("Attacker"), "Success", record, None)).await;
        let refusal = Some("connection refused");
        attacker.send(result(&settled, Some("Attacker"), "Failed", json!({"role": "attacker"}), refusal)).await;
        assert_eq!(verdict_of(&hive, &settled).await["verdict"], "NOT PROVEN");
        row_when(&hive, &several, |r| !r["attacker_result"].is_null()).await;
        // Back, it says what it still runs, and is told of those two only.
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_running("ics-victim", &[&running, &several, "another", &settled, &unsent])).await;
        for (id, why) in [(&several, "the attacker is done"), (&settled, "the hive has given its verdict")] {
            let stop = victim.next(Duration::from_secs(2)).await.expect("the device's stop");
            assert_eq!(stop["method"], "abort_technique", "{stop}");
            assert_eq!(stop["params"], json!({"technique_id": id, "reason": why}));
        }
        assert!(victim.next(Duration::from_millis(300)).await.is_none(), "stopped what still runs");
        // Another client that says it runs them is no victim of theirs.
        let mut other = try_dial_from(&hive, [127, 0, 0, 3]).await.unwrap();
        other.send(register_running("ics-other", &[&several, &settled])).await;
        other.call(clients_list()).await;
        assert!(other.next(Duration::from_millis(300)).await.is_none(), "told of another's device");
    }

    #[test]
    fn a_reason_is_cut_between_two_words() {
        let reason = "accepted it (from 10.200.30.101:43872), caf\u{e9} -- so it was closed unused";
        for max in "accepted".len()..=reason.chars().count() {
            let told = brief(reason, max);
            match told.strip_suffix(" ...") {
                Some(head) => assert!(head.len() <= max && reason.starts_with(&format!("{head} ")), "{max}: {told}"),
                None => assert_eq!((told.as_str(), max), (reason, reason.chars().count())),
            }
        }
        assert_eq!(brief("10.200.30.101", 4), "10.2 ...", "one word longer than that");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_attacker_whose_connection_went_elsewhere_settles_it_and_the_victim_is_stopped_at_once() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let id = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        // The 200 characters the victim is told end inside the last address.
        let why = "10.200.30.94:5900: NO REQUEST WAS SENT to 10.200.30.94:5900: the connection opened, but the victim's \
                   device did not confirm within 10.0 s that it accepted it (from 10.200.30.101:43872), so it was \
                   closed unused";
        let mut record = attack_record(None, false);
        record["ics"]["unconfirmed"] = json!(true);
        record["ics"]["summary"] = json!(why);
        attacker.send(result(&id, Some("Attacker"), "Failed", record, Some(why))).await;
        // Its device would listen for 120 s.
        let stop = victim.next(Duration::from_secs(2)).await.expect("the victim's abort");
        assert_eq!((stop["method"].as_str(), stop["params"]["technique_id"].as_str()), (Some("abort_technique"), Some(id.as_str())));
        let told = stop["params"]["reason"].as_str().unwrap();
        assert!(told.starts_with("NOT PROVEN: the attacker sent no request: "), "{told}");
        assert!(told.ends_with(" that it accepted it (from ..."), "{told}");
        let row = verdict_of(&hive, &id).await;
        assert_eq!((row["verdict"].as_str(), row["state"].as_str()), (Some("NOT PROVEN"), Some("FAILED")));
        assert_eq!(row["verdict_reason"], format!("the attacker sent no request: {why}"));
    }

    /// Whichever end lost the hive as the device accepted the connection:
    /// the attacker hears of it once that end is back, and goes on.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_end_that_was_away_as_the_connection_was_accepted_hears_or_says_it_when_it_returns() {
        let hive = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let right = |id: &str| accepted(id, "Victim", "127.0.0.1:40312", "127.0.0.2:102");
        // The attacker's client: told when it is back.
        let id = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        drop(attacker);
        wait_for_status(&hive, "ics-attacker", "Disconnected").await;
        victim.send(right(&id)).await;
        victim.call(clients_list()).await;
        let mut attacker = dial(&hive).await;
        attacker.send(register_running("ics-attacker", &[&id])).await;
        let told = attacker.next(Duration::from_secs(2)).await.expect("what the victim's device accepted");
        assert_eq!((told["method"].as_str(), &told["params"]), (Some(METHOD_ACCEPTED), &right(&id)["params"]));
        let done = |id: &str| {
            let seen = device_seen("127.0.0.1:40312", 7, "127.0.0.2:102");
            let sent = attack_record(Some("127.0.0.2:102"), true);
            (result(id, Some("Victim"), "Success", seen, None), result(id, Some("Attacker"), "Success", sent, None))
        };
        let (seen, sent) = done(&id);
        victim.send(seen).await;
        attacker.send(sent).await;
        assert_eq!(verdict_of(&hive, &id).await["verdict"], "FLOW PROVEN");
        // The victim's: it says all of it again, and the attacker is told
        // what it had not heard, but not sent again.
        let id = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        drop(victim);
        wait_for_status(&hive, "ics-victim", "Disconnected").await;
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_running("ics-victim", &[&id])).await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        victim.send(right(&id)).await;
        let told = attacker.next(Duration::from_secs(2)).await.expect("what the victim's device accepted");
        assert_eq!((told["method"].as_str(), &told["params"]), (Some(METHOD_ACCEPTED), &right(&id)["params"]));
        let (seen, sent) = done(&id);
        victim.send(seen).await;
        attacker.send(sent).await;
        assert_eq!(verdict_of(&hive, &id).await["verdict"], "FLOW PROVEN");
    }

    /// A client's way to the hive, from an address of its own, which a test
    /// can hold in either direction and cut: what was held is lost.
    #[cfg(target_os = "linux")]
    struct Line {
        addr: SocketAddr,
        /// Held: what goes to the hive, what comes from it.
        hold: tokio::sync::watch::Sender<(bool, bool)>,
        cut: tokio::sync::watch::Sender<()>,
        /// How many bytes were held, and how many connections there were.
        held: Arc<std::sync::atomic::AtomicUsize>,
        joined: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(target_os = "linux")]
    impl Line {
        async fn to(hive: SocketAddr, from: [u8; 4]) -> Line {
            use std::sync::atomic::Ordering::SeqCst;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let line = Line {
                addr: listener.local_addr().unwrap(),
                hold: tokio::sync::watch::Sender::new((false, false)),
                cut: tokio::sync::watch::Sender::new(()),
                held: Arc::default(),
                joined: Arc::default(),
            };
            let (hold, cut, held, joined) = (line.hold.subscribe(), line.cut.subscribe(), line.held.clone(), line.joined.clone());
            tokio::spawn(async move {
                while let Ok((client, _)) = listener.accept().await {
                    let socket = tokio::net::TcpSocket::new_v4().unwrap();
                    socket.bind(SocketAddr::from((from, 0))).unwrap();
                    let server = socket.connect(hive).await.unwrap();
                    joined.fetch_add(1, SeqCst);
                    let (from_client, to_client) = client.into_split();
                    let (from_server, to_server) = server.into_split();
                    let up = Self::carry(from_client, to_server, hold.clone(), |h| h.0, held.clone());
                    let down = Self::carry(from_server, to_client, hold.clone(), |h| h.1, held.clone());
                    let mut cut = cut.clone();
                    cut.mark_unchanged();
                    tokio::spawn(async move {
                        tokio::select! {
                            biased; // what is held when it is cut is lost
                            _ = cut.changed() => {}
                            () = up => {}
                            () = down => {}
                        }
                    });
                }
            });
            line
        }

        async fn carry(
            mut from: tokio::net::tcp::OwnedReadHalf,
            mut to: tokio::net::tcp::OwnedWriteHalf,
            mut hold: tokio::sync::watch::Receiver<(bool, bool)>,
            holds: fn(&(bool, bool)) -> bool,
            held: Arc<std::sync::atomic::AtomicUsize>,
        ) {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let holding = holds(&hold.borrow());
                if holding {
                    held.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                    let _ = hold.wait_for(|h| !holds(h)).await;
                }
                if to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }

        /// Once something is held.
        async fn holds_something(&self, what: &str) {
            let started = Instant::now();
            while self.held.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                assert!(started.elapsed() < Duration::from_secs(5), "never held: {what}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    /// Two real clients and a real flow: both lose the hive after the
    /// attacker has connected and before anyone could tell it that the device
    /// accepted that, and what the victim said is lost.  It waits, sending
    /// nothing; the clients join again, and the flow is proven.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_control_connection_lost_before_the_confirmation_still_ends_proven() {
        use crate::voltron::VoltronClient;
        let _ports = crate::safety::ics_device::PORTS_IN_USE.lock().await;
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let attackers = Line::to(hive.addr, [127, 0, 0, 1]).await;
        let victims = Line::to(hive.addr, [127, 0, 0, 2]).await;
        let mut clients = Vec::new();
        for (name, line, ip) in [("ics-attacker", &attackers, ATTACKER_IP), ("ics-victim", &victims, VICTIM_IP)] {
            let mut client = VoltronClient::new_with_psk(line.addr.to_string(), name.into(), hive.psk.clone(), false)
                .with_backoff(Duration::from_millis(50), Duration::from_millis(100))
                .joining_from(ip.parse().unwrap());
            clients.push(tokio::spawn(async move { client.run_with_reconnect().await }));
            wait_for_client(&hive, name).await;
        }
        // The attacker's dispatch is held until nothing the victim says gets
        // through any more.
        attackers.hold.send_replace((false, true));
        let mut run = ics_run("T0888-S7", "ics-attacker", "ics-victim");
        run["params"]["params"] = json!({"log_file": hive.dir.path().join("flow.log")});
        let reply = dial(&hive).await.call(run).await;
        let id = reply["result"]["technique_id"].as_str().unwrap_or_else(|| panic!("{reply}")).to_string();
        attackers.holds_something("the attacker's dispatch").await;
        victims.hold.send_replace((true, false));
        attackers.hold.send_replace((false, false));
        victims.holds_something("the word that the device accepted the attacker").await;
        for line in [&victims, &attackers] {
            line.cut.send_replace(());
            line.hold.send_replace((false, false));
        }
        let row = verdict_of(&hive, &id).await;
        let proven = ["FLOW PROVEN", "FLOW PROVEN ON FALLBACK PORT"];
        assert!(row["verdict"].as_str().is_some_and(|v| proven.contains(&v)), "{row}");
        for line in [&victims, &attackers] {
            assert!(line.joined.load(std::sync::atomic::Ordering::SeqCst) >= 2, "its client never lost the hive");
        }
        for client in clients {
            client.abort();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn no_peer_to_peer_dispatch_unless_both_ends_confirm_the_connection() {
        // 1.10.0's client has every capability but the new one: as a victim
        // it never says what it accepted, as an attacker it does not wait.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let old = ["attacker", "victim", CAPABILITY_ICS_DISPATCH_PORT];
        let register = |name: &str, current: bool| {
            if current {
                register_current(name)
            } else {
                register_with(name, &old)
            }
        };
        let too_old = |end: &str| format!("the {end} {end} (SignalBench test)");
        for (attacker_confirms, victim_confirms, named) in [
            (true, false, too_old("victim")),
            (false, true, too_old("attacker")),
            (false, false, format!("{} and {}", too_old("attacker"), too_old("victim"))),
        ] {
            let mut attacker = dial(&hive).await;
            attacker.send(register("attacker", attacker_confirms)).await;
            attacker.call(clients_list()).await;
            let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
            victim.send(register("victim", victim_confirms)).await;
            victim.call(clients_list()).await;
            for (technique, kind) in [("T0858-S7", "ICS dispatch"), ("T1021.005", "peer-to-peer dispatch")] {
                let reply = dial(&hive).await.call(ics_run(technique, "attacker", "victim")).await;
                assert_eq!(reply["error"]["code"], -32005, "{technique}: {reply}");
                let e = reply["error"]["message"].as_str().unwrap();
                let wanted = format!("{kind} refused: {named} did not register with the 'confirmed-connection' capability");
                assert!(e.starts_with(&wanted), "{e}");
                assert!(e.contains("with an older SignalBench at either end") && e.contains("nothing was run") && e.contains("upgrade"), "{e}");
            }
            assert!(victim.next(Duration::from_millis(300)).await.is_none(), "the victim was dispatched");
            assert!(attacker.next(Duration::from_millis(100)).await.is_none(), "the attacker was dispatched");
            // With no victim nobody has to confirm anything.
            sent_alone(&hive, &mut attacker, "attacker", "T0858-S7").await;
        }
    }

    /// A technique that came with 1.11.0 is refused before the victim is told
    /// anything when either client is older: one end would not know it.  The
    /// older techniques run between the two releases as before.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn no_technique_of_1_11_goes_between_two_ends_when_one_does_not_know_it() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let register = |name: &str, current: bool| {
            // As 1.10.1's client registers.
            let old = ["attacker", "victim", CAPABILITY_ICS_DISPATCH_PORT, CAPABILITY_CONFIRMED_CONNECTION];
            let mut r = if current { register_current(name) } else { register_with(name, &old) };
            r["params"]["version"] = json!(if current { "1.11.0" } else { "1.10.1" });
            r
        };
        for (attacker_knows, victim_knows, who) in [
            (true, false, "the victim victim (SignalBench 1.10.1) does not know "),
            (false, true, "the attacker attacker (SignalBench 1.10.1) does not know "),
            (false, false, "the attacker attacker (SignalBench 1.10.1) and the victim victim (SignalBench 1.10.1) do not know "),
        ] {
            let mut attacker = dial(&hive).await;
            attacker.send(register("attacker", attacker_knows)).await;
            attacker.call(clients_list()).await;
            let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
            victim.send(register("victim", victim_knows)).await;
            victim.call(clients_list()).await;
            for (technique, kind) in [
                ("T1692.001-IEC104", "ICS dispatch"),
                ("T0846-MODBUS", "ICS dispatch"),
                ("T1110.001-S7", "ICS dispatch"),
                ("T1071-IOC-HAVEX", "peer-to-peer dispatch"),
            ] {
                let reply = dial(&hive).await.call(ics_run(technique, "attacker", "victim")).await;
                assert_eq!(reply["error"]["code"], -32005, "{technique}: {reply}");
                let e = reply["error"]["message"].as_str().unwrap();
                let wanted = format!(
                    "{kind} refused: {who}{technique} -- nothing was run; upgrade the client"
                );
                assert_eq!(e, wanted);
            }
            assert!(victim.next(Duration::from_millis(300)).await.is_none(), "the victim was dispatched");
            assert!(attacker.next(Duration::from_millis(100)).await.is_none(), "the attacker was dispatched");
            dispatched_to(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102", ("attacker", "victim")).await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_attacker_that_comes_back_older_than_it_was_is_not_sent() {
        let hive = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let (attacker, mut victim) = two_ends(&hive).await;
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        victim.next(Duration::from_secs(2)).await.unwrap();
        drop(attacker);
        wait_for_status(&hive, "ics-attacker", "Disconnected").await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        victim.call(clients_list()).await;
        let mut old = dial(&hive).await;
        old.send(register_with("ics-attacker", &["attacker", "victim", CAPABILITY_ICS_DISPATCH_PORT])).await;
        let row = verdict_of(&hive, &id).await;
        let why = row["verdict_reason"].as_str().unwrap();
        assert!(why.contains("does not wait for the victim's device to confirm its connection: not dispatched"), "{why}");
        assert!(old.next(Duration::from_millis(300)).await.is_none(), "dispatched");
        assert_eq!(victim.next(Duration::from_secs(2)).await.unwrap()["method"], "abort_technique");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_victim_that_never_listens_is_not_proven_and_the_attacker_never_goes() {
        let hive = spawn_configured(|s| s.with_ready_timeout(Duration::from_millis(300))).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let reply = dial(&hive).await.call(ics_run("T0868-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        assert_eq!(victim.next(Duration::from_secs(2)).await.unwrap()["method"], "execute_technique");
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "NOT PROVEN");
        assert!(row["verdict_reason"].as_str().unwrap().contains("never reported listening"), "{row}");
        assert_eq!(victim.next(Duration::from_secs(2)).await.unwrap()["method"], "abort_technique");
        assert!(attacker.next(Duration::from_millis(300)).await.is_none(), "the attacker was dispatched");
        // A result from a host that is neither end is not recorded.
        let mut other = dial(&hive).await;
        other.send(register("bystander")).await;
        wait_for_client(&hive, "bystander").await;
        other
            .send(result(&id, Some("Victim"), "Success", device_seen("127.0.0.1:1", 1, "127.0.0.2:102"), None))
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(verdict_of(&hive, &id).await["victim_result"].is_null());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_device_behind_nat_is_never_given_the_attacker() {
        // The victim's device listens on an address that is not the one
        // the hive sees the victim at: the attacker would be sent to the
        // latter (whatever answers there), so it is not dispatched at all.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        victim.next(Duration::from_secs(2)).await.unwrap();
        victim.send(ready(&id, "10.99.0.5:102")).await;
        let row = verdict_of(&hive, &id).await;
        assert_eq!(row["verdict"], "NOT PROVEN");
        assert_eq!(
            row["verdict_reason"],
            "the victim's device listens on 10.99.0.5:102, but the hive sees the victim as 127.0.0.2 (NAT between \
             them?): the attacker would be sent to 127.0.0.2, not to the device, so it was not dispatched"
        );
        assert!(attacker.next(Duration::from_millis(400)).await.is_none(), "the attacker was dispatched");
        assert_eq!(victim.next(Duration::from_secs(2)).await.unwrap()["method"], "abort_technique");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_ics_dispatch_to_an_end_that_is_not_connected_is_refused() {
        // A victim that left (or timed out) is still listed: the attacker
        // must not be sent at its last address with no device there.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, victim) = two_ends(&hive).await;
        drop(victim);
        wait_for_status(&hive, "ics-victim", "Disconnected").await;
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let e = reply["error"]["message"].as_str().unwrap_or_else(|| panic!("{reply}"));
        assert!(e.starts_with("ICS dispatch refused: the victim ics-victim is not connected to the hive (Disconnected)"), "{e}");
        assert!(attacker.next(Duration::from_millis(400)).await.is_none(), "the attacker was dispatched");
        let recent = dial(&hive)
            .await
            .call(json!({"jsonrpc": "2.0", "method": "techniques.recent", "params": {"limit": 5}, "id": 4}))
            .await;
        assert_eq!(recent["result"]["dispatches"], json!([]), "{recent}");
        // The attacker gone: refused too, and the victim never told.
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register("ics-victim")).await;
        wait_for_status(&hive, "ics-victim", "Connected").await;
        drop(attacker);
        wait_for_status(&hive, "ics-attacker", "Disconnected").await;
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let e = reply["error"]["message"].as_str().unwrap_or_else(|| panic!("{reply}"));
        assert!(e.starts_with("ICS dispatch refused: the attacker ics-attacker is not connected"), "{e}");
        assert!(victim.next(Duration::from_millis(400)).await.is_none(), "the victim was dispatched");
    }

    #[tokio::test]
    async fn an_ics_dispatch_on_one_host_is_refused() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        // One client as both ends, and two clients from one address.
        let mut one = dial(&hive).await;
        one.send(register("ics-one")).await;
        let mut two = dial(&hive).await;
        two.send(register("ics-two")).await;
        wait_for_client(&hive, "ics-one").await;
        wait_for_client(&hive, "ics-two").await;
        for (attacker, victim, why) in [
            ("ics-one", "ics-one", "are one host"),
            ("ics-one", "ics-two", "(a proxy, source NAT) has replaced their own addresses"),
        ] {
            let reply = dial(&hive).await.call(ics_run("T0858-S7", attacker, victim)).await;
            let e = reply["error"]["message"].as_str().unwrap_or_else(|| panic!("{reply}"));
            assert!(e.contains(&format!("{why} -- an ICS dispatch proves a path between two hosts")), "{e}");
        }
        assert!(one.next(Duration::from_millis(300)).await.is_none());
        assert!(two.next(Duration::from_millis(100)).await.is_none());
    }

    /// A dispatch with no victim: only the attacker gets it, and is told of
    /// no peer.  Its id.
    async fn sent_alone(hive: &TestHive, attacker: &mut Conn, name: &str, technique: &str) -> String {
        let reply = dial(hive).await.call(run_on(name, technique)).await;
        assert_eq!(reply["result"]["verdict_pending"], false, "{reply}");
        let a = attacker.next(Duration::from_secs(2)).await.expect("the attacker's dispatch");
        assert_eq!((a["method"].as_str(), a["params"]["role"].as_str()), (Some("execute_technique"), Some("attacker")));
        assert!(a["params"].get("victim_ip").is_none(), "{a}");
        reply["result"]["technique_id"].as_str().unwrap().to_string()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn with_no_victim_the_attacker_alone_goes_and_its_result_is_the_outcome() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        for (technique, target) in [
            ("T0858-S7", "sinkhole"),
            ("T1021.005-PROTO", "sinkhole"),
            ("T1021.004-PROTO", "sinkhole"),
            ("T1021.005", "sinkhole"),
            ("T1021.001", "sinkhole"),
            ("T1048", "sinkhole"),
            ("T1021.004", "the attacker's own sshd (127.0.0.1:22)"),
            ("T1082", "sinkhole or local, as standalone"),
        ] {
            let id = sent_alone(&hive, &mut attacker, "ics-attacker", technique).await;
            let row = dial(&hive).await.call(status_of(&id)).await["result"].clone();
            assert_eq!((row["target"].as_str(), row["state"].as_str()), (Some(target), Some("DISPATCHED")), "{row}");
            attacker.send(result(&id, Some("Attacker"), "Success", json!({"role": "attacker"}), None)).await;
            row_when(&hive, &id, |r| r["state"] == "DONE").await;
        }
        assert!(victim.next(Duration::from_millis(200)).await.is_none(), "a client nobody named got a dispatch");
        // A failure's reason is kept.  A bystander's result, and a second one
        // of the attacker's, change nothing.
        let id = sent_alone(&hive, &mut attacker, "ics-attacker", "T0858-S7").await;
        victim.send(result(&id, Some("Attacker"), "Success", json!({}), None)).await;
        victim.send(result(&id, None, "Success", json!({}), None)).await;
        attacker.send(result(&id, Some("Attacker"), "Failed", json!({}), Some("nothing answered"))).await;
        attacker.send(result(&id, Some("Attacker"), "Success", json!({}), None)).await;
        attacker.call(clients_list()).await;
        let row = dial(&hive).await.call(status_of(&id)).await["result"].clone();
        assert_eq!((row["state"].as_str(), row["error"].as_str()), (Some("FAILED"), Some("attacker: nothing answered")), "{row}");
        assert!(row["verdict"].is_null() && row["attacker_result"]["status"] == "Failed", "{row}");
    }

    #[tokio::test]
    async fn nobody_reports_an_end_the_dispatch_does_not_have() {
        // It has no victim; and the reporter never registered.
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut a = dial(&hive).await;
        a.send(register_current("a")).await;
        wait_for_client(&hive, "a").await;
        let id = sent_alone(&hive, &mut a, "a", "T0858-S7").await;
        let mut stranger = dial(&hive).await;
        for role in ["Victim", "Attacker"] {
            stranger.send(result(&id, Some(role), "Success", json!({}), None)).await;
        }
        a.send(result(&id, Some("Victim"), "Success", json!({}), None)).await;
        stranger.call(clients_list()).await;
        a.call(clients_list()).await;
        let row = dial(&hive).await.call(status_of(&id)).await["result"].clone();
        assert!(row["state"] == "DISPATCHED" && row["victim_result"].is_null() && row["attacker_result"].is_null(), "{row}");
        a.send(result(&id, Some("Attacker"), "Failed", json!({}), Some("why"))).await;
        let row = row_when(&hive, &id, |r| r["state"] != "DISPATCHED").await;
        assert_eq!((row["state"].as_str(), row["error"].as_str()), (Some("FAILED"), Some("attacker: why")));
    }

    #[tokio::test]
    async fn a_dispatchs_parameters_go_out_whole_as_text_or_nothing_does() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut a = dial(&hive).await;
        a.send(register_current("a")).await;
        wait_for_client(&hive, "a").await;
        let with = |victim: Value, params: Value| {
            json!({"jsonrpc": "2.0", "method": "technique.run", "id": 1,
                   "params": {"technique": "T1021.005", "attacker": "a", "victim": victim, "params": params}})
        };
        let given = json!({"target_host": "10.0.0.5", "vnc_port": 5901});
        let reply = dial(&hive).await.call(with(Value::Null, given.clone())).await;
        assert_eq!(reply["result"]["target"], "10.0.0.5 (its target_host parameter)", "{reply}");
        let sent = a.next(Duration::from_secs(2)).await.unwrap();
        assert_eq!(sent["params"]["params"], json!({"target_host": "10.0.0.5", "vnc_port": "5901"}));
        // One that cannot be taken, or a second target beside the victim.
        for (request, why) in [
            (with(Value::Null, json!({"target_host": "10.0.0.5", "vnc_port": [1]})), "Invalid params: parameter \"vnc_port\" must be text"),
            (with(json!("b"), given), "two targets are named, the victim b and 10.0.0.5"),
        ] {
            let e = dial(&hive).await.call(request).await["error"].clone();
            assert!(e["code"] == -32602 && e["message"].as_str().unwrap().contains(why), "{e}");
        }
        assert!(a.next(Duration::from_millis(200)).await.is_none(), "dispatched all the same");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_victim_for_a_technique_that_cannot_attack_one_is_refused_before_anything_runs() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        for technique in ["T1082", "T1021.001", "T1021.004", "T0000-UNKNOWN"] {
            let e = dial(&hive).await.call(ics_run(technique, "ics-attacker", "ics-victim")).await;
            let e = e["error"]["message"].as_str().unwrap_or_else(|| panic!("{technique}: {e}")).to_string();
            assert!(e.contains("cannot attack a peer") || e.contains("no technique 'T0000-UNKNOWN'"), "{e}");
            assert!(e.contains("nothing was run") && (technique == "T0000-UNKNOWN" || e.contains("drop --victim")), "{e}");
        }
        assert!(attacker.next(Duration::from_millis(200)).await.is_none());
        assert!(victim.next(Duration::from_millis(100)).await.is_none());
        let recent = json!({"jsonrpc": "2.0", "method": "techniques.recent", "params": {"limit": 5}, "id": 4});
        assert_eq!(dial(&hive).await.call(recent).await["result"]["dispatches"], json!([]));
    }

    #[tokio::test]
    async fn a_dispatch_to_an_attacker_that_left_is_refused_not_lost() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let mut gone = dial(&hive).await;
        gone.send(register("gone")).await;
        wait_for_client(&hive, "gone").await;
        drop(gone);
        wait_for_status(&hive, "gone", "Disconnected").await;
        let e = dial(&hive).await.call(run_on("gone", "T0858-S7")).await;
        assert_eq!(e["error"]["message"], "dispatch refused: the attacker gone is not connected to the hive (Disconnected)");
    }

    /// As this release's client registers when it still runs (or holds the
    /// results of) `running`.
    fn register_running(hostname: &str, running: &[&str]) -> Value {
        let mut r = register_current(hostname);
        r["params"]["running"] = json!(running);
        r
    }

    /// With `ack`, as this release's client sends it.
    fn acked(mut result: Value) -> Value {
        result["params"]["ack"] = json!(true);
        result
    }

    const LONG: Duration = Duration::from_secs(60);
    const SHORT: Duration = Duration::from_millis(600);

    #[tokio::test]
    async fn a_client_that_comes_back_in_time_delivers_its_result_and_is_told_it_arrived() {
        let hive = spawn_configured(|s| s.with_graces(SHORT, LONG)).await;
        let mut a = dial(&hive).await;
        a.send(register_current("a")).await;
        wait_for_client(&hive, "a").await;
        let id = sent_alone(&hive, &mut a, "a", "T0858-S7").await;
        drop(a);
        wait_for_status(&hive, "a", "Disconnected").await;
        let mut a = dial(&hive).await;
        a.send(register_running("a", &[&id])).await;
        // Past the grace, still running: nobody settles it.
        tokio::time::sleep(SHORT * 2).await;
        let row = dial(&hive).await.call(status_of(&id)).await["result"].clone();
        assert_eq!(row["state"], "DISPATCHED", "{row}");
        let done = acked(result(&id, Some("Attacker"), "Success", json!({"message": "whole"}), None));
        a.send(done.clone()).await;
        let ack = a.next(Duration::from_secs(2)).await.expect("an acknowledgement");
        assert_eq!((ack["method"].as_str(), ack["params"]["technique_id"].as_str()), (Some(METHOD_RESULT_ACK), Some(id.as_str())));
        assert_eq!(ack["params"]["role"], "Attacker");
        assert_eq!(dial(&hive).await.call(status_of(&id)).await["result"]["state"], "DONE");
        // Sent again (the acknowledgement was lost): acknowledged again.
        a.send(done).await;
        assert_eq!(a.next(Duration::from_secs(2)).await.unwrap()["method"], METHOD_RESULT_ACK);
        // A client that did not ask for it is not sent a method it lacks.
        let id = sent_alone(&hive, &mut a, "a", "T0858-S7").await;
        a.send(result(&id, Some("Attacker"), "Success", json!({}), None)).await;
        row_when(&hive, &id, |r| r["state"] == "DONE").await;
        assert!(a.next(Duration::from_millis(200)).await.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_end_that_does_not_come_back_settles_its_dispatches_with_that_reason() {
        let hive = spawn_configured(|s| s.with_graces(SHORT, LONG)).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        let peer = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        let alone = sent_alone(&hive, &mut attacker, "ics-attacker", "T0888-S7").await;
        victim.send(result(&peer, Some("Victim"), "Success", device_seen("127.0.0.1:40312", 7, "127.0.0.2:102"), None)).await;
        row_when(&hive, &peer, |r| !r["victim_result"].is_null()).await;
        drop(attacker);
        let row = verdict_of(&hive, &peer).await;
        let why = row["verdict_reason"].as_str().unwrap();
        let wanted = "no result from the attacker ics-attacker: its client left the hive and did not return within 0.6 s; the victim's: ";
        assert!(row["verdict"] == "NOT PROVEN" && why.starts_with(wanted), "{row}");
        let row = row_when(&hive, &alone, |r| r["state"] != "DISPATCHED").await;
        assert_eq!(row["state"], "FAILED");
        assert_eq!(row["error"], "no result from the attacker ics-attacker: its client left the hive and did not return within 0.6 s");
        // It does come after all, with both results: settled again, by them.
        let mut attacker = dial(&hive).await;
        attacker.send(register_running("ics-attacker", &[&peer, &alone])).await;
        attacker.send(result(&peer, Some("Attacker"), "Success", attack_record(Some("127.0.0.2:102"), true), None)).await;
        attacker.send(result(&alone, Some("Attacker"), "Success", json!({}), None)).await;
        attacker.call(clients_list()).await;
        let row = verdict_of(&hive, &peer).await;
        assert_eq!(row["verdict"], "FLOW PROVEN", "{row}");
        assert!(row["verdict_reason"].as_str().unwrap().ends_with("(its client returned with the result)"), "{row}");
        let row = dial(&hive).await.call(status_of(&alone)).await["result"].clone();
        assert!(row["state"] == "DONE" && row["error"].is_null(), "{row}");
        // The victim leaves: the same, for its report.
        let peer = dispatched(&hive, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        drop(victim);
        let row = verdict_of(&hive, &peer).await;
        let why = row["verdict_reason"].as_str().unwrap();
        assert!(why.starts_with("no result from the victim ics-victim: its client left the hive"), "{why}");
    }

    #[tokio::test]
    async fn a_client_back_without_a_dispatch_settles_it_at_once() {
        // Restarted, or the dispatch was lost with the connection: it says
        // what it runs (an older one says nothing: it kept nothing).
        let hive = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let mut a = dial(&hive).await;
        a.send(register_current("a")).await;
        wait_for_client(&hive, "a").await;
        for again in [register_running("a", &["another"]), register_current("a")] {
            let id = sent_alone(&hive, &mut a, "a", "T0858-S7").await;
            a = dial(&hive).await;
            a.send(again).await;
            let row = row_when(&hive, &id, |r| r["state"] != "DISPATCHED").await;
            assert_eq!(row["state"], "FAILED");
            assert!(row["error"].as_str().unwrap().contains("its client joined the hive again without it"), "{row}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_attacker_away_when_the_device_listens_is_sent_when_it_returns() {
        let hive = spawn_configured(|s| s.with_graces(SHORT, LONG)).await;
        let (attacker, mut victim) = two_ends(&hive).await;
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        victim.next(Duration::from_secs(2)).await.unwrap();
        drop(attacker);
        wait_for_status(&hive, "ics-attacker", "Disconnected").await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        victim.call(clients_list()).await;
        let mut attacker = dial(&hive).await;
        attacker.send(register_running("ics-attacker", &[])).await;
        let a = attacker.next(Duration::from_secs(2)).await.expect("the attacker's dispatch");
        assert_eq!((a["params"]["technique_id"].as_str(), a["params"]["target_port"].as_u64()), (Some(id.as_str()), Some(102)));
        // One that stays away: settled when the grace is over.
        let reply = dial(&hive).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        drop(attacker);
        wait_for_status(&hive, "ics-attacker", "Disconnected").await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        let why = verdict_of(&hive, &id).await["verdict_reason"].clone();
        assert_eq!(why, "the attacker ics-attacker could not be reached when the victim's device listened on 127.0.0.2:102");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_restarted_hive_takes_late_results_and_settles_the_rest() {
        let first = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let (mut attacker, mut victim) = two_ends(&first).await;
        let mut third = dial(&first).await;
        third.send(register_current("third")).await;
        wait_for_client(&first, "third").await;
        let peer = dispatched(&first, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        let alone = sent_alone(&first, &mut attacker, "ics-attacker", "T0888-S7").await;
        let never = sent_alone(&first, &mut third, "third", "T0888-S7").await;
        // One whose victim's device has not said it listens yet.
        let reply = dial(&first).await.call(ics_run("T0868-S7", "ics-attacker", "ics-victim")).await;
        let waiting = reply["result"]["technique_id"].as_str().unwrap().to_string();
        victim.next(Duration::from_secs(2)).await.unwrap();
        victim.send(result(&peer, Some("Victim"), "Success", device_seen("127.0.0.1:40312", 7, "127.0.0.2:102"), None)).await;
        row_when(&first, &peer, |r| !r["victim_result"].is_null()).await;
        let (dir, psk) = (first.dir.clone(), first.psk.clone());
        drop((attacker, victim, third, first));

        let hive = spawn_on(dir, psk, |s| s.with_graces(LONG, Duration::from_secs(2))).await;
        let mut attacker = dial(&hive).await;
        attacker.send(register_running("ics-attacker", &[&peer, &alone])).await;
        attacker.send(result(&peer, Some("Attacker"), "Success", attack_record(Some("127.0.0.2:102"), true), None)).await;
        attacker.send(result(&alone, Some("Attacker"), "Failed", json!({}), Some("why"))).await;
        assert_eq!(verdict_of(&hive, &peer).await["verdict"], "FLOW PROVEN");
        let row = row_when(&hive, &alone, |r| r["state"] != "DISPATCHED").await;
        assert_eq!((row["state"].as_str(), row["error"].as_str()), (Some("FAILED"), Some("attacker: why")));
        // The victim joins again and says again that its device listens: the
        // attacker is sent, with the technique and port of before.
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_running("ics-victim", &[&waiting])).await;
        victim.send(ready(&waiting, "127.0.0.2:102")).await;
        let a = attacker.next(Duration::from_secs(2)).await.expect("the attacker's dispatch");
        assert_eq!(a["params"]["technique_id"], waiting.as_str());
        assert_eq!((a["params"]["technique"].as_str(), a["params"]["target_port"].as_u64()), (Some("T0868-S7"), Some(102)));
        // The third client never returns.
        let row = row_when(&hive, &never, |r| r["state"] != "DISPATCHED").await;
        assert_eq!(row["error"], "no result from the attacker third: the hive restarted and its client did not return within 2 s");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn after_a_restart_the_attacker_goes_only_when_the_victim_says_again_that_it_listens() {
        // The device had said it listens, and the attacker was away. By the
        // restart, anything may have that address and port.
        let first = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let (attacker, mut victim) = two_ends(&first).await;
        let reply = dial(&first).await.call(ics_run("T0858-S7", "ics-attacker", "ics-victim")).await;
        let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
        victim.next(Duration::from_secs(2)).await.unwrap();
        drop(attacker);
        wait_for_status(&first, "ics-attacker", "Disconnected").await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        victim.call(clients_list()).await;
        let (dir, psk) = (first.dir.clone(), first.psk.clone());
        drop((victim, first));

        let hive = spawn_on(dir, psk, |s| s.with_graces(LONG, LONG)).await;
        let mut attacker = dial(&hive).await;
        attacker.send(register_running("ics-attacker", &[])).await;
        assert!(attacker.next(Duration::from_millis(500)).await.is_none(), "sent to a device nobody vouches for");
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_running("ics-victim", &[&id])).await;
        victim.send(ready(&id, "127.0.0.2:10102")).await;
        let a = attacker.next(Duration::from_secs(2)).await.expect("the attacker's dispatch");
        assert_eq!((a["params"]["technique_id"].as_str(), a["params"]["target_port"].as_u64()), (Some(id.as_str()), Some(10102)));
    }

    #[tokio::test]
    async fn a_hive_settles_at_its_start_what_waits_for_nobody() {
        // One whose result came as the hive stopped, one of 1.9.0's (which
        // names no client), and one that does wait.
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let mut j = TechniqueJournal::new(dir.path().join("voltron.db")).unwrap();
        for (id, attacker) in [("done", Some("a")), ("failed", Some("a")), ("old", None), ("waits", Some("a"))] {
            j.add_dispatch(id, "T1082", None, attacker, None).unwrap();
            j.update_state(id, TechniqueState::Dispatched).unwrap();
        }
        j.record_role_result("done", "attacker", &json!({"status": "Success", "error": null, "telemetry": {}}), None).unwrap();
        j.record_role_result("failed", "attacker", &json!({"status": "Failed", "error": "why", "telemetry": {}}), Some("why")).unwrap();
        drop(j);
        let hive = spawn_on(dir, PreSharedKey::generate(), |s| s.with_graces(SHORT, SHORT)).await;
        let row = |id: &'static str| {
            let hive = &hive;
            async move { dial(hive).await.call(status_of(id)).await["result"].clone() }
        };
        assert_eq!(row("done").await["state"], "DONE");
        let failed = row("failed").await;
        assert_eq!((failed["state"].as_str(), failed["error"].as_str()), (Some("FAILED"), Some("attacker: why")));
        let old = row("old").await;
        assert!(old["state"] == "FAILED" && old["error"].as_str().unwrap().contains("nor which client ran it"), "{old}");
        assert_eq!(row("waits").await["state"], "DISPATCHED");
        row_when(&hive, "waits", |r| r["state"] == "FAILED").await;
        assert_eq!(row("done").await["state"], "DONE");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_lateral_dispatch_goes_to_the_victim_first_and_gets_a_verdict() {
        let hive = spawn_hive(ConnectionLimits::default(), HANDSHAKE_TIMEOUT).await;
        let (mut attacker, mut victim) = two_ends(&hive).await;
        for (technique, port) in [("T1021.004-PROTO", 2222), ("VNC Protocol Lateral Movement", 5900), ("T1021.005", 5901)] {
            let reply = dial(&hive).await.call(ics_run(technique, "ics-attacker", "ics-victim")).await;
            assert_eq!(reply["result"]["verdict_pending"], true, "{reply}");
            let id = reply["result"]["technique_id"].as_str().unwrap().to_string();
            let v = victim.next(Duration::from_secs(2)).await.expect("the victim's dispatch");
            assert_eq!((v["params"]["role"].as_str(), v["params"]["attacker_ip"].as_str()), (Some("victim"), Some(ATTACKER_IP)));
            assert_eq!(v["params"]["own_ip"], VICTIM_IP);
            assert!(attacker.next(Duration::from_millis(400)).await.is_none(), "{technique}: sent before the victim listened");
            let listen = format!("127.0.0.2:{port}");
            victim.send(ready(&id, &listen)).await;
            let a = attacker.next(Duration::from_secs(2)).await.expect("the attacker's dispatch");
            assert_eq!((a["params"]["victim_ip"].as_str(), a["params"]["target_port"].as_u64()), (Some(VICTIM_IP), Some(port)));
            // The attacker says all went well, the victim read one message
            // less: the hive does not take one end's word.
            let mut device = device_seen("127.0.0.1:40312", 6, &listen);
            device["device"]["complete"] = json!(true);
            let mut record = attack_record(Some(&listen), true);
            record["attack"] = record["ics"].take();
            record.as_object_mut().unwrap().remove("ics");
            victim.send(result(&id, Some("Victim"), "Success", device, None)).await;
            attacker.send(result(&id, Some("Attacker"), "Success", record, None)).await;
            let row = verdict_of(&hive, &id).await;
            assert_eq!(row["verdict"], "NOT PROVEN", "{row}");
            let why = row["verdict_reason"].as_str().unwrap();
            let wanted = if port == 5900 { "(2 file(s) expected)" } else { "the attacker sent 7 message(s), but the victim read 6" };
            assert!(why.contains(wanted), "{technique}: {why}");
        }
        // Between two hosts only.
        let e = dial(&hive).await.call(ics_run("T1021.005-PROTO", "ics-attacker", "ics-attacker")).await;
        let e = e["error"]["message"].as_str().unwrap().to_string();
        assert!(e.starts_with("peer-to-peer dispatch refused: ") && e.contains("are one host -- a peer-to-peer dispatch proves"), "{e}");
    }

    /// What the connections' tasks share, with no connection.
    fn bare_hive(dir: &tempfile::TempDir) -> Hive {
        Hive {
            clients: Arc::new(RwLock::new(HashMap::new())),
            journal: Arc::new(Mutex::new(TechniqueJournal::new(dir.path().join("j.db")).unwrap())),
            dispatches: Arc::new(Mutex::new(HashMap::new())),
            ready_timeout: Duration::from_secs(20),
            return_grace: flow::RETURN_GRACE,
            joined: Arc::default(),
        }
    }

    /// A dispatch whose victim's device listens and whose attacker is sent.
    fn listening(id: &str) -> IcsDispatch {
        IcsDispatch {
            technique_id: id.into(),
            technique: "T0858-S7".into(),
            attack_id: "T0858-S7".into(),
            service_port: 102,
            attacker: "a".into(),
            victim: "v".into(),
            attacker_ip: "127.0.0.1".parse().unwrap(),
            victim_ip: "127.0.0.2".parse().unwrap(),
            port: Some(102),
            listen: Some("127.0.0.2:102".into()),
            more_listen: vec![],
            attacker_request: None,
            accepted: None,
            more_accepted: vec![],
            attacker_result: None,
            victim_result: None,
        }
    }

    #[tokio::test]
    async fn a_result_that_comes_as_its_end_is_given_up_on_is_judged() {
        // The dispatch is taken from those followed, the attacker's result
        // comes and is acknowledged, and only then is the verdict without it
        // journaled.
        let dir = tempfile::tempdir().unwrap();
        let hive = bare_hive(&dir);
        let params = |v: Value| serde_json::from_value::<TechniqueResultParams>(v["params"].clone()).unwrap();
        let mut d = listening("t");
        {
            let mut j = hive.journal.lock().await;
            j.add_dispatch("t", "T0858-S7", None, Some("a"), Some("v")).unwrap();
            j.set_dispatch("t", &serde_json::to_string(&d).unwrap()).unwrap();
        }
        let seen = params(result("t", Some("Victim"), "Success", device_seen("127.0.0.1:40312", 7, "127.0.0.2:102"), None));
        assert!(hive.on_result(&seen, Some("v"), "v").await);
        d.victim_result = Some(seen);
        let sent = params(result("t", Some("Attacker"), "Success", attack_record(Some("127.0.0.2:102"), true), None));
        assert!(hive.on_result(&sent, Some("a"), "a").await, "acknowledged");
        hive.finish(&d, flow::Verdict::NotProven, "no result from the attacker a: it left", Some(Role::Attacker)).await;
        let r = hive.journal.lock().await.get_record("t").unwrap().unwrap();
        assert_eq!(r.verdict.as_deref(), Some("FLOW PROVEN"), "{:?}", r.verdict_reason);
        assert!(r.state == TechniqueState::Done && r.lost.is_none(), "{r:?}");
        // With nothing new it is given once, as it was.
        hive.finish(&listening("t"), flow::Verdict::NotProven, "a reason", None).await;
        let r = hive.journal.lock().await.get_record("t").unwrap().unwrap();
        assert_eq!(r.verdict_reason.as_deref(), Some("a reason"));
    }

    /// A hive whose dispatch `t` waits to be sent to its attacker `a`, which is
    /// connected as `connection`; the dispatch, and what goes out there.
    async fn about_to_be_sent(
        dir: &tempfile::TempDir,
        connection: u64,
    ) -> (Hive, IcsDispatch, tokio::sync::mpsc::Receiver<OutboundMessage>) {
        let hive = bare_hive(dir);
        hive.journal.lock().await.add_dispatch("t", "T0858-S7", None, Some("a"), Some("v")).unwrap();
        let waiting = IcsDispatch { attacker_request: Some(json!({"technique_id": "t"})), ..listening("t") };
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let client = ClientInfo {
            hostname: "a".into(),
            ip: "127.0.0.1:40000".into(),
            version: "test".into(),
            last_seen: 0,
            heard: None,
            status: ClientConnectionStatus::Connected,
            outbound_tx: Some(tx),
            connection,
            ics_dispatch_port: true,
            confirmed_connection: true,
            techniques_1_11: true,
        };
        hive.clients.write().await.insert("a".into(), client);
        hive.dispatches.lock().await.insert("t".into(), waiting.clone());
        (hive, waiting, rx)
    }

    /// A hive that stopped between sending the attacker and journaling that
    /// took it, restarted, for one not sent: what the device accepted was
    /// ignored, and the attacker sent again.
    #[tokio::test]
    async fn the_attacker_is_journaled_as_sent_before_it_is() {
        async fn kept(hive: &Hive) -> Option<Value> {
            let row = hive.journal.lock().await.get_record("t").unwrap().unwrap();
            followed(&row).unwrap().attacker_request
        }
        let dir = tempfile::tempdir().unwrap();
        let (hive, waiting, mut rx) = about_to_be_sent(&dir, 1).await;
        let request = waiting.attacker_request.clone().unwrap();
        // While it cannot be journaled, it does not go.
        let journal = hive.journal.lock().await;
        let sending = tokio::spawn({
            let hive = hive.clone();
            async move { hive.send_attacker("t").await }
        });
        assert!(tokio::time::timeout(Duration::from_millis(300), rx.recv()).await.is_err(), "sent before it was journaled");
        drop(journal);
        assert!(sending.await.unwrap());
        assert!(matches!(rx.recv().await, Some(OutboundMessage::Request(r)) if r.params.as_ref() == Some(&request)));
        assert_eq!(kept(&hive).await, None);
        // Its connection has just gone: not sent, and not journaled as sent.
        drop(rx);
        hive.dispatches.lock().await.insert("t".into(), waiting);
        assert!(!hive.send_attacker("t").await);
        assert_eq!(kept(&hive).await, Some(request.clone()));
        assert_eq!(hive.dispatches.lock().await["t"].attacker_request, Some(request));
    }

    /// A client that left and came back at once: the grace of the connection it
    /// left runs out as a dispatch goes out on the one it has.  The hive said
    /// that the client had left and not returned, and ignored what the device
    /// accepted.
    #[tokio::test]
    async fn the_grace_of_an_earlier_connection_does_not_lose_what_goes_out_on_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let (hive, _, mut rx) = about_to_be_sent(&dir, 2).await;
        // On its way: it waits for the journal.
        let journal = hive.journal.lock().await;
        let sending = tokio::spawn({
            let hive = hive.clone();
            async move { hive.send_attacker("t").await }
        });
        let on_its_way = async {
            while hive.dispatches.lock().await["t"].attacker_request.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), on_its_way).await.expect("never taken to be sent");
        let grace = tokio::spawn({
            let hive = hive.clone();
            async move { hive.lose_on("a", "its client left the hive", 1).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(hive.dispatches.lock().await.contains_key("t"), "given up on with a connection it was not sent on");
        drop(journal);
        assert!(sending.await.unwrap());
        grace.await.unwrap();
        assert!(matches!(rx.recv().await, Some(OutboundMessage::Request(_))));
        // That of its own connection does.
        hive.lose_on("a", "its client left the hive", 2).await;
        assert!(!hive.dispatches.lock().await.contains_key("t"));
        assert_eq!(hive.journal.lock().await.get_record("t").unwrap().unwrap().verdict.as_deref(), Some("NOT PROVEN"));
    }

    /// The hive restarted after it had sent the attacker, and the victim is
    /// back first: what its device accepted is kept for the attacker.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn after_a_restart_the_attacker_hears_what_the_device_accepted_and_is_not_sent_again() {
        let first = spawn_configured(|s| s.with_graces(LONG, LONG)).await;
        let (mut attacker, mut victim) = two_ends(&first).await;
        let id = dispatched(&first, &mut attacker, &mut victim, "T0858-S7", "127.0.0.2:102").await;
        let (dir, psk) = (first.dir.clone(), first.psk.clone());
        drop((attacker, victim, first));

        let hive = spawn_on(dir, psk, |s| s.with_graces(LONG, LONG)).await;
        let mut victim = try_dial_from(&hive, [127, 0, 0, 2]).await.unwrap();
        victim.send(register_running("ics-victim", &[&id])).await;
        victim.send(ready(&id, "127.0.0.2:102")).await;
        let right = accepted(&id, "Victim", "127.0.0.1:40312", "127.0.0.2:102");
        victim.send(right.clone()).await;
        victim.call(clients_list()).await;
        let mut attacker = dial(&hive).await;
        attacker.send(register_running("ics-attacker", &[&id])).await;
        let told = attacker.next(Duration::from_secs(2)).await.expect("what the victim's device accepted");
        assert_eq!((told["method"].as_str(), &told["params"]), (Some(METHOD_ACCEPTED), &right["params"]));
        assert!(attacker.next(Duration::from_millis(300)).await.is_none(), "sent again");
    }

    #[tokio::test]
    async fn the_readiness_timer_never_overtakes_a_ready() {
        // Checked and settled under one lock: once the attacker is
        // dispatched (its request taken by a ready), the readiness timer
        // gives no verdict.
        let dir = tempfile::tempdir().unwrap();
        let hive = bare_hive(&dir);
        hive.journal.lock().await.add_dispatch("t", "T0858-S7", None, Some("a"), Some("v")).unwrap();
        let d = listening("t");
        hive.dispatches.lock().await.insert("t".into(), d.clone());
        hive.settle_when("t", true, |d| d.attacker_request.is_some()).await;
        assert!(hive.dispatches.lock().await.contains_key("t"), "the timer concluded a dispatched flow");
        assert!(hive.journal.lock().await.get_record("t").unwrap().unwrap().verdict.is_none());
        // Still waiting for the device: the timer gives the verdict.
        hive.dispatches.lock().await.insert("t".into(), IcsDispatch { attacker_request: Some(json!({})), listen: None, ..d });
        hive.settle_when("t", true, |d| d.attacker_request.is_some()).await;
        assert!(!hive.dispatches.lock().await.contains_key("t"));
        let r = hive.journal.lock().await.get_record("t").unwrap().unwrap();
        assert_eq!(r.verdict.as_deref(), Some("NOT PROVEN"));
        assert!(r.verdict_reason.unwrap().contains("never reported listening"));
    }

}
