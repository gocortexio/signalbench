// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::runner;
use crate::safety::ics_device::Listening;
use crate::safety::ics_target::{Accepted, Confirmation, Words};
use crate::safety::run_record::{self, RunRecord};
use crate::voltron::encrypted_channel::{FrameReceiver, FrameSender};
use crate::voltron::handshake::{connect_and_handshake, VOLTRON_PROTOCOL_VERSION};
use crate::voltron::protocol::{
    ClientStatus, ExecuteTechniqueParams, ExecutionStatus, HeartbeatParams, JsonRpcRequest,
    JsonRpcResponse, RegisterParams, Role, TargetInfo, TechniqueAcceptedParams, TechniqueReadyParams,
    TechniqueResultParams, VoltronError, METHOD_ACCEPTED, METHOD_RESULT_ACK,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

const HEARTBEAT_INTERVAL_SECS: u64 = 30;

/// The most bytes of evidence a technique.result carries (the hive keeps as
/// much per role).
const MAX_TELEMETRY: usize = 16 * 1024;

/// Reconnect backoff: doubles from INITIAL_BACKOFF to MAX_BACKOFF after
/// transient failures, and starts at MAX_BACKOFF after one only an operator
/// can fix.
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// The most results kept for a hive that has not said it has them.
const MAX_HELD: usize = 256;

/// What the hive must not miss, kept until it has it: each result until its
/// acknowledgement, and a victim's `technique.ready` and `technique.accepted`
/// until its result.  A frame written to a connection that has dropped is
/// lost without an error, so they are all sent again first thing on the next
/// connection; the hive takes the first of each and ignores the rest.
#[derive(Clone, Default)]
struct Held(Arc<std::sync::Mutex<Vec<JsonRpcRequest>>>);

/// What a victim says of its device while its technique runs.
fn of_a_device(method: &str) -> bool {
    method == "technique.ready" || method == METHOD_ACCEPTED
}

/// The dispatch and role a technique.result, .ready, .accepted or
/// .result.ack is about.
fn about(message: &JsonRpcRequest) -> Option<(String, Option<Role>)> {
    let params = message.params.as_ref()?;
    let id = params.get("technique_id")?.as_str()?.to_string();
    Some((id, params.get("role").and_then(|r| serde_json::from_value(r.clone()).ok())))
}

impl Held {
    fn with<R>(&self, f: impl FnOnce(&mut Vec<JsonRpcRequest>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Keep `message` if it is one the hive must not miss.
    fn keep(&self, message: &JsonRpcRequest) {
        let result = message.method == "technique.result";
        if !result && !of_a_device(&message.method) {
            return;
        }
        self.with(|held| {
            if result {
                held.retain(|m| !of_a_device(&m.method) || about(m) != about(message));
            } else if held.iter().any(|m| m.method == "technique.result" && about(m) == about(message)) {
                // The device ended as it was said: its result says more.
                return;
            }
            if held.len() >= MAX_HELD {
                log::warn!(" {} results await the hive's acknowledgement: the oldest is dropped", held.len());
                held.remove(0);
            }
            held.push(message.clone());
        });
    }

    /// The hive has the result this acknowledges, or it can never be sent.
    fn forget(&self, message: &JsonRpcRequest) {
        self.with(|held| held.retain(|m| m.method != "technique.result" || about(m) != about(message)));
    }

    fn all(&self) -> Vec<JsonRpcRequest> {
        self.with(|held| held.clone())
    }
}

enum OutboundMessage {
    Request(JsonRpcRequest),
    /// Answered once everything queued before it has been written.
    Flush(oneshot::Sender<()>),
    #[allow(dead_code)]
    Shutdown,
}

/// Wait until everything queued so far is on its way to the hive, at most
/// 2 s: the process is about to exit.
async fn flush(tx: &mpsc::Sender<OutboundMessage>) {
    let (done, written) = oneshot::channel();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        if tx.send(OutboundMessage::Flush(done)).await.is_ok() {
            let _ = written.await;
        }
    })
    .await;
}

/// After the hive's stop, how long a victim's device has to end and report
/// before its task is aborted.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// The hive's stop of a victim's ICS device: its reason, once given.
type Stop = watch::Receiver<Option<String>>;

/// A technique this client runs (one per dispatch and role): its task, for a
/// victim's ICS device the hive's stop, which ends the device so it still
/// reports, for an attacker where the connections the victim's device accepted
/// are handed to it, and the run's record, through which an abort reaches the
/// run.
struct RunningTechnique {
    handle: JoinHandle<()>,
    stop: Option<watch::Sender<Option<String>>>,
    accepted: Option<watch::Sender<Words>>,
    record: Option<Arc<RunRecord>>,
}

/// End a dispatch the hive aborted, and have it reported once.
///
/// Dropping its task where it stood left whatever its technique had changed
/// in place: nobody ever saw its artifacts (v1.10 review S14).  So the run is
/// told to stop (`RunRecord::stop`), its execute gets a bounded time to
/// return, the runner cleans up, and the task reports Aborted itself with
/// what became of it.  Only a task that has not ended after all that is
/// dropped; its Flight then cleans up what the run's record names.
async fn end_technique(running: RunningTechnique, tx: mpsc::Sender<OutboundMessage>, id: String, role: Role, reason: String) {
    let RunningTechnique { mut handle, stop, record, .. } = running;
    // A victim's device: stopped, it ends and reports what it saw.
    if let Some(stop) = stop {
        let _ = stop.send(Some(reason));
        if tokio::time::timeout(STOP_GRACE, &mut handle).await.is_ok() {
            return;
        }
    }
    if let Some(record) = record {
        record.stop(ABORTED);
        log::info!(" Technique {} ({:?}): aborted, waiting for it to end and clean up", id, role);
        if tokio::time::timeout(runner::MAX_STOP, &mut handle).await.is_ok() {
            return;
        }
    }
    handle.abort();
    log::info!(" Technique {} ({:?}) aborted", id, role);
    send_aborted(&tx, id, role).await;
}

/// The error of an aborted dispatch's result.
const ABORTED: &str = "Aborted by server request";

type Running = Arc<Mutex<HashMap<(String, Role), RunningTechnique>>>;

/// Keep a dispatch's task, unless one for the same dispatch and role still
/// runs (then it is not started twice): whether it was kept.  Finished
/// tasks are dropped from the map (their results are sent).
async fn start_technique(running: &Running, key: (String, Role), start: impl FnOnce() -> RunningTechnique) -> bool {
    let mut map = running.lock().await;
    map.retain(|_, t| !t.handle.is_finished());
    if map.contains_key(&key) {
        log::warn!(" Technique {} ({:?}) is already running here: the second dispatch is ignored", key.0, key.1);
        return false;
    }
    map.insert(key, start());
    true
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Attacker => "attacker",
        Role::Victim => "victim",
    }
}

/// Where an attacker's run is told which connections the victim's device
/// accepted, and the client's end of it.  A victim waits for none.
fn confirmation_of(role: Role) -> (Option<watch::Sender<Words>>, Confirmation) {
    match role {
        Role::Attacker => {
            let (tx, confirmation) = Confirmation::channel();
            (Some(tx), confirmation)
        }
        Role::Victim => (None, Confirmation::default()),
    }
}

/// Tell the hive what a victim's device says of itself: that it listens (only
/// then does the hive dispatch the attacker, with its ports), and each
/// connection it accepted, numbered in that order (only then does the attacker
/// send anything on it).
async fn tell_the_hive(
    technique_id: String,
    mut ready: mpsc::UnboundedReceiver<Listening>,
    mut accepted: mpsc::UnboundedReceiver<Accepted>,
    tx: mpsc::Sender<OutboundMessage>,
) {
    // It listens once; the channels close with the device.
    let Some(listening) = ready.recv().await else {
        return;
    };
    let every = || std::iter::once(&listening).chain(&listening.more);
    let listed = |of: fn(&Listening) -> String, between| every().map(of).collect::<Vec<_>>().join(between);
    let params = serde_json::to_value(TechniqueReadyParams {
        technique_id: technique_id.clone(),
        role: Role::Victim,
        listen: listening.listen.to_string(),
        protocol: listed(|l| l.protocol.to_string(), " + "),
        note: Some(listed(|l| l.note.clone(), "; ")),
        more: listening.more.iter().map(|l| l.listen.to_string()).collect(),
    });
    let message = JsonRpcRequest::notification("technique.ready", params.ok());
    let _ = tx.send(OutboundMessage::Request(message)).await;
    let mut number = 0;
    while let Some(accepted) = accepted.recv().await {
        let params = serde_json::to_value(TechniqueAcceptedParams {
            technique_id: technique_id.clone(),
            role: Role::Victim,
            peer: accepted.peer.to_string(),
            listen: accepted.listen.to_string(),
            number,
        });
        let message = JsonRpcRequest::notification(METHOD_ACCEPTED, params.ok());
        let _ = tx.send(OutboundMessage::Request(message)).await;
        number += 1;
    }
}

/// The result of a task the hive aborted before it reported.
async fn send_aborted(tx: &mpsc::Sender<OutboundMessage>, technique_id: String, role: Role) {
    let params = TechniqueResultParams {
        technique_id,
        status: ExecutionStatus::Aborted,
        artifacts: vec![],
        telemetry: serde_json::json!({ "role": role_name(role) }),
        error: Some(ABORTED.to_string()),
        role: Some(role),
        ack: true,
    };
    if let Ok(params) = serde_json::to_value(&params) {
        let _ = tx
            .send(OutboundMessage::Request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                method: "technique.result".to_string(),
                params: Some(params),
                id: None,
            }))
            .await;
    }
}

pub struct VoltronClient {
    server_addr: String,
    hostname: String,
    psk: crate::voltron::PreSharedKey,
    debug: bool,
    /// One queue for the client's life: a technique that ends while the
    /// hive is away queues its result, and the next connection's writer
    /// sends it.
    outbound_tx: mpsc::Sender<OutboundMessage>,
    outbound_rx: Arc<Mutex<mpsc::Receiver<OutboundMessage>>>,
    held: Held,
    running_techniques: Running,
    shutdown_tx: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
    initial_backoff: Duration,
    max_backoff: Duration,
    /// The address it joins from (tests: two hosts' addresses on one).
    #[cfg(test)]
    joins_from: Option<IpAddr>,
}

impl VoltronClient {
    pub fn new_with_psk(
        server_addr: String,
        hostname: String,
        psk: crate::voltron::PreSharedKey,
        debug: bool,
    ) -> Self {
        let (outbound_tx, outbound_rx) = mpsc::channel::<OutboundMessage>(100);
        VoltronClient {
            server_addr,
            hostname,
            psk,
            debug,
            outbound_tx,
            outbound_rx: Arc::new(Mutex::new(outbound_rx)),
            held: Held::default(),
            running_techniques: Arc::new(Mutex::new(HashMap::new())),
            shutdown_tx: None,
            tasks: Vec::new(),
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
            #[cfg(test)]
            joins_from: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn joining_from(mut self, ip: IpAddr) -> Self {
        self.joins_from = Some(ip);
        self
    }

    /// `connect_and_handshake`, from the address a test gave.
    #[cfg(test)]
    async fn join(&self) -> Result<(TcpStream, crate::voltron::encrypted_channel::SessionKeys), VoltronError> {
        let Some(from) = self.joins_from else {
            return connect_and_handshake(&self.server_addr, &self.psk, self.debug).await;
        };
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(std::net::SocketAddr::new(from, 0))?;
        let mut stream = socket.connect(self.server_addr.parse().unwrap()).await?;
        let handshake = crate::voltron::handshake::Handshake::new(self.psk.clone(), self.debug);
        let keys = handshake.client_handshake(&mut stream).await?;
        Ok((stream, keys))
    }

    #[cfg(test)]
    pub(crate) fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    pub async fn connect(&mut self) -> Result<(), VoltronError> {
        if self.debug {
            log::debug!(
                " [CONNECT] Starting connection sequence to {}",
                self.server_addr
            );
        }

        #[cfg(not(test))]
        let (stream, keys) = connect_and_handshake(&self.server_addr, &self.psk, self.debug).await?;
        #[cfg(test)]
        let (stream, keys) = self.join().await?;
        // This host's address on the hive's network: where an ICS victim's
        // device listens.
        let local_ip = stream.local_addr().ok().map(|a| a.ip());

        log::info!(
            " Connected to Voltron server at {} (protocol v{}, mutual PSK authentication)",
            self.server_addr,
            VOLTRON_PROTOCOL_VERSION
        );

        let (sender, receiver) = keys.into_channel(self.debug);

        if self.debug {
            log::debug!(" [CONNECT] Splitting TCP stream into read/write halves");
        }

        let (read_half, write_half) = tokio::io::split(stream);

        let outbound_tx = self.outbound_tx.clone();

        if self.debug {
            log::debug!(" [CONNECT] Creating shutdown broadcast channel");
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        self.shutdown_tx = Some(shutdown_tx);

        let hostname = self.hostname.clone();
        let debug = self.debug;
        let techniques = self.running_techniques.clone();

        if debug {
            log::debug!(" [CONNECT] Spawning writer task...");
        }
        let writer_task = Self::writer_task(
            write_half,
            self.outbound_rx.clone(),
            sender,
            self.held.clone(),
            techniques.clone(),
            hostname.clone(),
            debug,
        );
        self.tasks.push(tokio::spawn(writer_task));
        if debug {
            log::debug!(
                " [CONNECT] Writer task spawned (task count: {})",
                self.tasks.len()
            );
        }

        if debug {
            log::debug!(" [CONNECT] Spawning reader task...");
        }
        let reader_task = Self::reader_task(
            read_half,
            receiver,
            outbound_tx.clone(),
            (techniques, self.held.clone()),
            debug,
            shutdown_rx.clone(),
            local_ip,
        );
        self.tasks.push(tokio::spawn(reader_task));
        if debug {
            log::debug!(
                " [CONNECT] Reader task spawned (task count: {})",
                self.tasks.len()
            );
        }

        if debug {
            log::debug!(" [CONNECT] Spawning heartbeat task...");
        }
        let heartbeat_task =
            Self::heartbeat_task(hostname, outbound_tx, debug, shutdown_rx);
        self.tasks.push(tokio::spawn(heartbeat_task));
        if debug {
            log::debug!(
                " [CONNECT] Heartbeat task spawned (task count: {})",
                self.tasks.len()
            );
        }

        if debug {
            log::debug!(
                " [CONNECT] Connection sequence complete, {} tasks running",
                self.tasks.len()
            );
        }

        Ok(())
    }

    /// The registration, with the dispatches this client still runs or
    /// holds a result of.
    fn registration(hostname: &str, running: Vec<String>) -> Result<JsonRpcRequest, VoltronError> {
        let params = RegisterParams {
            hostname: hostname.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            capabilities: crate::voltron::protocol::client_capabilities(),
            running: Some(running),
        };
        Ok(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            method: "client.register".to_string(),
            params: Some(serde_json::to_value(&params)?),
            id: Some(serde_json::Value::Number(1.into())),
        })
    }

    /// What a new connection opens with: the registration, everything the
    /// hive may have missed, then what was queued while it was away.
    async fn opening(
        queue: &mut mpsc::Receiver<OutboundMessage>,
        held: &Held,
        running: &Running,
        hostname: &str,
    ) -> Result<Vec<OutboundMessage>, VoltronError> {
        // The tasks first, then the queue: a technique that ends in between
        // is in one of the two.
        let mut ids: Vec<String> = running.lock().await.keys().map(|(id, _)| id.clone()).collect();
        let mut queued = Vec::new();
        while let Ok(message) = queue.try_recv() {
            match &message {
                // Sent with those held already.
                OutboundMessage::Request(r) if r.method == "technique.result" || of_a_device(&r.method) => {
                    held.keep(r)
                }
                // The last connection's.
                OutboundMessage::Request(r) if r.method == "client.heartbeat" => {}
                _ => queued.push(message),
            }
        }
        let missed = held.all();
        ids.extend(missed.iter().filter_map(about).map(|(id, _)| id));
        ids.sort();
        ids.dedup();
        let mut opening = vec![OutboundMessage::Request(Self::registration(hostname, ids)?)];
        opening.extend(missed.into_iter().map(OutboundMessage::Request));
        opening.extend(queued);
        Ok(opening)
    }

    async fn writer_task(
        mut write_half: WriteHalf<TcpStream>,
        outbound_rx: Arc<Mutex<mpsc::Receiver<OutboundMessage>>>,
        mut sender: FrameSender,
        held: Held,
        running: Running,
        hostname: String,
        debug: bool,
    ) {
        if debug {
            log::debug!(" [WRITER] Task starting, waiting for outbound messages...");
        }

        let mut message_count = 0u64;

        // The last connection's writer is stopped before this one starts;
        // its hold on the queue ends with it.
        let mut queue = outbound_rx.lock().await;
        let mut opening = match Self::opening(&mut queue, &held, &running, &hostname).await {
            Ok(opening) => std::collections::VecDeque::from(opening),
            Err(e) => {
                log::error!(" [WRITER] No registration: {}", e);
                return;
            }
        };

        loop {
            let msg = match opening.pop_front() {
                Some(msg) => msg,
                None => match queue.recv().await {
                    Some(msg) => {
                        if let OutboundMessage::Request(request) = &msg {
                            held.keep(request);
                        }
                        msg
                    }
                    None => break,
                },
            };
            message_count += 1;

            match msg {
                OutboundMessage::Request(request) => {
                    if debug {
                        log::debug!(
                            " [WRITER] Received outbound request #{}: method={}, id={:?}",
                            message_count,
                            request.method,
                            request.id
                        );
                    }

                    let bytes = match serde_json::to_vec(&request) {
                        Ok(b) => b,
                        Err(e) => {
                            log::error!(" [WRITER] Failed to serialise request: {}", e);
                            continue;
                        }
                    };

                    match sender.send(&mut write_half, &bytes).await {
                        Ok(()) => {}
                        Err(VoltronError::MessageTooLarge(n)) => {
                            log::error!(
                                " [WRITER] {} request of {} bytes exceeds the frame limit; not sent",
                                request.method,
                                n
                            );
                            held.forget(&request);
                            continue;
                        }
                        Err(e) => {
                            log::error!(" [WRITER] Failed to send request: {}", e);
                            break;
                        }
                    }

                    if debug {
                        log::debug!(
                            " [WRITER] Request sent successfully (method={})",
                            request.method
                        );
                    }
                }
                OutboundMessage::Flush(written) => {
                    let _ = written.send(());
                }
                OutboundMessage::Shutdown => {
                    if debug {
                        log::debug!(" [WRITER] Received shutdown signal, exiting...");
                    }
                    break;
                }
            }
        }

        if debug {
            log::debug!(
                " [WRITER] Task exiting (sent {} messages total)",
                message_count
            );
        }
    }

    async fn reader_task(
        mut read_half: ReadHalf<TcpStream>,
        mut receiver: FrameReceiver,
        outbound_tx: mpsc::Sender<OutboundMessage>,
        (running_techniques, held): (Running, Held),
        debug: bool,
        mut shutdown_rx: watch::Receiver<bool>,
        local_ip: Option<IpAddr>,
    ) {
        if debug {
            log::debug!(" [READER] Task starting, listening for server commands...");
        }

        let mut message_count = 0u64;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        if debug {
                            log::debug!(" [READER] Received shutdown signal, exiting...");
                        }
                        break;
                    }
                }
                result = Self::read_message(&mut read_half, &mut receiver, debug) => {
                    message_count += 1;

                    match result {
                        Ok(request) => {
                            if debug {
                                log::debug!(" [READER] Received message #{}: method={}", message_count, request.method);
                            }

                            if request.method == METHOD_RESULT_ACK {
                                held.forget(&request);
                                continue;
                            }
                            if let Err(e) = Self::handle_request(request, &outbound_tx, &running_techniques, debug, local_ip).await {
                                log::error!(" [READER] Failed to handle request: {}", e);
                            }
                        },
                        Err(e) => {
                            log::error!(" [READER] Connection error: {}", e);
                            break;
                        }
                    }
                }
            }
        }

        if debug {
            log::debug!(
                " [READER] Task exiting (received {} messages total)",
                message_count
            );
        }
    }

    async fn read_message(
        read_half: &mut ReadHalf<TcpStream>,
        receiver: &mut FrameReceiver,
        debug: bool,
    ) -> Result<JsonRpcRequest, VoltronError> {
        let plaintext = receiver.recv(read_half).await?;
        if debug {
            log::debug!(" Received {} bytes (decrypted)", plaintext.len());
        }
        let request: JsonRpcRequest = serde_json::from_slice(&plaintext)?;
        if debug {
            log::debug!(
                " Parsed request: method={}, id={:?}",
                request.method,
                request.id
            );
        }
        Ok(request)
    }

    async fn handle_request(
        request: JsonRpcRequest,
        outbound_tx: &mpsc::Sender<OutboundMessage>,
        running_techniques: &Running,
        debug: bool,
        local_ip: Option<IpAddr>,
    ) -> Result<(), VoltronError> {
        match request.method.as_str() {
            "technique.execute" => {
                let params: ExecuteTechniqueParams = match request.params.as_ref() {
                    Some(p) => serde_json::from_value(p.clone())?,
                    None => return Err(VoltronError::Protocol("Missing params".to_string())),
                };

                if debug {
                    log::debug!(
                        " Execute request: technique={}, role={:?}",
                        params.technique,
                        params.role
                    );
                }

                let key = (params.technique_id.clone(), params.role);
                let tx = outbound_tx.clone();
                let (accepted, confirmation) = confirmation_of(params.role);
                let record = Arc::new(RunRecord::default());
                start_technique(running_techniques, key, || RunningTechnique {
                    handle: tokio::spawn(run_record::scope(record.clone(), async move {
                        if let Err(e) = Self::execute_technique(params, tx, debug, local_ip, None, confirmation).await {
                            log::error!(" Technique execution error: {}", e);
                        }
                    })),
                    stop: None,
                    accepted,
                    record: Some(record),
                })
                .await;

                let response =
                    JsonRpcResponse::success(serde_json::json!({"status": "started"}), request.id);
                outbound_tx
                    .send(OutboundMessage::Request(JsonRpcRequest {
                        jsonrpc: "2.0".to_string(),
                        method: "technique.ack".to_string(),
                        params: Some(serde_json::to_value(&response)?),
                        id: None,
                    }))
                    .await
                    .ok();
            }
            "technique.cleanup" => {
                if debug {
                    log::debug!(" Cleanup request received");
                }
                let response =
                    JsonRpcResponse::success(serde_json::json!({"status": "ok"}), request.id);
                outbound_tx
                    .send(OutboundMessage::Request(JsonRpcRequest {
                        jsonrpc: "2.0".to_string(),
                        method: "cleanup.response".to_string(),
                        params: Some(serde_json::to_value(&response)?),
                        id: None,
                    }))
                    .await
                    .ok();
            }
            "execute_technique" => {
                let params: serde_json::Value = match request.params.as_ref() {
                    Some(p) => p.clone(),
                    None => return Err(VoltronError::Protocol("Missing params".to_string())),
                };

                let technique_id = params
                    .get("technique_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| VoltronError::Protocol("Missing technique_id".to_string()))?
                    .to_string();

                let technique = params
                    .get("technique")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| VoltronError::Protocol("Missing technique".to_string()))?
                    .to_string();

                let role_str = params
                    .get("role")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| VoltronError::Protocol("Missing role".to_string()))?;

                let role = match role_str {
                    "attacker" => Role::Attacker,
                    "victim" => Role::Victim,
                    _ => {
                        return Err(VoltronError::Protocol(format!(
                            "Invalid role: {}",
                            role_str
                        )))
                    }
                };

                let victim_ip = params
                    .get("victim_ip")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let technique_params = params
                    .get("params")
                    .cloned()
                    .unwrap_or(serde_json::json!({}));
                let group_id = params
                    .get("group_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let text = |key: &str| params.get(key).and_then(|v| v.as_str()).map(str::to_string);
                // The port the victim's device listens on (an ICS dispatch),
                // and its others when it serves several services.
                let port_of = |v: &serde_json::Value| v.as_u64().and_then(|p| u16::try_from(p).ok());
                let target_port = params.get("target_port").and_then(port_of);
                let more_ports: Vec<u16> = params
                    .get("target_ports")
                    .and_then(|v| v.as_array())
                    .map(|ports| ports.iter().filter_map(port_of).collect())
                    .unwrap_or_default();
                // A victim's dispatch: the attacker, as the hive sees it.
                let attacker_info = text("attacker_ip").map(|ip| TargetInfo {
                    hostname: text("attacker_hostname").unwrap_or_else(|| ip.clone()),
                    ip,
                    port: None,
                    more_ports: vec![],
                });

                if debug {
                    log::debug!(
                        " [EXECUTOR] Received execute_technique: id={}, technique={}, role={:?}",
                        technique_id,
                        technique,
                        role
                    );
                }

                let execute_params = ExecuteTechniqueParams {
                    technique_id: technique_id.clone(),
                    technique: technique.clone(),
                    role,
                    target_info: victim_ip.map(|ip| TargetInfo {
                        hostname: text("victim_hostname").unwrap_or_else(|| ip.clone()),
                        ip,
                        port: target_port,
                        more_ports,
                    }),
                    params: technique_params,
                    group_id,
                    target_peers: vec![],
                    attacker_info,
                    own_ip: text("own_ip"),
                    device_deadline_secs: params.get("device_deadline_secs").and_then(|v| v.as_u64()),
                };

                let tx = outbound_tx.clone();
                let technique_id_clone = technique_id.clone();
                // A victim's ICS device: the hive may stop it (its verdict
                // given), and it still reports.
                let (stop_tx, stop_rx) = if role == Role::Victim && execute_params.attacker_info.is_some() {
                    let (t, r) = watch::channel(None);
                    (Some(t), Some(r))
                } else {
                    (None, None)
                };
                let (accepted, confirmation) = confirmation_of(role);

                let record = Arc::new(RunRecord::default());
                start_technique(running_techniques, (technique_id.clone(), role), || RunningTechnique {
                    handle: tokio::spawn(run_record::scope(record.clone(), async move {
                        if debug {
                            log::debug!(
                                " [EXECUTOR] Starting technique execution: {}",
                                technique_id_clone
                            );
                        }
                        let ran = Self::execute_technique(execute_params, tx, debug, local_ip, stop_rx, confirmation);
                        if let Err(e) = ran.await {
                            log::error!(" [EXECUTOR] Technique execution error: {}", e);
                        }
                        if debug {
                            log::debug!(
                                " [EXECUTOR] Technique execution completed: {}",
                                technique_id_clone
                            );
                        }
                    })),
                    stop: stop_tx,
                    accepted,
                    record: Some(record),
                })
                .await;

                if debug {
                    log::debug!(" [EXECUTOR] Technique task spawned: {}", technique_id);
                }
            }
            METHOD_ACCEPTED => {
                let params: TechniqueAcceptedParams = match request.params.as_ref() {
                    Some(p) => serde_json::from_value(p.clone())?,
                    None => return Err(VoltronError::Protocol("Missing params".to_string())),
                };
                let Some(accepted) = Accepted::parse(&params.peer, &params.listen) else {
                    return Err(VoltronError::Protocol(format!(
                        "{METHOD_ACCEPTED} names no connection: {:?} on {:?}",
                        params.peer, params.listen
                    )));
                };
                // The attacker this client runs for that dispatch, and no
                // other: each connection's first word (the hive repeats them
                // when this client joins again).
                let running = running_techniques.lock().await;
                let run = running.get(&(params.technique_id.clone(), Role::Attacker));
                let told = run.and_then(|t| t.accepted.as_ref()).is_some_and(|tx| {
                    tx.send_if_modified(|words| words.hear(params.number, accepted))
                });
                if debug {
                    log::debug!(
                        " The victim's device accepted {} on {} ({}): {}",
                        accepted.peer,
                        accepted.listen,
                        params.technique_id,
                        if told { "told the attacker" } else { "no attacker here waits for it" }
                    );
                }
            }
            "technique.abort" | "abort_technique" => {
                let technique_id: String = match request
                    .params
                    .as_ref()
                    .and_then(|p| p.get("technique_id"))
                    .and_then(|v| v.as_str())
                {
                    Some(id) => id.to_string(),
                    None => return Err(VoltronError::Protocol("Missing technique_id".to_string())),
                };

                let reason: String = request
                    .params
                    .as_ref()
                    .and_then(|p| p.get("reason"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("aborted")
                    .chars()
                    .take(300)
                    .collect();

                // Every role this client runs for the dispatch.
                let entries: Vec<((String, Role), RunningTechnique)> = {
                    let mut tech = running_techniques.lock().await;
                    let keys: Vec<(String, Role)> =
                        tech.keys().filter(|(id, _)| *id == technique_id).cloned().collect();
                    keys.into_iter().filter_map(|k| tech.remove(&k).map(|t| (k, t))).collect()
                };
                if entries.iter().all(|(_, running)| running.handle.is_finished()) {
                    // How a dispatch of several connections ends when the
                    // device served them all.
                    log::info!(" Technique {} had ended already ({})", technique_id, reason);
                } else {
                    log::warn!(" Abort requested for technique: {} ({})", technique_id, reason);
                }
                for ((id, role), running) in entries {
                    if running.handle.is_finished() {
                        // Its result is sent already: nothing to abort.
                        continue;
                    }
                    // Not waited for here: this is the task that reads what
                    // the hive sends.
                    tokio::spawn(end_technique(running, outbound_tx.clone(), id, role, reason.clone()));
                }
            }
            _ => {
                log::warn!(" Unknown method from the hive: {}", request.method);
            }
        }

        Ok(())
    }

    async fn execute_technique(
        params: ExecuteTechniqueParams,
        outbound_tx: mpsc::Sender<OutboundMessage>,
        debug: bool,
        local_ip: Option<IpAddr>,
        stop: Option<Stop>,
        confirmation: Confirmation,
    ) -> Result<(), VoltronError> {
        Self::execute_technique_mode(params, outbound_tx, debug, false, local_ip, stop, confirmation).await
    }

    // The same dispatch path can be exercised without running simulations.
    // Wire requests always enter through execute_technique with dry_run=false.
    async fn execute_technique_mode(
        params: ExecuteTechniqueParams,
        outbound_tx: mpsc::Sender<OutboundMessage>,
        debug: bool,
        dry_run: bool,
        local_ip: Option<IpAddr>,
        stop: Option<Stop>,
        confirmation: Confirmation,
    ) -> Result<(), VoltronError> {
        if debug {
            log::debug!(" Executing technique: {}", params.technique);
        }

        // A Ctrl-C at this client waits for the dispatch's result to go to
        // the hive, as well as for the technique and its cleanup (which the
        // runner registers itself); after the signal nothing starts, and the
        // hive is told so.
        let _reporting = runner::interrupt::hold(&format!("the result of {} ({:?})", params.technique, params.role));

        // Parameters that cannot all be taken: nothing runs, on defaults or
        // otherwise, and the hive is told why.
        let given = crate::voltron::protocol::technique_params(Some(&params.params));
        let mut technique_params: HashMap<String, String> =
            given.as_ref().map(|p| p.clone().into_iter().collect()).unwrap_or_default();

        technique_params.insert("__voltron_role".to_string(), format!("{:?}", params.role));

        if let Some(ref target) = params.target_info {
            technique_params.insert("__voltron_target_ip".to_string(), target.ip.clone());
            if let Some(port) = target.port {
                technique_params.insert("__voltron_target_port".to_string(), port.to_string());
            }
        }

        if debug {
            log::debug!(" Full parameter set for technique {}:", params.technique);
            for (key, value) in &technique_params {
                log::debug!("   {}={}", key, value);
            }
        }

        // The dispatch's peer address (and its device's port), typed, for
        // the ICS target guard: the `__voltron_target_ip` parameter above
        // stays for Enterprise techniques, but a parameter (or the
        // operator's --params JSON) is never trusted as an ICS destination.
        // The ATTACKER's only: a victim's dispatch names the attacker.  It
        // carries where the victim's device's word comes in, without which
        // nothing is sent to the peer.
        let voltron_peer = match params.role {
            Role::Attacker => params.target_info.as_ref().and_then(|target| {
                crate::safety::ics_target::VoltronPeer::from_authenticated_dispatch(&target.ip)
                    .map(|peer| {
                        let peer = peer.with_dispatch_port(target.port).with_more_ports(target.more_ports.clone());
                        peer.with_confirmation(confirmation)
                    })
            }),
            Role::Victim => None,
        };
        let record = voltron_peer.as_ref().map(|peer| peer.record_sink());

        // A victim's device (an ICS one, or a lateral movement technique's
        // server): it serves the attacker's address alone and
        // listens on this host's address on the hive's network -- only if
        // that is the address the hive sees it at (no NAT between them).
        let mut report = None;
        let voltron_device = match (params.role, params.attacker_info.as_ref()) {
            (Role::Victim, Some(attacker)) => {
                let seen_as = params.own_ip.as_deref().and_then(|ip| ip.trim().parse::<IpAddr>().ok());
                let bind = crate::safety::ics_device::listen_address(local_ip, seen_as);
                crate::safety::ics_device::VoltronDevice::for_victim_of_authenticated_dispatch(
                    &attacker.ip,
                    bind,
                    params.device_deadline_secs,
                )
                .map(|(device, link)| {
                    let device = device.with_hive_view(seen_as);
                    let device = match stop.clone() {
                        Some(stop) => device.with_stop(stop),
                        None => device,
                    };
                    report = Some(link.report);
                    tokio::spawn(tell_the_hive(
                        params.technique_id.clone(),
                        link.ready,
                        link.accepted,
                        outbound_tx.clone(),
                    ));
                    device
                })
            }
            _ => None,
        };

        let result = match given {
            Ok(_) => {
                runner::run_technique_with_params(
                    &params.technique,
                    technique_params,
                    voltron_peer,
                    voltron_device,
                    dry_run,
                    false,
                )
                .await
            }
            Err(e) => Err(format!("not run: {e}")),
        };

        let (status, error) = match &result {
            Ok(outcome) if outcome.ok => (ExecutionStatus::Success, None),
            Ok(outcome) if outcome.partial => (ExecutionStatus::Partial, Some(outcome.message.clone())),
            Ok(outcome) => (ExecutionStatus::Failed, Some(outcome.message.clone())),
            Err(e) => (ExecutionStatus::Failed, Some(e.clone())),
        };
        // The hive aborted it: whatever it came to, it is reported as that,
        // with what became of it.
        let (status, error) = match run_record::current().and_then(|r| r.stopped()) {
            Some(aborted) => (
                ExecutionStatus::Aborted,
                Some(match &result {
                    Ok(_) => format!("{aborted}: it ended and was cleaned up"),
                    Err(e) if e.contains(&aborted) => e.clone(),
                    Err(e) => format!("{aborted}: {e}"),
                }),
            ),
            None => (status, error),
        };

        let telemetry = evidence(
            params.role,
            result.as_ref().ok().map(|o| o.message.as_str()),
            record.and_then(|sink| sink.take()),
            report.and_then(|slot| slot.lock().ok().and_then(|mut r| r.take())),
        );

        let result_params = TechniqueResultParams {
            technique_id: params.technique_id,
            status,
            artifacts: vec![],
            telemetry,
            error,
            role: Some(params.role),
            ack: true,
        };

        outbound_tx
            .send(OutboundMessage::Request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                method: "technique.result".to_string(),
                params: Some(serde_json::to_value(&result_params)?),
                id: None,
            }))
            .await
            .ok();
        if runner::interrupt::interrupted() {
            flush(&outbound_tx).await;
        }

        Ok(())
    }

    async fn heartbeat_task(
        hostname: String,
        outbound_tx: mpsc::Sender<OutboundMessage>,
        debug: bool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if debug {
            log::debug!(
                " [HEARTBEAT] Task starting for hostname={} (interval={}s)",
                hostname,
                HEARTBEAT_INTERVAL_SECS
            );
        }

        let mut sequence = 0u64;
        let mut interval = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        if debug {
            log::debug!(" [HEARTBEAT] Consuming initial tick...");
        }

        interval.tick().await;

        if debug {
            log::debug!(" [HEARTBEAT] Initial tick consumed, entering heartbeat loop");
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        if debug {
                            log::debug!(" [HEARTBEAT] Received shutdown signal, exiting...");
                        }
                        break;
                    }
                }
                _ = interval.tick() => {
                    sequence += 1;

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64;

                    let params = HeartbeatParams {
                        hostname: hostname.clone(),
                        sequence,
                        timestamp: now,
                        status: ClientStatus::Ready,
                        running_techniques: vec![],
                        version: env!("CARGO_PKG_VERSION").to_string(),
                    };

                    if debug {
                        log::debug!(" [HEARTBEAT] Interval tick #{}, queuing heartbeat: seq={}, timestamp={}, status={:?}",
                            sequence, sequence, now, params.status);
                    }

                    let request = JsonRpcRequest {
                        jsonrpc: "2.0".to_string(),
                        method: "client.heartbeat".to_string(),
                        params: serde_json::to_value(&params).ok(),
                        id: None,
                    };

                    if debug {
                        log::debug!(" [HEARTBEAT] Sending to outbound channel...");
                    }

                    if outbound_tx.send(OutboundMessage::Request(request)).await.is_err() {
                        log::error!(" [HEARTBEAT] Failed to send - outbound channel closed");
                        break;
                    }

                    if debug {
                        log::debug!(" [HEARTBEAT] Queued successfully (seq={})", sequence);
                    }
                }
            }
        }

        if debug {
            log::debug!(
                " [HEARTBEAT] Task exiting (sent {} heartbeats total)",
                sequence
            );
        }
    }

    pub async fn run(&mut self) -> Result<(), VoltronError> {
        log::info!(" Voltron client running. Listening for server commands...");
        log::info!(" Press Ctrl+C to stop.");

        let tasks = std::mem::take(&mut self.tasks);
        if tasks.is_empty() {
            return Ok(());
        }

        // The session is over as soon as one of its tasks ends: the reader on
        // a read error, the writer on a write error. Stop the others now
        // rather than waiting for the next heartbeat to find the socket dead,
        // so the reconnect loop runs (and reports a fatal error) promptly.
        let (_, _, remaining) = futures::future::select_all(tasks).await;
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(true);
        }
        for task in remaining {
            task.abort();
        }

        Ok(())
    }

    /// Join the hive and serve it, reconnecting whenever the session ends,
    /// until the process is stopped. Nothing makes it give up: a wrong key, a
    /// protocol mismatch or a 1.9.0 hive is decided by bytes the hive sends
    /// before it proves the key, so exiting on them would let anything on the
    /// hive's address stop every endpoint for good. Those are logged with
    /// their cause on every attempt and retried at the slowest rate, so the
    /// client joins as soon as an operator fixes the hive.
    pub async fn run_with_reconnect(&mut self) {
        let mut backoff = self.initial_backoff;

        loop {
            match self.connect().await {
                Ok(_) => {
                    log::info!(" Connected successfully");
                    backoff = self.initial_backoff;

                    if let Err(e) = self.run().await {
                        log::error!(" Client error: {}", e);
                    }

                    log::info!(
                        " Attempting reconnection in {} seconds...",
                        backoff.as_secs_f32()
                    );
                }
                Err(e) if e.needs_operator() => {
                    backoff = self.max_backoff;
                    for line in operator_error_lines(&self.server_addr, &e, backoff) {
                        log::error!("{}", line);
                    }
                }
                Err(e) => {
                    log::error!(" Connection failed: {}", e);
                    log::info!(" Retrying in {} seconds...", backoff.as_secs_f32());
                }
            }

            tokio::time::sleep(backoff).await;
            backoff = std::cmp::min(backoff * 2, self.max_backoff);

            self.shutdown_tx = None;
            self.tasks.clear();
        }
    }

    #[allow(dead_code)]
    pub async fn stop(&mut self) {
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(true);
        }

        let _ = self.outbound_tx.send(OutboundMessage::Shutdown).await;

        for task in &mut self.tasks {
            task.abort();
        }

        self.running_techniques.lock().await.clear();
    }
}

/// A technique.result's evidence: the role, the result's message, the
/// attacker's record of its exchange with the victim ("ics", or "attack"
/// for a technique that is no ICS one) or the victim's device report --
/// at most MAX_TELEMETRY bytes (else the record and report give way to a
/// marker of their size).
fn evidence(
    role: Role,
    message: Option<&str>,
    record: Option<crate::safety::ics_target::AttackRecord>,
    report: Option<crate::safety::ics_device::DeviceReport>,
) -> serde_json::Value {
    let role_name = match role {
        Role::Attacker => "attacker",
        Role::Victim => "victim",
    };
    let mut telemetry = serde_json::json!({ "role": role_name });
    if let Some(m) = message {
        telemetry["message"] = serde_json::json!(m.chars().take(2000).collect::<String>());
    }
    if let Some(r) = record {
        let key = if crate::voltron::flow::is_ics(&r.technique) { "ics" } else { "attack" };
        telemetry[key] = serde_json::to_value(r).unwrap_or_default();
    }
    if let Some(r) = report {
        telemetry["device"] = serde_json::to_value(r).unwrap_or_default();
    }
    let size = serde_json::to_vec(&telemetry).map_or(0, |b| b.len());
    if size > MAX_TELEMETRY {
        telemetry = serde_json::json!({ "role": role_name, "truncated": true, "bytes": size });
    }
    telemetry
}

/// What `voltron client` logs on every attempt that fails for a reason only an
/// operator can fix: the cause, then what to change and when it retries.
fn operator_error_lines(server_addr: &str, error: &VoltronError, retry: Duration) -> [String; 2] {
    [
        format!(" Cannot join the hive at {}: {}", server_addr, error),
        format!(
            " An operator must fix this: the hive and this host need the same pre-shared key \
             (compare the fingerprints both print at start-up) and Voltron protocol v{} \
             (SignalBench 1.11.1 or later). Retrying every {} s",
            VOLTRON_PROTOCOL_VERSION,
            retry.as_secs_f32()
        ),
    ]
}

impl Drop for VoltronClient {
    fn drop(&mut self) {
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
mod ics_flow_tests;
#[cfg(test)]
mod lateral_flow_tests;
#[cfg(test)]
mod confirmation_tests;
#[cfg(test)]
mod check_in_flow_tests;

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[test]
    fn the_client_registers_that_it_goes_to_the_dispatched_port() {
        // The hive sends an ICS dispatch only to an attacker that says so,
        // any peer-to-peer one only between two that confirm, and one of
        // 1.11.0's techniques only between two that know it.
        let request = VoltronClient::registration("sb-test", vec!["t-1".into()]).unwrap();
        assert_eq!(request.method, "client.register");
        let params: RegisterParams = serde_json::from_value(request.params.unwrap()).unwrap();
        assert_eq!(
            params.capabilities,
            ["attacker", "victim", "ics-dispatch-port", "confirmed-connection", "techniques-1.11"]
        );
        assert_eq!(params.running, Some(vec!["t-1".to_string()]));
        assert_eq!(crate::voltron::protocol::CAPABILITY_ICS_DISPATCH_PORT, "ics-dispatch-port");
    }
}

#[cfg(test)]
mod held_tests {
    use super::*;
    use crate::voltron::handshake::Handshake;
    use crate::voltron::PreSharedKey;
    use tokio::net::TcpListener;

    fn message(method: &str, id: &str, role: Role) -> JsonRpcRequest {
        JsonRpcRequest::notification(method, Some(serde_json::json!({"technique_id": id, "role": role})))
    }

    /// What ends while the hive is away waits for it: the next connection
    /// opens with the registration, naming what runs and what is held, then
    /// what is held.
    #[tokio::test]
    async fn a_connection_opens_with_the_registration_and_what_the_hive_may_have_missed() {
        let (tx, mut rx) = mpsc::channel(16);
        let held = Held::default();
        let running: Running = Arc::new(Mutex::new(HashMap::new()));
        let task = || RunningTechnique {
            handle: tokio::spawn(std::future::pending::<()>()),
            stop: None,
            accepted: None,
            record: None,
        };
        assert!(start_technique(&running, ("runs".into(), Role::Attacker), task).await);
        for id in ["listens", "ended"] {
            held.keep(&message("technique.ready", id, Role::Victim));
            held.keep(&message(METHOD_ACCEPTED, id, Role::Victim));
        }
        for m in [
            message("technique.result", "ended", Role::Victim),
            // Queued behind the result: the hive needs it no more.
            message(METHOD_ACCEPTED, "ended", Role::Victim),
            message("client.heartbeat", "-", Role::Victim),
            message("technique.ack", "-", Role::Victim),
        ] {
            tx.send(OutboundMessage::Request(m)).await.unwrap();
        }
        let sent: Vec<JsonRpcRequest> = VoltronClient::opening(&mut rx, &held, &running, "h")
            .await
            .unwrap()
            .into_iter()
            .map(|m| if let OutboundMessage::Request(r) = m { r } else { panic!("not a request") })
            .collect();
        let methods: Vec<&str> = sent.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(
            methods,
            ["client.register", "technique.ready", "technique.accepted", "technique.result", "technique.ack"]
        );
        assert_eq!(sent[0].params.as_ref().unwrap()["running"], serde_json::json!(["ended", "listens", "runs"]));
        // Acknowledged: forgotten; the other role's is not.
        held.forget(&message(METHOD_RESULT_ACK, "ended", Role::Attacker));
        assert_eq!(held.all().len(), 3);
        held.forget(&message(METHOD_RESULT_ACK, "ended", Role::Victim));
        assert_eq!(held.all().len(), 2);
        for n in 0..2 * MAX_HELD {
            held.keep(&message("technique.result", &n.to_string(), Role::Attacker));
        }
        assert_eq!(held.all().len(), MAX_HELD);
    }

    /// A result written to a connection that then dropped, unacknowledged,
    /// is sent again on the next one; once acknowledged, never again.
    #[tokio::test]
    async fn a_result_the_hive_did_not_acknowledge_is_sent_again() {
        let psk = PreSharedKey::generate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut client = VoltronClient::new_with_psk(addr, "held".into(), psk.clone(), false)
            .with_backoff(Duration::from_millis(50), Duration::from_millis(100));
        let client = tokio::spawn(async move { client.run_with_reconnect().await });
        let mut lost = None;
        for round in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let keys = Handshake::new(psk.clone(), false).server_handshake(&mut stream).await.unwrap();
            let (mut tx, mut rx) = keys.into_channel(false);
            let mut next = async |limit: Duration| -> Option<serde_json::Value> {
                let frame = tokio::time::timeout(limit, rx.recv(&mut stream)).await.ok()?.unwrap();
                Some(serde_json::from_slice(&frame).unwrap())
            };
            let register = next(Duration::from_secs(5)).await.unwrap();
            assert_eq!(register["method"], "client.register");
            if round == 0 {
                assert_eq!(register["params"]["running"], serde_json::json!([]));
                let execute = JsonRpcRequest::notification(
                    "execute_technique",
                    Some(serde_json::json!({"technique_id": "t-1", "technique": "T0000-NONE", "role": "attacker"})),
                );
                tx.send(&mut stream, &serde_json::to_vec(&execute).unwrap()).await.unwrap();
                let mut next = async |limit: Duration| -> Option<serde_json::Value> {
                    let frame = tokio::time::timeout(limit, rx.recv(&mut stream)).await.ok()?.unwrap();
                    Some(serde_json::from_slice(&frame).unwrap())
                };
                let result = next(Duration::from_secs(5)).await.unwrap();
                assert_eq!((result["method"].as_str(), result["params"]["ack"].as_bool()), (Some("technique.result"), Some(true)));
                lost = Some(result);
                continue;
            }
            if round == 1 {
                assert_eq!(register["params"]["running"], serde_json::json!(["t-1"]));
                assert_eq!(next(Duration::from_secs(5)).await, lost, "the same result again");
                let ack = message(METHOD_RESULT_ACK, "t-1", Role::Attacker);
                tx.send(&mut stream, &serde_json::to_vec(&ack).unwrap()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            assert_eq!(next(Duration::from_millis(400)).await, None, "sent again though acknowledged");
        }
        client.abort();
    }
}

#[cfg(test)]
mod dispatch_parameter_tests {
    use super::*;

    /// The result a dispatch of `technique` (as a dry run) sends the hive.
    async fn answer(technique: &str, params: serde_json::Value) -> TechniqueResultParams {
        let (tx, mut rx) = mpsc::channel(1);
        let params = ExecuteTechniqueParams {
            technique_id: "p".into(),
            technique: technique.into(),
            role: Role::Attacker,
            params,
            target_info: None,
            group_id: None,
            target_peers: vec![],
            attacker_info: None,
            own_ip: None,
            device_deadline_secs: None,
        };
        VoltronClient::execute_technique_mode(params, tx, false, true, None, None, Confirmation::default())
            .await
            .unwrap();
        let Some(OutboundMessage::Request(request)) = rx.recv().await else { panic!("no result") };
        serde_json::from_value(request.params.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn a_dispatchs_parameters_reach_the_technique_or_nothing_runs() {
        // A number was enough to drop all of them, the target included.
        let r = answer("T1021.005", serde_json::json!({"target_host": "192.0.2.7", "vnc_port": 5901})).await;
        assert!(matches!(r.status, ExecutionStatus::Success), "{:?}", r.error);
        let said = r.telemetry["message"].as_str().unwrap();
        assert!(said.contains("192.0.2.7:5901"), "{said}");
        let r = answer("T1021.005", serde_json::json!({"target_host": "192.0.2.7", "vnc_port": [5901]})).await;
        assert!(matches!(r.status, ExecutionStatus::Failed));
        assert!(r.error.as_deref().unwrap().starts_with("not run: parameter \"vnc_port\" must be text"), "{:?}", r.error);
        assert!(r.telemetry.get("message").is_none(), "{}", r.telemetry);
    }
}

#[cfg(test)]
mod validation_dispatch_tests {
    use super::*;

    #[tokio::test]
    async fn six_first_wave_flows_accept_voltron_roles_and_target_context() {
        // Exercises production request/context construction, registry lookup,
        // adapter validation, runner and result-envelope serialisation. Only
        // the technique execution mode changes: dry run creates no artefacts.
        for technique in [
            "T1059.004",
            "T1059.006",
            "T1552.001",
            "T1543",
            "System Network Configuration Discovery",
            "T1486-RANSOM",
        ] {
            for role in [Role::Attacker, Role::Victim] {
                for with_target in [false, true] {
                    let (tx, mut rx) = mpsc::channel(1);
                    let params = ExecuteTechniqueParams {
                        technique_id: "fixture-request".into(),
                        technique: technique.into(),
                        role,
                        params: serde_json::json!({}),
                        target_info: with_target.then(|| TargetInfo {
                            hostname: "synthetic-peer".into(),
                            ip: "192.0.2.10".into(),
                            port: Some(2222),
                            more_ports: vec![],
                        }),
                        group_id: None,
                        target_peers: vec![],
                        attacker_info: None,
                        own_ip: None,
                        device_deadline_secs: None,
                    };
                    VoltronClient::execute_technique_mode(params, tx, false, true, None, None, Confirmation::default())
                        .await
                        .unwrap();
                    let Some(OutboundMessage::Request(request)) = rx.recv().await else {
                        panic!("missing technique result");
                    };
                    assert_eq!(request.method, "technique.result");
                    let result: TechniqueResultParams =
                        serde_json::from_value(request.params.unwrap()).unwrap();
                    assert!(
                        matches!(result.status, ExecutionStatus::Success),
                        "{technique} with_target={with_target}: {:?}",
                        result.error
                    );
                    assert_eq!(result.technique_id, "fixture-request");
                    assert!(result.artifacts.is_empty());
                    assert!(result.error.is_none());
                }
            }
        }
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;
    use crate::voltron::handshake::{Handshake, HANDSHAKE_MAGIC};
    use crate::voltron::{PreSharedKey, TechniqueJournal, VoltronServer};
    use hmac::{Hmac, Mac};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    /// Answer one connection as SignalBench 1.9.0: read a 32-byte salt,
    /// reply HMAC(psk, salt).
    async fn answer_as_1_9_0(stream: &mut TcpStream, psk: &PreSharedKey) {
        let mut salt = [0u8; 32];
        if stream.read_exact(&mut salt).await.is_ok() {
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(psk.secret_bytes()).unwrap();
            mac.update(&salt);
            let _ = stream.write_all(&mac.finalize().into_bytes()).await;
        }
    }

    /// Read the 42-byte ClientHello, then send `reply`.
    async fn answer_hello_with(stream: &mut TcpStream, reply: &[u8]) {
        let mut hello = [0u8; 42];
        if stream.read_exact(&mut hello).await.is_ok() {
            let _ = stream.write_all(reply).await;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        }
    }

    /// Whether the hive at `addr` lists `hostname` as connected.
    async fn listed(addr: &str, psk: &PreSharedKey, hostname: &str) -> bool {
        let Ok((mut stream, keys)) = connect_and_handshake(addr, psk, false).await else {
            return false;
        };
        let (mut tx, mut rx) = keys.into_channel(false);
        let request = serde_json::json!({"jsonrpc": "2.0", "method": "clients.list", "id": 1});
        tx.send(&mut stream, &serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();
        let reply: serde_json::Value =
            serde_json::from_slice(&rx.recv(&mut stream).await.unwrap()).unwrap();
        reply["result"]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["hostname"] == hostname && c["status"] == "Connected")
    }

    #[tokio::test]
    async fn reconnect_loop_outlasts_errors_only_an_operator_can_fix_then_joins() {
        // The hive's address answers, two attempts each, like SignalBench
        // 1.9.0, with a v3 header, with a forged v2 ServerHello whose proof
        // was made without the key (11 and 75 bytes anything on the address
        // can send), and as a v2 hive holding another key -- then as the
        // real hive. The client must keep trying through all of it, at the
        // slowest rate, and join at the end.
        let psk = PreSharedKey::generate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (serving_tx, serving_rx) = oneshot::channel::<Vec<Instant>>();
        let hive_psk = psk.clone();
        let hive = tokio::spawn(async move {
            let mut v3 = HANDSHAKE_MAGIC.to_vec();
            v3.extend_from_slice(&3u16.to_be_bytes());
            v3.push(1);
            let mut forged = HANDSHAKE_MAGIC.to_vec();
            forged.extend_from_slice(&2u16.to_be_bytes());
            forged.push(0);
            forged.extend_from_slice(&[0x41u8; 64]);
            let other_key = PreSharedKey::generate();

            let mut attempts = Vec::new();
            for attempt in 0..8 {
                let (mut stream, _) = listener.accept().await.unwrap();
                attempts.push(Instant::now());
                match attempt / 2 {
                    0 => answer_as_1_9_0(&mut stream, &hive_psk).await,
                    1 => answer_hello_with(&mut stream, &v3).await,
                    2 => answer_hello_with(&mut stream, &forged).await,
                    _ => {
                        let _ = Handshake::new(other_key.clone(), false)
                            .server_handshake(&mut stream)
                            .await;
                    }
                }
            }
            let _ = serving_tx.send(attempts);
            let dir = tempfile::tempdir().unwrap();
            let journal = TechniqueJournal::new(dir.path().join("voltron.db")).unwrap();
            let _ = VoltronServer::new_with_psk(hive_psk, journal, false)
                .serve(listener)
                .await;
        });

        let max_backoff = Duration::from_millis(100);
        let mut client =
            VoltronClient::new_with_psk(addr.clone(), "outlasting-client".into(), psk.clone(), false)
                .with_backoff(Duration::from_millis(10), max_backoff);
        let attempts = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                _ = client.run_with_reconnect() => unreachable!("the reconnect loop never returns"),
                attempts = async {
                    let attempts = serving_rx.await.unwrap();
                    while !listed(&addr, &psk, "outlasting-client").await {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    attempts
                } => attempts,
            }
        })
        .await
        .expect("the client stopped trying, or never joined the fixed hive");

        // Each of those failures waited the longest backoff, not the 10 ms a
        // transient failure starts from.
        for pair in attempts.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(gap >= max_backoff * 3 / 4, "retried after {gap:?}");
        }
        hive.abort();
    }

    #[tokio::test]
    async fn client_notices_a_lost_hive_at_once() {
        // A real v2 session that the hive then drops. Well under the 30 s
        // heartbeat interval, the client must reconnect: the session ends on
        // the read error, not when the next heartbeat fails.
        let psk = PreSharedKey::generate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (reconnected_tx, reconnected_rx) = oneshot::channel::<Duration>();
        let hive_psk = psk.clone();
        let hive = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            Handshake::new(hive_psk, false)
                .server_handshake(&mut first)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            let dropped = Instant::now();
            drop(first);
            let (_second, _) = listener.accept().await.unwrap();
            let _ = reconnected_tx.send(dropped.elapsed());
            std::future::pending::<()>().await;
        });

        let mut client = VoltronClient::new_with_psk(addr.to_string(), "lost-hive".into(), psk, false)
            .with_backoff(Duration::from_millis(50), Duration::from_millis(200));
        let gap = tokio::select! {
            _ = client.run_with_reconnect() => unreachable!("the reconnect loop never returns"),
            gap = reconnected_rx => gap.unwrap(),
            _ = tokio::time::sleep(Duration::from_secs(10)) => {
                panic!("no reconnect within 10 s: the session outlived its connection")
            }
        };
        assert!(gap < Duration::from_secs(3), "reconnected {gap:?} after the hive went");
        hive.abort();
    }

    #[tokio::test]
    async fn reconnect_loop_keeps_retrying_a_busy_hive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let busy_hive = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let mut stream = stream.into_std().unwrap();
                std::io::Write::write_all(&mut stream, &crate::voltron::handshake::busy_reply())
                    .unwrap();
            }
        });

        let mut client = VoltronClient::new_with_psk(
            addr.to_string(),
            "busy-test".into(),
            PreSharedKey::generate(),
            false,
        );
        let result =
            tokio::time::timeout(Duration::from_millis(2500), client.run_with_reconnect()).await;
        assert!(result.is_err(), "a busy hive is transient: keep retrying");
        assert!(attempts.load(Ordering::SeqCst) >= 2);
        busy_hive.abort();
    }

    #[test]
    fn operator_errors_say_why_and_when_the_client_retries() {
        let error = VoltronError::LegacyPeer("it runs SignalBench 1.8.7 or earlier".into());
        let [cause, advice] = operator_error_lines("192.0.2.1:16969", &error, MAX_BACKOFF);
        assert!(
            cause.contains("192.0.2.1:16969") && cause.contains("1.8.7"),
            "{cause}"
        );
        assert!(
            advice.contains("pre-shared key")
                && advice.contains("protocol v2")
                && advice.contains("Retrying every 30 s"),
            "{advice}"
        );
    }
}
