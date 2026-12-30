// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub params: Option<serde_json::Value>,
    pub id: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
    pub id: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

pub const RPC_VERSION: &str = "2.0";

#[allow(dead_code)]
pub const METHOD_REGISTER: &str = "client.register";
#[allow(dead_code)]
pub const METHOD_HEARTBEAT: &str = "client.heartbeat";
#[allow(dead_code)]
pub const METHOD_EXECUTE_TECHNIQUE: &str = "technique.execute";
#[allow(dead_code)]
pub const METHOD_TECHNIQUE_RESULT: &str = "technique.result";
#[allow(dead_code)]
pub const METHOD_RUN_TECHNIQUE: &str = "technique.run";
#[allow(dead_code)]
pub const METHOD_CLEANUP: &str = "technique.cleanup";
#[allow(dead_code)]
pub const METHOD_CANCEL: &str = "technique.cancel";
#[allow(dead_code)]
pub const METHOD_PAUSE: &str = "server.pause";
#[allow(dead_code)]
pub const METHOD_RESUME: &str = "server.resume";
#[allow(dead_code)]
pub const METHOD_SHUTDOWN: &str = "server.shutdown";
/// The hive has a technique.result (hive -> client, a notification, only for
/// a result sent with `ack`): the client need not send it again.
pub const METHOD_RESULT_ACK: &str = "technique.result.ack";
/// A victim's device accepted the attacker's connection (victim -> hive ->
/// attacker, a notification, `TechniqueAcceptedParams`): only then does the
/// attacker send a byte on it.
pub const METHOD_ACCEPTED: &str = "technique.accepted";

/// The capability a client registers with when it has the ICS device role:
/// as an attacker it goes only to the dispatch's `victim_ip` on its
/// `target_port` (the port the victim's device listens on), and reports
/// its role and record.  A client without it (main's 1.10.0) ignores
/// `target_port` and goes to the service's port (102, 502) -- to whatever
/// holds it when the device listens on its fallback -- so the hive never
/// sends it an ICS dispatch.  Main's hive ignores the extra capability.
pub const CAPABILITY_ICS_DISPATCH_PORT: &str = "ics-dispatch-port";

/// The capability of a client newer than 1.10.0: as a victim it says which
/// connection its device accepted (`METHOD_ACCEPTED`), and as an attacker it
/// sends nothing on a connection to a peer before it hears that of it.  The
/// hive makes no peer-to-peer dispatch unless both ends have it: an older
/// victim would never confirm, and an older attacker would not wait.
pub const CAPABILITY_CONFIRMED_CONNECTION: &str = "confirmed-connection";

/// The capability of a client of 1.11.0 or newer: it knows the techniques that
/// came with that release (`flow::came_with_1_11`), both halves of each.  The
/// hive refuses one of them with a victim, before either end is told
/// anything, when an end is without it.
pub const CAPABILITY_TECHNIQUES_1_11: &str = "techniques-1.11";

/// What a client registers with: "attacker", "victim",
/// `CAPABILITY_ICS_DISPATCH_PORT`, `CAPABILITY_CONFIRMED_CONNECTION` and
/// `CAPABILITY_TECHNIQUES_1_11`.
pub fn client_capabilities() -> Vec<String> {
    ["attacker", "victim", CAPABILITY_ICS_DISPATCH_PORT, CAPABILITY_CONFIRMED_CONNECTION, CAPABILITY_TECHNIQUES_1_11]
        .iter()
        .map(|c| c.to_string())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterParams {
    pub hostname: String,
    pub version: String,
    pub capabilities: Vec<String>,
    /// The dispatches this client still runs, or holds the results of: the
    /// hive settles any other it still waits for.  Absent from a client that
    /// keeps nothing across connections, which is the same as none.
    #[serde(default)]
    pub running: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct RegisterResult {
    pub server_version: String,
    pub assigned_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatParams {
    pub hostname: String,
    pub sequence: u64,
    pub timestamp: i64,
    pub status: ClientStatus,
    pub running_techniques: Vec<String>,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct HeartbeatResult {
    pub sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteTechniqueParams {
    pub technique_id: String,
    pub technique: String,
    pub role: Role,
    pub params: serde_json::Value,
    pub target_info: Option<TargetInfo>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub target_peers: Vec<TargetInfo>,
    /// A victim's dispatch: the attacker (its address as the hive sees its
    /// control connection), the only source an ICS device serves.
    #[serde(default)]
    pub attacker_info: Option<TargetInfo>,
    /// A victim's dispatch: its own address as the hive sees it.
    #[serde(default)]
    pub own_ip: Option<String>,
    /// A victim's ICS dispatch: how long its device listens and serves.
    #[serde(default)]
    pub device_deadline_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueResultParams {
    pub technique_id: String,
    pub status: ExecutionStatus,
    pub artifacts: Vec<String>,
    /// The role's evidence: `{"role": "attacker", "ics": AttackRecord}` or
    /// `{"role": "victim", "device": DeviceReport}` for an ICS dispatch; the
    /// attacker's under "attack" for a lateral movement technique and for a
    /// malware check-in.
    pub telemetry: serde_json::Value,
    pub error: Option<String>,
    /// Which end reported (absent from clients older than the ICS device
    /// role: the hive infers it from the connection).
    #[serde(default)]
    pub role: Option<Role>,
    /// The client keeps this result, and sends it again on its next
    /// connection, until the hive says it has it (`METHOD_RESULT_ACK`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ack: bool,
}

/// A victim's ICS device listens (client -> hive, a notification): only
/// then is the attacker dispatched, with the port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueReadyParams {
    pub technique_id: String,
    pub role: Role,
    pub listen: String,
    pub protocol: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Where the device's other services listen, when the technique has
    /// several.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more: Vec<String>,
}

/// A connection a victim's device accepted (`METHOD_ACCEPTED`): the source it
/// came from (`peer`) and the address it came in on (`listen`), "ip:port"
/// each, as the victim's kernel gives them.  The hive passes it on as it
/// came.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueAcceptedParams {
    pub technique_id: String,
    pub role: Role,
    pub peer: String,
    pub listen: String,
    /// Its place, from 0, among those the device accepted: most techniques
    /// open one, and nothing says so.
    #[serde(default, skip_serializing_if = "is_first")]
    pub number: u32,
}

fn is_first(number: &u32) -> bool {
    *number == 0
}

/// One dispatch as the hive journaled it (`technique.status`,
/// `techniques.recent`): each role's result (status, error, telemetry) and
/// the verdict on an ICS dispatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchStatus {
    pub technique_id: String,
    pub technique: String,
    pub state: String,
    pub attacker: Option<String>,
    pub victim: Option<String>,
    pub created_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub error: Option<String>,
    pub attacker_result: Option<serde_json::Value>,
    pub victim_result: Option<serde_json::Value>,
    pub verdict: Option<String>,
    pub verdict_reason: Option<String>,
    /// Where the attacker's traffic goes: "sinkhole", "peer <victim>", ...
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct CleanupParams {
    pub technique_id: String,
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct CleanupResult {
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunTechniqueParams {
    pub technique: String,
    pub attacker: String,
    pub victim: Option<String>,
    pub params: Option<serde_json::Value>,
}

/// A dispatch's `params` as its technique takes them, each value as text: a
/// number, true or false is written out.  Anything else is an error, for the
/// console, the hive and the client alike -- a value dropped, or all of them,
/// would have the technique run on its defaults, at another target than the
/// one the operator named.
pub fn technique_params(
    params: Option<&serde_json::Value>,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    use serde_json::Value;
    let given = match params {
        None | Some(Value::Null) => return Ok(Default::default()),
        Some(Value::Object(given)) => given,
        Some(_) => return Err("the parameters must be a JSON object, {\"name\": \"value\", ...}".to_string()),
    };
    given
        .iter()
        .map(|(name, value)| {
            let text = match value {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => return Err(format!("parameter {name:?} is null: leave it out, or give it a value")),
                Value::Array(_) | Value::Object(_) => {
                    return Err(format!("parameter {name:?} must be text, a number, true or false, not a list or an object"))
                }
            };
            Ok((name.clone(), text))
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunTechniqueResult {
    pub technique_id: String,
    pub group_id: String,
    pub status: String,
    pub attacker_result: Option<TechniqueResultParams>,
    pub victim_result: Option<TechniqueResultParams>,
    /// A dispatch with a victim: the hive will give a verdict
    /// (`technique.status`).
    #[serde(default)]
    pub verdict_pending: bool,
    /// Where the attacker's traffic goes: "sinkhole", "peer <victim>", ...
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientStatus {
    Ready,
    Busy,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Role {
    Attacker,
    Victim,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub hostname: String,
    pub ip: String,
    pub port: Option<u16>,
    /// The device's other ports, when it serves more than one service.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ExecutionStatus {
    Success,
    Partial,
    Failed,
    Aborted,
}

#[derive(Debug, thiserror::Error)]
pub enum VoltronError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Message too large: {0} bytes (max 1MB)")]
    MessageTooLarge(usize),
    #[error("Protocol error: {0}")]
    Protocol(String),
    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),
    #[error("Voltron protocol version mismatch: {0}")]
    VersionMismatch(String),
    #[error("Incompatible peer: {0}")]
    LegacyPeer(String),
    #[error("Timed out: {0}")]
    Timeout(String),
    #[error("Connection refused by the hive: {0}")]
    HiveBusy(String),
    #[allow(dead_code)]
    #[error("Client not found: {0}")]
    ClientNotFound(String),
    #[error("Invalid JSON-RPC request: {0}")]
    InvalidJsonRpc(String),
    #[error("Certificate generation failed: {0}")]
    #[allow(dead_code)]
    CertificateGeneration(String),
    #[error("Invalid key file: {0}")]
    InvalidKeyFile(String),
    #[error("Certificate parsing failed: {0}")]
    #[allow(dead_code)]
    CertificateParsing(String),
}

impl VoltronError {
    /// True when retrying soon cannot help: the two ends hold different
    /// pre-shared keys or speak different protocol versions (or the hive is
    /// SignalBench 1.9.0 or earlier), so an operator has to change one of
    /// them. A client learns this from bytes the hive sent before proving the
    /// key, which anything on the hive's address can forge, so it is a reason
    /// to retry slowly and say why on every attempt, never to stop for good.
    pub fn needs_operator(&self) -> bool {
        matches!(
            self,
            VoltronError::AuthenticationFailed(_)
                | VoltronError::VersionMismatch(_)
                | VoltronError::LegacyPeer(_)
        )
    }
}

// Plaintext framing below predates the encrypted channel and is not used on
// the control channel (see encrypted_channel.rs); kept for its tests.
const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

impl JsonRpcRequest {
    #[allow(dead_code)]
    pub fn new(method: &str, params: Option<serde_json::Value>, id: u64) -> Self {
        JsonRpcRequest {
            jsonrpc: RPC_VERSION.to_string(),
            method: method.to_string(),
            params,
            id: Some(serde_json::Value::Number(id.into())),
        }
    }

    #[allow(dead_code)]
    pub fn notification(method: &str, params: Option<serde_json::Value>) -> Self {
        JsonRpcRequest {
            jsonrpc: RPC_VERSION.to_string(),
            method: method.to_string(),
            params,
            id: None,
        }
    }
}

impl JsonRpcResponse {
    pub fn success(result: serde_json::Value, id: Option<serde_json::Value>) -> Self {
        JsonRpcResponse {
            jsonrpc: RPC_VERSION.to_string(),
            result: Some(result),
            error: None,
            id,
        }
    }

    #[allow(dead_code)]
    pub fn error(code: i32, message: String, id: Option<serde_json::Value>) -> Self {
        JsonRpcResponse {
            jsonrpc: RPC_VERSION.to_string(),
            result: None,
            error: Some(JsonRpcError {
                code,
                message,
                data: None,
            }),
            id,
        }
    }
}

#[allow(dead_code)]
pub async fn write_request<W>(writer: &mut W, req: &JsonRpcRequest) -> Result<(), VoltronError>
where
    W: AsyncWriteExt + Unpin,
{
    let json = serde_json::to_vec(req)?;

    if json.len() > MAX_MESSAGE_SIZE {
        return Err(VoltronError::MessageTooLarge(json.len()));
    }

    let len = json.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&json).await?;
    writer.flush().await?;

    Ok(())
}

#[allow(dead_code)]
pub async fn write_response<W>(writer: &mut W, resp: &JsonRpcResponse) -> Result<(), VoltronError>
where
    W: AsyncWriteExt + Unpin,
{
    let json = serde_json::to_vec(resp)?;

    if json.len() > MAX_MESSAGE_SIZE {
        return Err(VoltronError::MessageTooLarge(json.len()));
    }

    let len = json.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&json).await?;
    writer.flush().await?;

    Ok(())
}

#[allow(dead_code)]
pub async fn read_request<R>(reader: &mut R) -> Result<JsonRpcRequest, VoltronError>
where
    R: AsyncReadExt + Unpin,
{
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;

    if len > MAX_MESSAGE_SIZE {
        return Err(VoltronError::MessageTooLarge(len));
    }

    let mut buffer = vec![0u8; len];
    reader.read_exact(&mut buffer).await?;

    let req: JsonRpcRequest = serde_json::from_slice(&buffer)?;

    if req.jsonrpc != RPC_VERSION {
        return Err(VoltronError::InvalidJsonRpc(format!(
            "Invalid JSON-RPC version: expected '{}', got '{}'",
            RPC_VERSION, req.jsonrpc
        )));
    }

    if let Some(ref id) = req.id {
        if !id.is_string() && !id.is_number() && !id.is_null() {
            return Err(VoltronError::InvalidJsonRpc(
                "Request id must be string, number, or null".to_string(),
            ));
        }
    }

    if let Some(ref params) = req.params {
        if !params.is_object() && !params.is_array() {
            return Err(VoltronError::InvalidJsonRpc(
                "Request params must be an object or array".to_string(),
            ));
        }
    }

    Ok(req)
}

#[allow(dead_code)]
pub async fn read_response<R>(reader: &mut R) -> Result<JsonRpcResponse, VoltronError>
where
    R: AsyncReadExt + Unpin,
{
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;

    if len > MAX_MESSAGE_SIZE {
        return Err(VoltronError::MessageTooLarge(len));
    }

    let mut buffer = vec![0u8; len];
    reader.read_exact(&mut buffer).await?;

    let resp: JsonRpcResponse = serde_json::from_slice(&buffer)?;

    if resp.jsonrpc != RPC_VERSION {
        return Err(VoltronError::InvalidJsonRpc(format!(
            "Invalid JSON-RPC version: expected '{}', got '{}'",
            RPC_VERSION, resp.jsonrpc
        )));
    }

    if let Some(ref id) = resp.id {
        if !id.is_string() && !id.is_number() && !id.is_null() {
            return Err(VoltronError::InvalidJsonRpc(
                "Response id must be string, number, or null".to_string(),
            ));
        }
    }

    match (&resp.result, &resp.error) {
        (Some(_), Some(_)) => {
            return Err(VoltronError::InvalidJsonRpc(
                "Response cannot have both result and error".to_string(),
            ));
        }
        (None, None) => {
            return Err(VoltronError::InvalidJsonRpc(
                "Response must have either result or error".to_string(),
            ));
        }
        _ => {}
    }

    if resp.error.is_some() || resp.result.is_some() {
        if resp.id.is_none() {
            return Err(VoltronError::InvalidJsonRpc(
                "Response to request must include id field".to_string(),
            ));
        }
    }

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dispatchs_parameters_are_all_taken_or_refused() {
        let taken = |v: serde_json::Value| technique_params(Some(&v));
        let all = taken(serde_json::json!({"target_host": "10.0.0.5", "target_port": 3390, "force": true})).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!((all["target_host"].as_str(), all["target_port"].as_str(), all["force"].as_str()), ("10.0.0.5", "3390", "true"));
        assert!(technique_params(None).unwrap().is_empty() && taken(serde_json::Value::Null).unwrap().is_empty());
        for (given, why) in [
            (serde_json::json!({"target_host": "10.0.0.5", "a": [1]}), "parameter \"a\" must be text"),
            (serde_json::json!({"a": {"b": "c"}}), "parameter \"a\" must be text"),
            (serde_json::json!({"target_host": null}), "parameter \"target_host\" is null"),
            (serde_json::json!(["target_host"]), "must be a JSON object"),
            (serde_json::json!("target_host=10.0.0.5"), "must be a JSON object"),
        ] {
            let e = taken(given).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }

    #[tokio::test]
    async fn test_json_rpc_request_framing() {
        let params = serde_json::json!({
            "hostname": "test-host",
            "version": "1.8.4"
        });
        let req = JsonRpcRequest::new(METHOD_REGISTER, Some(params), 1);

        let mut buffer = Vec::new();
        write_request(&mut buffer, &req).await.unwrap();

        let mut cursor = std::io::Cursor::new(buffer);
        let decoded = read_request(&mut cursor).await.unwrap();

        assert_eq!(decoded.jsonrpc, "2.0");
        assert_eq!(decoded.method, METHOD_REGISTER);
        assert_eq!(decoded.id, Some(serde_json::Value::Number(1.into())));
    }

    #[tokio::test]
    async fn test_json_rpc_request_without_params() {
        let req = JsonRpcRequest::new(METHOD_HEARTBEAT, None, 2);

        let mut buffer = Vec::new();
        write_request(&mut buffer, &req).await.unwrap();

        let mut cursor = std::io::Cursor::new(buffer);
        let decoded = read_request(&mut cursor).await.unwrap();

        assert_eq!(decoded.jsonrpc, "2.0");
        assert_eq!(decoded.method, METHOD_HEARTBEAT);
        assert!(decoded.params.is_none());
    }

    #[tokio::test]
    async fn test_invalid_json_rpc_version_request() {
        let bad_json = r#"{"jsonrpc":"1.0","method":"test","id":1}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_request(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_invalid_json_rpc_version_response() {
        let bad_json = r#"{"jsonrpc":"1.0","result":true,"id":1}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_response(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_response_with_both_result_and_error() {
        let bad_json =
            r#"{"jsonrpc":"2.0","result":true,"error":{"code":-32600,"message":"err"},"id":1}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_response(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_response_with_neither_result_nor_error() {
        let bad_json = r#"{"jsonrpc":"2.0","id":1}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_response(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_message_too_large() {
        let huge_len = (2 * 1024 * 1024u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&huge_len);

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_request(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::MessageTooLarge(_)
        ));
    }

    #[tokio::test]
    async fn test_invalid_request_id_array() {
        let bad_json = r#"{"jsonrpc":"2.0","method":"test","id":[1,2,3]}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_request(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_invalid_request_id_object() {
        let bad_json = r#"{"jsonrpc":"2.0","method":"test","id":{"foo":"bar"}}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_request(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_invalid_response_id_array() {
        let bad_json = r#"{"jsonrpc":"2.0","result":true,"id":[1,2,3]}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_response(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_invalid_params_string() {
        let bad_json = r#"{"jsonrpc":"2.0","method":"test","params":"invalid","id":1}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_request(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_invalid_params_number() {
        let bad_json = r#"{"jsonrpc":"2.0","method":"test","params":42,"id":1}"#;
        let len = (bad_json.len() as u32).to_be_bytes();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&len);
        buffer.extend_from_slice(bad_json.as_bytes());

        let mut cursor = std::io::Cursor::new(buffer);
        let result = read_request(&mut cursor).await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            VoltronError::InvalidJsonRpc(_)
        ));
    }

    #[tokio::test]
    async fn test_json_rpc_response_framing() {
        let result = serde_json::json!({"success": true});
        let resp = JsonRpcResponse::success(result, Some(serde_json::Value::Number(1.into())));

        let mut buffer = Vec::new();
        write_response(&mut buffer, &resp).await.unwrap();

        let mut cursor = std::io::Cursor::new(buffer);
        let decoded = read_response(&mut cursor).await.unwrap();

        assert_eq!(decoded.jsonrpc, "2.0");
        assert!(decoded.result.is_some());
        assert!(decoded.error.is_none());
    }

    #[test]
    fn test_json_rpc_error() {
        let resp = JsonRpcResponse::error(
            -32600,
            "Invalid Request".to_string(),
            Some(serde_json::Value::Number(1.into())),
        );

        assert_eq!(resp.jsonrpc, "2.0");
        assert!(resp.result.is_none());
        assert!(resp.error.is_some());
        assert_eq!(resp.error.unwrap().code, -32600);
    }
}
