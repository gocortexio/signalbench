// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The ATT&CK for ICS techniques over S7comm (s7.signalbench.sigre.xyz:102,
//! the sinkhole's SIMATIC S7-300 CPU 315-2 PN/DP).  One technique per op;
//! every exchange is in todo/ics-s7/design.md with the reference of each
//! frame.  The state-changing ones put back what they changed, in the same
//! connection, where a real attacker would not.

use super::s7::{
    benign_db, block_type_name, error_text, event_name, field_text, file, item_code, language, parse_block_header,
    parse_diag, show, Item, Szl, Value, WriteData, AREA_C, AREA_I, AREA_M, AREA_Q, AREA_T, BLOCK_DB, BLOCK_FB,
    BLOCK_FC, BLOCK_OB, BLOCK_SDB, BYTE, COUNTER, DWORD, INT, NO_SUCH_BLOCK, REAL, S7, SUB_DB, SUB_OB, TIMER, WORD,
};
use super::wire::{cleanup, guarded, run, verdict, Outcome, Params, Probe, Spec, Transcript, Wire};
use crate::config::TechniqueConfig;
use crate::safety::ics_target::{IcsService, IcsTarget, Leg};
use crate::techniques::{AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, Technique};
use async_trait::async_trait;
use sha2::{Digest, Sha256};

/// What an S7 technique does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S7Op {
    Identify,
    Mode,
    PointsAndTags,
    Monitor,
    IoImage,
    Upload,
    ModifyParameter,
    UnauthorizedMessage,
    ChangeMode,
    Restart,
    Download,
}

/// One ATT&CK for ICS technique over S7comm.
#[derive(Debug, Clone, Copy)]
pub struct S7Probe {
    pub op: S7Op,
}

/// The marker Modify Parameter writes: "SBIC" (SignalBench ICS).
pub const MARKER: [u8; 4] = *b"SBIC";
/// The DB Program Download downloads (and deletes again).
pub const DOWNLOAD_DB: u16 = 99;
/// The blocks Point & Tag Identification reads the block information of, at most.
const MAX_DESCRIBED: usize = 16;

const SESSION: &str = "send a COTP Connection Request (calling TSAP 0x0100, called 0x0102: a PG to rack 0 slot \
                       2) and Setup Communication (PDU 480), as Snap7 sends them, then";

const DETECT_S7: &str = "S7comm on TCP 102 (ISO-on-TCP, RFC 1006) from a host that is not an engineering station \
                         or HMI. OT network sensors (Claroty, Nozomi Networks, Dragos, Cortex XDR/XSIAM with OT \
                         data) and Zeek with CISA's ICSNPP-S7comm package decode TPKT/COTP/S7comm: the COTP \
                         Connection Request's TSAPs, Setup Communication, and each job and userdata function. Stock \
                         Zeek has no S7comm analyser and Suricata no S7comm parser: there S7 is matched on its bytes \
                         (TCP 102, 0x32 after the COTP header, the job's function byte).";

fn spec_of(op: S7Op) -> Spec {
    let (id, name, category, description, detection, log, plan, polling, saves) = match op {
        S7Op::Identify => (
            "T0888-S7",
            "Remote System Information Discovery (S7comm)",
            "discovery",
            "Reads a Siemens S7 PLC's identity as Snap7's Cli_GetOrderCode and Cli_GetCpuInfo do: COTP Connection \
             Request, Setup Communication, then Read SZL 0x0011 (module identification: order number, hardware, \
             firmware, boot loader) and 0x001C (component identification: station, module name and type, serial \
             number, memory card, copyright; two fragments). Read-only. Target: the sinkhole, which \
             answers as an S7-300 (s7.signalbench.sigre.xyz:102), or a Voltron peer, never anything else.",
            "Read SZL 0x0011 and 0x001C (userdata group 4, subfunction 1) from an unexpected host: the PLCScan, \
             nmap s7-info and Snap7 identification sequence.",
            "/tmp/signalbench_t0888_s7.log",
            "read SZL 0x0011 (module identification) and 0x001C (component identification), following the \
             fragmented reply",
            None,
            None,
        ),
        S7Op::Mode => (
            "T0868-S7",
            "Detect Operating Mode (S7comm)",
            "collection",
            "Reads an S7 PLC's operating mode as Snap7's Cli_GetPlcStatus and Cli_GetProtection do: Read SZL 0x0424 \
             (the current mode -- RUN, STOP, STARTUP -- its event and the CPU clock) and SZL 0x0232 index 4 (the \
             protection level, whether a password is configured, the mode selector). Read-only.",
            "Read SZL 0x0424 and 0x0232 (userdata group 4, subfunction 1) from an unexpected host.",
            "/tmp/signalbench_t0868_s7.log",
            "read SZL 0x0424 (the operating mode) and 0x0232 index 4 (protection and mode selector)",
            None,
            None,
        ),
        S7Op::PointsAndTags => (
            "T0861-S7",
            "Point & Tag Identification (S7comm)",
            "collection",
            "Enumerates an S7 PLC's program as an engineering tool browses it: List Blocks (the count of each \
             type), the list of each type it has (OB, FB, FC, DB, SDB), and Block Information (header and footer: \
             language, load and MC7 length, timestamps, author) for up to 16 of its OBs, FBs, FCs and DBs -- a \
             DB's MC7 length is the data its tags address. Read-only.",
            "Userdata group 3 (block functions: list blocks, list of type, block info) from a host that is not an \
             engineering station.",
            "/tmp/signalbench_t0861_s7.log",
            "list the blocks (the count of each type, the blocks of each type) and read the block information of \
             up to 16 OBs, FBs, FCs and DBs",
            None,
            None,
        ),
        S7Op::Monitor => (
            "T0801-S7",
            "Monitor Process State (S7comm)",
            "collection",
            "Polls an S7 PLC's process values on a schedule, as an HMI or SCADA driver would (over a PG \
             connection, called TSAP 0x0102, as every S7 technique here connects -- not an HMI's OP connection): \
             one Read Var of ten items -- DB1.DBW0, DB1.DBD4, DB1.DBD8 (REAL), DB1.DBD12, DB1.DBD16, DB1.DBD20, MB100, MW102, timer T0 and counter C0 -- polls \
             times (default 5), interval_ms apart (default 1000). Read-only.",
            "Repeated S7 Read Var (job 0x04) of DB, M, T and C items at a fixed interval from a host that is not an \
             HMI or historian.",
            "/tmp/signalbench_t0801_s7.log",
            "poll one Read Var of DB1.DBW0, DB1.DBD4, DB1.DBD8, DB1.DBD12, DB1.DBD16, DB1.DBD20, MB100, MW102, T0 \
             and C0, as many times as the polls parameter says (default 5), interval_ms apart (default 1000)",
            Some(10_000),
            None,
        ),
        S7Op::IoImage => (
            "T0877-S7",
            "I/O Image (S7comm)",
            "collection",
            "Reads an S7 PLC's process images: Read Var of the process-image inputs IB0-IB15 (PII) and outputs \
             QB0-QB15 (PIQ), and reports which inputs and outputs are set. Read-only.",
            "S7 Read Var (job 0x04) of the I and Q areas (0x81, 0x82) from an unexpected host.",
            "/tmp/signalbench_t0877_s7.log",
            "Read Var the process-image inputs IB0-IB15 and outputs QB0-QB15",
            None,
            None,
        ),
        S7Op::Upload => (
            "T0845-S7",
            "Program Upload (S7comm)",
            "collection",
            "Uploads OB1 (the main program cycle block) from an S7 PLC as Snap7's Cli_Upload does: Start Upload \
             (0x1D, file _0800001A), Upload (0x1E) until the last part, End Upload (0x1F); saves the block's \
             load-memory image to block_file (default /tmp/signalbench_t0845_s7_ob1.mc7) and reports its length, \
             MC7 length, language, code timestamp and SHA-256. Changes nothing on the PLC (the guard labels \
             uploads as state changes: they leave the device as program data). Cleanup removes the log and the \
             saved block.",
            "S7 jobs 0x1D/0x1E/0x1F (upload) from a host that is not an engineering station; a block moving off the \
             PLC.",
            "/tmp/signalbench_t0845_s7.log",
            "upload OB1 (Start Upload _0800001A, every Upload part, End Upload) and save the block",
            None,
            Some("/tmp/signalbench_t0845_s7_ob1.mc7"),
        ),
        S7Op::ModifyParameter => (
            "T0836-S7",
            "Modify Parameter (S7comm)",
            "impair_process_control",
            "Changes an S7 PLC's parameter and puts it back: reads DB1.DBD48 (a set point), Write Var of the \
             obviously-SignalBench value 0x53424943 ('SBIC'), reads it back, writes the original value back and \
             reads that back -- all in one connection (a real attacker would not restore it). A restore that \
             fails is reported [PARTIAL].",
            "S7 Write Var (job 0x05) to a DB from a host that is not an engineering station or HMI; the same item \
             written twice in seconds.",
            "/tmp/signalbench_t0836_s7.log",
            "read DB1.DBD48, Write Var 0x53424943 ('SBIC') to it, read it back, write the original back and read \
             that back",
            None,
            None,
        ),
        S7Op::UnauthorizedMessage => (
            "T1692.001-S7",
            "Unauthorized Message: Command Message (S7comm)",
            "impair_process_control",
            "ATT&CK for ICS T1692.001 (which replaced T0855 Unauthorized Command Message): commands an S7 PLC's \
             outputs directly -- reads QB0-QB3, one Write Var of Q1.0 := 1 (BIT) and QB2 := 0x53 ('S'), reads them \
             back, writes the original values back and reads them back, in one connection. A restore that fails is \
             reported [PARTIAL].",
            "S7 Write Var (job 0x05) to the output area Q (0x82) from a host that is not an HMI or engineering \
             station: outputs forced over the network.",
            "/tmp/signalbench_t1692_001_s7.log",
            "read QB0-QB3, Write Var Q1.0 := 1 and QB2 := 0x53, read them back, write the originals back and read \
             them back",
            None,
            None,
        ),
        S7Op::ChangeMode => (
            "T0858-S7",
            "Change Operating Mode (S7comm)",
            "execution",
            "Stops an S7 PLC and starts it again: SZL 0x0424 (RUN), PLC STOP (job 0x29, P_PROGRAM), SZL 0x0424 \
             (STOP), PI P_PROGRAM warm restart (TIA Portal's 'start CPU'), SZL 0x0424 (RUN again). Nothing is \
             changed unless the CPU is in RUN at the start; a CPU left in STOP is reported [PARTIAL].",
            "S7 PLC STOP (job 0x29) and PI service P_PROGRAM (job 0x28) from any host: a PLC's run state changed over \
             the network; the CPU logs 0x4304, 0x4301, 0x1381 and 0x4302 in its diagnostic buffer.",
            "/tmp/signalbench_t0858_s7.log",
            "read the mode (SZL 0x0424), PLC STOP, read the mode, PI P_PROGRAM warm restart, read the mode",
            None,
            None,
        ),
        S7Op::Restart => (
            "T0816-S7",
            "Device Restart/Shutdown (S7comm)",
            "inhibit_response_function",
            "Restarts an S7 PLC as Snap7's Cli_PlcStop and Cli_PlcColdStart do: SZL 0x0424 (RUN), PLC STOP, SZL \
             0x0424 (STOP), PI P_PROGRAM \"C \" (the cold restart), SZL 0x0424 (RUN), then the diagnostic buffer \
             (SZL 0x00A0) the restart was logged in. Nothing is changed unless the CPU is in RUN at the start; a \
             CPU left in STOP is reported [PARTIAL].",
            "S7 PLC STOP (job 0x29) then PI P_PROGRAM with the argument \"C \" (job 0x28) from any host, and a read of \
             the diagnostic buffer: a restart and its traces read back.",
            "/tmp/signalbench_t0816_s7.log",
            "read the mode, PLC STOP, read the mode, PI P_PROGRAM \"C \" (cold restart), read the mode and the \
             diagnostic buffer (SZL 0x00A0)",
            None,
            None,
        ),
        S7Op::Download => (
            "T0843.003-S7",
            "Program Download: Program Append (S7comm)",
            "lateral_movement",
            "ATT&CK for ICS T0843.003 Program Append: adds a small benign data block to an S7 PLC's program while \
             it runs (no STOP, nothing else replaced), in TIA Portal's exchange, and deletes it again. Nothing is \
             downloaded if the CPU already has a DB99 (block information first). Request download of DB99 \
             (passive), the CPU's own job 0x1B answered with the 104-byte block (header, 32 data bytes \
             'SIGNALBENCH T0843 BENIGN DB 99', footer: author SBENCH, name T0843), its job 0x1C acknowledged, PI \
             _INSE (insert), block information of DB99 and the user-program checksums (SZL 0x0232 index 4) before \
             and after; then PI _DELE removes DB99 and block information shows it gone. A delete that fails, or \
             checksums not back where they were, is reported [PARTIAL].",
            "S7 request download (job 0x1A), the CPU-initiated 0x1B/0x1C jobs and PI _INSE/_DELE from a host that \
             is not an engineering station; the program's checksums in SZL 0x0232 change.",
            "/tmp/signalbench_t0843_003_s7.log",
            "read DB99's block information (nothing more if the CPU has one), download DB99 (request download, \
             answer the CPU's jobs 0x1B and 0x1C), PI _INSE, read its block information, then PI _DELE it and read \
             again",
            None,
            None,
        ),
    };
    Spec {
        id,
        name,
        category,
        legs: &[Leg { service: IcsService::S7comm, connections: 1 }],
        matrix: Matrix::Ics,
        description,
        detection: format!("{detection} {DETECT_S7}"),
        log,
        plan: format!("{SESSION} {plan}"),
        polling,
        saves,
    }
}

#[async_trait]
impl AttackTechnique for S7Probe {
    fn info(&self) -> Technique {
        spec_of(self.op).info()
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(run(self, config, dry_run, guarded))
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(cleanup(artifacts))
    }
}

#[async_trait]
impl Probe for S7Probe {
    fn spec(&self) -> Spec {
        spec_of(self.op)
    }

    async fn exchange<W: Wire>(&self, wire: &mut W, p: &Params, t: &mut Transcript) -> Result<Outcome, String> {
        let mut s7 = S7::open(wire, t, p.step).await?;
        match self.op {
            S7Op::Identify => identify(&mut s7).await,
            S7Op::Mode => mode(&mut s7).await,
            S7Op::PointsAndTags => points_and_tags(&mut s7).await,
            S7Op::Monitor => monitor(&mut s7, p).await,
            S7Op::IoImage => io_image(&mut s7).await,
            S7Op::Upload => upload(&mut s7).await,
            S7Op::ModifyParameter => modify_parameter(&mut s7).await,
            S7Op::UnauthorizedMessage => unauthorized_message(&mut s7).await,
            S7Op::ChangeMode => change_mode(&mut s7, false).await,
            S7Op::Restart => change_mode(&mut s7, true).await,
            S7Op::Download => download(&mut s7).await,
        }
    }
}

/// Field `at..end` of SZL `szl`'s record `index`, as text.
fn record_text(szl: &Szl, index: u16, at: usize, end: usize) -> String {
    szl.record(index)
        .and_then(|r| r.get(at..end))
        .map(field_text)
        .unwrap_or_else(|| "-".into())
}

/// A version in SZL 0x0011's Ausbg/Ausbe words: "V3.2.7", "A32.9.9".
fn version(szl: &Szl, index: u16) -> String {
    let r = match szl.record(index) {
        Some(r) => r,
        None => return "-".into(),
    };
    match (r.get(24), r.get(25), r.get(26), r.get(27)) {
        (Some(&a), Some(b), Some(c), Some(d)) if a.is_ascii_alphabetic() => {
            format!("{}{b}.{c}.{d}", char::from(a))
        }
        (Some(&a), Some(&b), _, _) => u16::from_be_bytes([a, b]).to_string(),
        _ => "-".into(),
    }
}

async fn identify<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let ident = s7.szl(0x0011, 0x0000).await?;
    let comp = s7.szl(0x001C, 0x0000).await?;
    let order = record_text(&ident, 0x0001, 2, 22);
    let summary = format!(
        "a {order} ({}), firmware {}, hardware {}, boot loader {}; station '{}', module '{}', serial '{}', memory \
         card '{}', '{}'; PDU {} -- SZL 0x0011 ({} records) and 0x001C ({} records) read",
        record_text(&comp, 0x0007, 2, 34),
        version(&ident, 0x0007),
        version(&ident, 0x0006),
        version(&ident, 0x0081),
        record_text(&comp, 0x0001, 2, 26),
        record_text(&comp, 0x0002, 2, 26),
        record_text(&comp, 0x0005, 2, 26),
        record_text(&comp, 0x0008, 2, 34),
        record_text(&comp, 0x0004, 2, 28),
        s7.pdu,
        ident.records.len(),
        comp.records.len()
    );
    if order == "-" {
        return Err(format!("SZL 0x0011 named no order number: {summary}"));
    }
    let mut outcome = Outcome::done(summary);
    outcome.identity = Some(format!(
        "{order} {} firmware {} serial {}",
        record_text(&comp, 0x0007, 2, 34),
        version(&ident, 0x0007),
        record_text(&comp, 0x0005, 2, 26)
    ));
    Ok(outcome)
}

/// SZL 0x0232 index 4 as text: the protection level, the password, the selector.
fn protection(szl: &Szl) -> String {
    let r = match szl.record(4) {
        Some(r) => r,
        None => return "protection: no index-4 record".into(),
    };
    let word = |at: usize| super::s7::be16(r, at).unwrap_or(0xFFFF);
    let selector = match word(8) {
        1 => "RUN",
        2 => "RUN-P",
        3 => "STOP",
        4 => "MRES",
        _ => "undefined",
    };
    format!(
        "protection level {} ({}), mode selector {selector}",
        word(6),
        if word(4) == 0 { "no password configured" } else { "a password is configured" }
    )
}

async fn mode<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let m = s7.mode().await?;
    let prot = match s7.szl(0x0232, 0x0004).await {
        Ok(szl) => protection(&szl),
        Err(e) => format!("protection not read: {e}"),
    };
    Ok(Outcome::done(format!(
        "the CPU is in {}, its clock {}; {prot}",
        m.describe(),
        m.clock.as_deref().unwrap_or("-")
    )))
}

async fn points_and_tags<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let counts = s7.block_counts().await?;
    let count_text: Vec<String> = counts
        .iter()
        .map(|(t, n)| format!("{} {n}", block_type_name(*t)))
        .collect();
    let mut listed = Vec::new();
    let mut described = Vec::new();
    for t in [BLOCK_OB, BLOCK_FB, BLOCK_FC, BLOCK_DB, BLOCK_SDB] {
        if !counts.iter().any(|(c, n)| *c == t && *n > 0) {
            continue;
        }
        let list = s7.block_list(t).await?;
        let numbers: Vec<String> = list.iter().map(|(n, _, _)| n.to_string()).collect();
        listed.push(format!("{} {}", block_type_name(t), numbers.join(" ")));
        if t != BLOCK_SDB {
            described.extend(list.iter().map(|(n, _, _)| (t, *n)));
        }
    }
    let mut infos = Vec::new();
    let total = described.len();
    for (t, n) in described.into_iter().take(MAX_DESCRIBED) {
        let name = format!("{}{n}", block_type_name(t));
        infos.push(match s7.block_info(t, n).await? {
            Ok(info) => {
                let h = &info.header;
                let what = if t == BLOCK_DB {
                    format!("{} data bytes", h.mc7)
                } else {
                    format!("MC7 {}", h.mc7)
                };
                format!(
                    "{name}: {}, {} bytes, {what}, code {}{}",
                    language(h.language),
                    h.load,
                    h.code_time.as_deref().unwrap_or("-"),
                    if info.author.is_empty() { String::new() } else { format!(", author {}", info.author) }
                )
            }
            Err(e) => format!("{name}: {}", error_text(e)),
        });
    }
    let shown = if total > MAX_DESCRIBED {
        format!(" (block information of the first {MAX_DESCRIBED} of {total})")
    } else {
        String::new()
    };
    Ok(Outcome::done(format!(
        "blocks {}; listed {}; {}{shown}",
        count_text.join(", "),
        listed.join("; "),
        infos.join("; ")
    )))
}

/// The items Monitor Process State polls.
pub const MONITORED: [Item; 10] = [
    Item::db(1, WORD, 0),
    Item::db(1, DWORD, 4),
    Item::db(1, REAL, 8),
    Item::db(1, DWORD, 12),
    Item::db(1, DWORD, 16),
    Item::db(1, DWORD, 20),
    Item::new(AREA_M, BYTE, 100),
    Item::new(AREA_M, INT, 102),
    Item::new(AREA_T, TIMER, 0),
    Item::new(AREA_C, COUNTER, 0),
];

async fn monitor<W: Wire>(s7: &mut S7<'_, W>, p: &Params) -> Result<Outcome, String> {
    let mut first: Vec<String> = Vec::new();
    let mut last: Vec<String> = Vec::new();
    let mut moved = vec![false; MONITORED.len()];
    for k in 0..p.polls {
        if k > 0 {
            IcsTarget::pause(p.interval).await;
            if IcsTarget::stopping() {
                return Err(format!("the run was stopped after {k} of {} polls", p.polls));
            }
        }
        let values = s7.read(&MONITORED).await?;
        let shown: Vec<String> = MONITORED.iter().zip(&values).map(|(i, v)| show(i, v)).collect();
        let named: Vec<String> = MONITORED
            .iter()
            .zip(&shown)
            .map(|(i, v)| format!("{} {v}", i.label()))
            .collect();
        s7.t.note(format!("poll {}: {}", k + 1, named.join(", ")));
        if first.is_empty() {
            first = shown.clone();
        }
        for (m, (a, b)) in moved.iter_mut().zip(last.iter().zip(&shown)) {
            *m |= a != b;
        }
        last = shown;
    }
    let changes: Vec<String> = MONITORED
        .iter()
        .zip(first.iter().zip(&last))
        .map(|(i, (a, b))| if a == b { format!("{} {a}", i.label()) } else { format!("{} {a} -> {b}", i.label()) })
        .collect();
    Ok(Outcome::done(format!(
        "{} poll(s) of {} values {} ms apart: {}; {} of {} changed",
        p.polls,
        MONITORED.len(),
        p.interval.as_millis(),
        changes.join(", "),
        moved.iter().filter(|m| **m).count(),
        MONITORED.len()
    )))
}

/// The set bits of a process image from byte 0: "I0.0, I0.1".
fn image_bits(prefix: &str, bytes: &[u8]) -> String {
    let set: Vec<String> = bytes
        .iter()
        .enumerate()
        .flat_map(|(n, b)| (0..8).filter(move |bit| b >> bit & 1 == 1).map(move |bit| format!("{prefix}{n}.{bit}")))
        .collect();
    if set.is_empty() {
        "none".into()
    } else {
        set.join(", ")
    }
}

async fn io_image<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let items = [Item::bytes(AREA_I, 0, 16), Item::bytes(AREA_Q, 0, 16)];
    let v = s7.read(&items).await?;
    let part = |k: usize, prefix: &str, what: &str| -> String {
        match v.get(k) {
            Some(value) if value.ok() => format!(
                "{what} {} = {} (set: {})",
                items[k].label(),
                hex::encode(&value.bytes),
                image_bits(prefix, &value.bytes)
            ),
            Some(value) => format!("{what} {}: {}", items[k].label(), show(&items[k], value)),
            None => format!("{what}: not answered"),
        }
    };
    Ok(Outcome::done(format!(
        "{}; {}",
        part(0, "I", "inputs (PII)"),
        part(1, "Q", "outputs (PIQ)")
    )))
}

async fn upload<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let image = s7.upload(&file(SUB_OB, 1, b'A')).await?;
    let sha = hex::encode(Sha256::digest(&image));
    let detail = match parse_block_header(&image) {
        Ok(h) => format!(
            "{} {}, MC7 {}, code {}{}",
            language(h.language),
            if h.sub_type == SUB_OB { format!("OB{}", h.number) } else { format!("block type {:#04x}", h.sub_type) },
            h.mc7,
            h.code_time.as_deref().unwrap_or("-"),
            if h.load as usize == image.len() { String::new() } else { format!(", its header says {} bytes", h.load) }
        ),
        Err(e) => e,
    };
    let mut outcome = Outcome::done(format!("OB1 uploaded: {} bytes ({detail}), SHA-256 {sha}", image.len()));
    outcome.saved = Some(image);
    Ok(outcome)
}

/// One item read, its value or why not.
async fn read_one<W: Wire>(s7: &mut S7<'_, W>, item: Item) -> Result<Value, String> {
    let mut v = s7.read(&[item]).await?;
    v.pop().ok_or_else(|| "Read Var gave no item".to_string())
}

async fn modify_parameter<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let item = Item::db(1, DWORD, 48);
    let label = item.label();
    let before = read_one(s7, item).await?;
    if !before.ok() {
        return Ok(Outcome::done(format!("{label} cannot be read ({}): nothing written", show(&item, &before))));
    }
    let original = before.bytes.clone();
    let lost = match s7.write(&[(item, WriteData::bytes(&MARKER))]).await {
        Ok(codes) if codes.first() == Some(&0xFF) => None,
        Ok(codes) => {
            let rc = codes.first().copied().unwrap_or(0);
            return Ok(Outcome::done(format!(
                "{label} was {}; the CPU refused the write of 0x53424943: item {rc:#04x} ({}), nothing changed",
                show(&item, &before),
                item_code(rc)
            )));
        }
        Err(e) => Some(e),
    };
    // Changed, or perhaps changed (its answer lost): from here on, whatever
    // happens, it is put back or said not to be.
    let marked = read_one(s7, item).await;
    let restore = s7.write(&[(item, WriteData::bytes(&original))]).await;
    let after = read_one(s7, item).await;
    let shown = |r: &Result<Value, String>| match r {
        Ok(v) => format!("{:#010x}", super::s7::be32(&v.bytes, 0).unwrap_or(0)),
        Err(e) => format!("not read ({e})"),
    };
    let back = matches!(&restore, Ok(c) if c.first() == Some(&0xFF)) && matches!(&after, Ok(v) if v.bytes == original);
    let (tail, partial) = verdict(back, lost.is_some(), &label);
    let wrote = match &lost {
        None => "wrote 0x53424943 ('SBIC')".to_string(),
        Some(e) => format!("sent Write Var 0x53424943 ('SBIC'), its answer lost ({e})"),
    };
    let summary = format!(
        "{label} (DWORD) {:#010x}: {wrote}, read back {}; wrote {:#010x} back ({}), read back {}{tail}",
        super::s7::be32(&original, 0).unwrap_or(0),
        shown(&marked),
        super::s7::be32(&original, 0).unwrap_or(0),
        match &restore {
            Ok(c) => item_code(c.first().copied().unwrap_or(0)).to_string(),
            Err(e) => e.clone(),
        },
        shown(&after),
    );
    Ok(Outcome {
        summary,
        partial,
        saved: None,
        identity: None,
    })
}

async fn unauthorized_message<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let outputs = Item::bytes(AREA_Q, 0, 4);
    let bit = Item::bit(AREA_Q, 1, 0);
    let byte = Item::new(AREA_Q, BYTE, 2);
    let before = read_one(s7, outputs).await?;
    if !before.ok() || before.bytes.len() < 4 {
        return Ok(Outcome::done(format!("QB0-QB3 cannot be read ({}): nothing written", show(&outputs, &before))));
    }
    let (old_bit, old_byte) = (before.bytes[1] & 1 == 1, before.bytes[2]);
    let text = |c: &[u8]| -> String {
        let t: Vec<String> = c.iter().map(|rc| item_code(*rc).to_string()).collect();
        t.join("/")
    };
    let sent = s7
        .write(&[(bit, WriteData::bit(true)), (byte, WriteData::bytes(&[0x53]))])
        .await;
    let (codes, lost) = match sent {
        Ok(codes) if !codes.contains(&0xFF) => {
            return Ok(Outcome::done(format!(
                "outputs QB0-QB3 {}; the CPU refused Q1.0 := 1 and QB2 := 0x53 ({}): nothing changed",
                hex::encode(&before.bytes),
                text(&codes)
            )));
        }
        Ok(codes) => (text(&codes), None),
        Err(e) => (format!("its answer lost: {e}"), Some(e)),
    };
    // Commanded, or perhaps (its answer lost): from here on, whatever
    // happens, the outputs are put back or said not to be.
    let commanded = read_one(s7, outputs).await;
    let restore = s7
        .write(&[(bit, WriteData::bit(old_bit)), (byte, WriteData::bytes(&[old_byte]))])
        .await;
    let after = read_one(s7, outputs).await;
    let shown = |r: &Result<Value, String>| match r {
        Ok(v) => hex::encode(&v.bytes),
        Err(e) => format!("not read ({e})"),
    };
    let back = matches!(&restore, Ok(c) if c.iter().all(|rc| *rc == 0xFF))
        && matches!(&after, Ok(v) if v.bytes == before.bytes);
    let (tail, partial) = verdict(back, lost.is_some(), "the outputs");
    let summary = format!(
        "outputs QB0-QB3 {}: commanded Q1.0 := 1 and QB2 := 0x53 ('S') ({codes}), read back {}; put back Q1.0 := {} \
         and QB2 := {old_byte:#04x} ({}), read back {}{tail}",
        hex::encode(&before.bytes),
        shown(&commanded),
        u8::from(old_bit),
        match &restore {
            Ok(c) => text(c),
            Err(e) => e.clone(),
        },
        shown(&after),
    );
    Ok(Outcome {
        summary,
        partial,
        saved: None,
        identity: None,
    })
}

/// STOP, then a restart (warm for T0858, "C " for T0816), the mode read
/// between each; for T0816 the diagnostic buffer after.
async fn change_mode<W: Wire>(s7: &mut S7<'_, W>, cold: bool) -> Result<Outcome, String> {
    let start = s7.mode().await?;
    if start.name() != "RUN" {
        return Ok(Outcome::done(format!(
            "the CPU is in {}, not RUN: nothing was changed",
            start.describe()
        )));
    }
    // Only the CPU's error code is a refusal: an answer lost, or one that
    // neither acknowledges nor refuses the STOP, may leave it stopped.
    let (stop_text, lost) = match s7.stop().await {
        Ok(Ok(())) => ("PLC STOP".to_string(), None),
        Ok(Err(code)) => {
            return Ok(Outcome::done(format!(
                "the CPU is in {}; PLC STOP refused: {} -- nothing changed",
                start.describe(),
                error_text(code)
            )));
        }
        Err(e) => (format!("PLC STOP (its answer lost: {e})"), Some(e)),
    };
    // Stopped, or perhaps (its answer lost): from here on the CPU is started
    // again, or said not to be.
    let stopped = match s7.mode().await {
        Ok(m) => m.describe(),
        Err(e) => format!("a mode not read ({e})"),
    };
    let restart = s7.restart(cold).await;
    let again = s7.mode().await;
    // With STOP's answer lost the CPU may never have stopped: a restart it
    // refuses then (already in RUN) is no failure, if it reads RUN.
    let back = matches!(&again, Ok(m) if m.name() == "RUN")
        && (matches!(&restart, Ok(Ok(()))) || lost.is_some());
    let how = if cold { "PI P_PROGRAM \"C \" (cold restart)" } else { "PI P_PROGRAM (warm restart)" };
    let restart_text = match &restart {
        Ok(Ok(())) => "acknowledged".to_string(),
        Ok(Err(code)) => format!("refused: {}", error_text(*code)),
        Err(e) => e.clone(),
    };
    let again_text = match &again {
        Ok(m) => m.describe(),
        Err(e) => format!("a mode not read ({e})"),
    };
    let mut summary = format!(
        "{} -> {stop_text} -> {stopped} -> {how} {restart_text} -> {again_text}",
        start.describe()
    );
    if cold && back {
        match s7.szl(0x00A0, 0x0000).await {
            Ok(diag) => {
                let entries: Vec<String> = diag
                    .records
                    .iter()
                    .take(5)
                    .filter_map(|r| parse_diag(r))
                    .map(|(e, at)| format!("{e:#06x} {} at {}", event_name(e), at.as_deref().unwrap_or("-")))
                    .collect();
                summary.push_str(&format!("; the diagnostic buffer, newest first: {}", entries.join(", ")));
            }
            Err(e) => summary.push_str(&format!("; the diagnostic buffer not read: {e}")),
        }
    }
    let partial = match (back, &lost) {
        (true, None) => false,
        (true, Some(_)) => {
            summary.push_str(" -- the CPU is in RUN, though PLC STOP's own answer was lost");
            true
        }
        (false, _) => {
            summary.push_str(" -- the CPU was NOT brought back to RUN");
            true
        }
    };
    Ok(Outcome {
        summary,
        partial,
        saved: None,
        identity: None,
    })
}

/// The user program's checksums (SZL 0x0232 index 4, bytes 20-23), as hex;
/// Err (as text) when they could not be read.
async fn checksums<W: Wire>(s7: &mut S7<'_, W>) -> Result<String, String> {
    match s7.szl(0x0232, 0x0004).await {
        Ok(szl) => szl
            .record(4)
            .and_then(|r| r.get(20..24))
            .map(hex::encode)
            .ok_or_else(|| "-".to_string()),
        Err(e) => Err(format!("not read ({e})")),
    }
}

fn sums(r: &Result<String, String>) -> &str {
    match r {
        Ok(s) | Err(s) => s,
    }
}

/// A PI _DELE's answer as text.
fn pi_text(r: &Result<Result<(), u16>, String>) -> String {
    match r {
        Ok(Ok(())) => "acknowledged".to_string(),
        Ok(Err(code)) => format!("refused: {}", error_text(*code)),
        Err(e) => e.clone(),
    }
}

async fn download<W: Wire>(s7: &mut S7<'_, W>) -> Result<Outcome, String> {
    let image = benign_db(DOWNLOAD_DB, chrono::Utc::now());
    let passive = file(SUB_DB, DOWNLOAD_DB, b'P');
    let active = file(SUB_DB, DOWNLOAD_DB, b'A');
    let name = format!("DB{DOWNLOAD_DB}");
    // A DB99 the program already has is never replaced (_INSE would) and so
    // never deleted (_DELE would): nothing is downloaded unless block
    // information says the CPU has none.
    match s7.block_info(BLOCK_DB, DOWNLOAD_DB).await? {
        Ok(i) => {
            return Ok(Outcome::done(format!(
                "the CPU already has a {name} ({} bytes, {} data bytes, author {}): nothing downloaded -- \
                 SignalBench never replaces a block the program has",
                i.header.load,
                i.header.mc7,
                if i.author.is_empty() { "-" } else { i.author.as_str() }
            )));
        }
        Err(NO_SUCH_BLOCK) => {}
        Err(code) => {
            return Ok(Outcome::done(format!(
                "block information of {name}: {}: whether the CPU has a {name} is not known, so nothing was \
                 downloaded",
                error_text(code)
            )));
        }
    }
    let first = format!("{name} not on the CPU (block information {})", error_text(NO_SUCH_BLOCK));
    let before = checksums(s7).await;
    let mut lost = match s7.download(&passive, &image, 32).await {
        Ok(Ok(())) => None,
        Ok(Err(code)) => {
            return Ok(Outcome::done(format!(
                "{first}; request download of {name} refused: {} -- nothing changed",
                error_text(code)
            )));
        }
        Err(e) => Some(format!("the download: {e}")),
    };
    // Downloaded (passive), or perhaps in part (broken off): from here on
    // DB99 is deleted again, or said not to be.  It was not on the CPU
    // before, so any DB99 there now is ours.
    let mut parts = vec![first];
    let inserted = if lost.is_none() {
        let inse = s7.pi_block(b"_INSE", &passive).await;
        parts.push(format!(
            "{name} ({} bytes: 32 data bytes 'SIGNALBENCH T0843 BENIGN DB {DOWNLOAD_DB}') downloaded -- request \
             download acknowledged, the CPU's job 0x1B answered, its job 0x1C acknowledged -- and PI _INSE {}",
            image.len(),
            pi_text(&inse)
        ));
        // Only the CPU's error code says the block was not inserted: an
        // answer lost, or one that neither acknowledges nor refuses the
        // _INSE, may leave it inserted, so the active block is deleted too.
        match inse {
            Ok(Ok(())) => Some(true),
            Ok(Err(_)) => Some(false),
            Err(e) => {
                lost = Some(format!("PI _INSE: {e}"));
                None
            }
        }
    } else {
        parts.push(format!(
            "{name} ({} bytes) download broken off ({})",
            image.len(),
            lost.as_deref().unwrap_or("-")
        ));
        Some(false)
    };
    if inserted == Some(true) {
        let info = match s7.block_info(BLOCK_DB, DOWNLOAD_DB).await {
            Ok(Ok(i)) => format!(
                "{name} {} bytes, {} data bytes, author {}, name {}",
                i.header.load, i.header.mc7, i.author, i.name
            ),
            Ok(Err(code)) => format!("{name}: {}", error_text(code)),
            Err(e) => format!("not read ({e})"),
        };
        let inserted_sums = checksums(s7).await;
        parts.push(format!(
            "block information then gave {info}; the user-program checksums {} -> {}",
            sums(&before),
            sums(&inserted_sums)
        ));
    }
    // Delete what may be there: the inserted block (when _INSE took it, or
    // its answer was lost), else -- or when there is none -- the passive copy.
    let mut deleted = false;
    let mut passive_left = inserted != Some(true);
    if inserted != Some(false) {
        let dele = s7.pi_block(b"_DELE", &active).await;
        deleted = matches!(dele, Ok(Ok(())));
        parts.push(format!("PI _DELE {}", pi_text(&dele)));
        passive_left = inserted.is_none() && !deleted;
    }
    if passive_left {
        let dele = s7.pi_block(b"_DELE", &passive).await;
        deleted |= matches!(dele, Ok(Ok(())) | Ok(Err(NO_SUCH_BLOCK)));
        parts.push(format!("PI _DELE of the passive copy {}", pi_text(&dele)));
    }
    let gone = s7.block_info(BLOCK_DB, DOWNLOAD_DB).await;
    let after = checksums(s7).await;
    let gone_text = match &gone {
        Ok(Err(code)) => error_text(*code),
        Ok(Ok(_)) => format!("still gives {name}"),
        Err(e) => e.clone(),
    };
    // The program's checksums back where they were (when both were read).
    let same = match (&before, &after) {
        (Ok(a), Ok(b)) => a == b,
        _ => true,
    };
    let removed = deleted && matches!(gone, Ok(Err(NO_SUCH_BLOCK)));
    let back = removed && same;
    if let Some(last) = parts.last_mut() {
        last.push_str(&format!(" (block information {gone_text}), checksums {}", sums(&after)));
    }
    let mut summary = parts.join("; ");
    if !same {
        summary.push_str(&format!(" -- the checksums are not back to {}", sums(&before)));
    }
    let partial = match (back, &lost) {
        (true, None) => false,
        (true, Some(_)) => {
            summary.push_str(&format!(" -- {name} deleted, though an answer was lost"));
            true
        }
        (false, _) => {
            if !removed {
                summary.push_str(" -- NOT deleted");
            }
            true
        }
    };
    Ok(Outcome {
        summary,
        partial,
        saved: None,
        identity: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::ics_target::{IcsRefusal, StateChange};
    use crate::techniques::ics::s7::{ack_data, dt, job, parse_pdu, parse_szl};
    use crate::techniques::ics::wire::script::Script;
    use crate::techniques::ics::wire::Kind;
    use crate::techniques::SimulationResult;
    use std::time::Duration;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    const OPS: [S7Op; 11] = [
        S7Op::Identify,
        S7Op::Mode,
        S7Op::PointsAndTags,
        S7Op::Monitor,
        S7Op::IoImage,
        S7Op::Upload,
        S7Op::ModifyParameter,
        S7Op::UnauthorizedMessage,
        S7Op::ChangeMode,
        S7Op::Restart,
        S7Op::Download,
    ];

    async fn never(_: IcsTarget, _: Duration) -> Result<Script, IcsRefusal> {
        panic!("a dry run connected")
    }

    fn temp_log(tag: &str) -> String {
        let n: u32 = rand::random();
        std::env::temp_dir()
            .join(format!("sb-ics-test-{tag}-{n:08x}.log"))
            .to_string_lossy()
            .into_owned()
    }

    fn config(log: &str) -> TechniqueConfig {
        let mut c = TechniqueConfig::default();
        c.parameters.insert("log_file".into(), log.into());
        c
    }

    /// The reference of the session's `n`th request, as it goes on the wire.
    fn nth(n: u16) -> u16 {
        n.swap_bytes()
    }

    /// The CPU's Connection Confirm and its answer to Setup Communication (ref 1).
    fn session() -> Vec<Vec<u8>> {
        vec![
            h("0300001611d00001000300c0010ac1020100c2020102"),
            ack_data(nth(1), &h("f000 0001 0001 00f0"), &[]),
        ]
    }

    /// An Ack_Data to reference `r` carrying the CPU's error `code`.
    fn ack_err(r: u16, param: &[u8], code: u16) -> Vec<u8> {
        let mut s = vec![0x32, 0x03, 0x00, 0x00];
        s.extend_from_slice(&r.to_be_bytes());
        s.extend_from_slice(&(param.len() as u16).to_be_bytes());
        s.extend_from_slice(&[0x00, 0x00]);
        s.extend_from_slice(&code.to_be_bytes());
        s.extend_from_slice(param);
        dt(&s)
    }

    /// A userdata answer to reference `r`: the payload, or an error and no data.
    fn ud(r: u16, group: u8, sub: u8, error: u16, payload: &[u8]) -> Vec<u8> {
        let mut param = vec![0x00, 0x01, 0x12, 0x08, 0x12, 0x80 | group, sub, 0x01, 0x00, 0x00];
        param.extend_from_slice(&error.to_be_bytes());
        let data = if error == 0 {
            let mut d = vec![0xFF, 0x09];
            d.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            d.extend_from_slice(payload);
            d
        } else {
            vec![0x0A, 0x00, 0x00, 0x00]
        };
        let mut s = vec![0x32, 0x07, 0x00, 0x00];
        s.extend_from_slice(&r.to_be_bytes());
        s.extend_from_slice(&(param.len() as u16).to_be_bytes());
        s.extend_from_slice(&(data.len() as u16).to_be_bytes());
        s.extend_from_slice(&param);
        s.extend_from_slice(&data);
        dt(&s)
    }

    /// SZL 0x0232 index 4 with the user-program checksums `awp`.
    fn protection(awp: &str) -> Vec<u8> {
        h(&format!("0232 0004 0028 0001 0004 0001 0001 0001 0002 0000 0000 5656 3c81 d24e {awp} 0200 0001 {}", "00".repeat(12)))
    }

    /// The word at byte 4 says whether a password is configured, as the
    /// sinkhole's CPU does and one that nobody can log in to must.
    #[test]
    fn the_protection_record_says_whether_a_password_is_configured() {
        let mut record = protection("7b19 a6f0");
        let said = |payload: &[u8]| super::protection(&parse_szl(payload).unwrap());
        assert_eq!(said(&record), "protection level 1 (a password is configured), mode selector RUN-P");
        record[13] = 0;
        assert_eq!(said(&record), "protection level 1 (no password configured), mode selector RUN-P");
    }

    #[test]
    fn every_technique_is_ics_with_its_own_id_log_and_target() {
        let mut ids = std::collections::HashSet::new();
        for op in OPS {
            let info = S7Probe { op }.info();
            assert!(ids.insert(info.id.clone()), "{}", info.id);
            assert!(info.id.ends_with("-S7") && info.name.ends_with("(S7comm)"), "{}", info.id);
            assert_eq!(info.matrix, crate::techniques::Matrix::Ics);
            // ICS tactics (src/techniques/mod.rs's registry test checks them against cli.rs).
            let tactics = ["discovery", "collection", "execution", "impair_process_control", "inhibit_response_function", "lateral_movement"];
            assert!(tactics.contains(&info.category.as_str()), "{}: {}", info.id, info.category);
            let target = info.parameters.iter().find(|p| p.name == "target_host").unwrap();
            assert_eq!(target.default.as_deref(), Some("s7.signalbench.sigre.xyz"));
            let log = info.parameters.iter().find(|p| p.name == "log_file").unwrap();
            assert!(log.default.as_deref().unwrap().starts_with("/tmp/signalbench_t"), "{}", info.id);
        }
    }

    #[tokio::test]
    async fn a_dry_run_sends_nothing_and_creates_nothing() {
        for op in OPS {
            let log = temp_log("dry");
            let r = run(&S7Probe { op }, &config(&log), true, never).await.unwrap();
            assert!(r.success && r.message.starts_with("DRY RUN: "), "{}", r.message);
            assert!(r.message.contains("s7.signalbench.sigre.xyz:102") && r.message.ends_with("nothing sent"), "{}", r.message);
            assert!(r.artifacts.is_empty() && !r.cleanup_required);
            assert!(!std::path::Path::new(&log).exists(), "a dry run created {log}");
        }
    }

    #[tokio::test]
    async fn only_the_guards_targets_and_bounded_parameters_are_taken() {
        let probe = S7Probe { op: S7Op::Identify };
        for (key, value, why) in [
            ("target_host", "10.0.0.5", "literal address"),
            ("target_host", "plc.corp.example", "the only host"),
            ("target_host", "sinkhole.signalbench.sigre.xyz", "the only host"),
            ("timeout_ms", "0", "timeout_ms must be 100-30000"),
            ("timeout_ms", "soon", "timeout_ms must be"),
        ] {
            let mut c = TechniqueConfig {
                force: true,
                ..TechniqueConfig::default()
            };
            c.parameters.insert(key.into(), value.into());
            let e = run(&probe, &c, true, never).await.unwrap_err();
            assert!(e.contains(why), "{key}={value}: {e}");
        }
        let mut c = TechniqueConfig::default();
        c.parameters.insert("polls".into(), "61".into());
        let e = run(&S7Probe { op: S7Op::Monitor }, &c, true, never).await.unwrap_err();
        assert!(e.contains("polls must be 1-60"), "{e}");
        // A Voltron victim prepares nothing and connects to nothing.
        let mut c = TechniqueConfig::default();
        c.parameters.insert("__voltron_role".into(), "Victim".into());
        let r = run(&probe, &c, false, never).await.unwrap();
        assert!(r.success && r.message.contains("victim role"), "{}", r.message);
    }

    #[tokio::test]
    async fn a_download_answers_the_cpus_jobs_and_deletes_the_block_again() {
        let image = benign_db(DOWNLOAD_DB, chrono::Utc::now());
        let mut info = h("0100004a2200");
        info.extend_from_slice(&image[..36]);
        info.extend_from_slice(&image[image.len() - 36..]);
        let file = file(SUB_DB, DOWNLOAD_DB, b'P');
        let mut cpu_job_1b = b"\x1b\x00\x00\x00\x00\x00\x00\x00\x09".to_vec();
        cpu_job_1b.extend_from_slice(&file);
        let mut cpu_job_1c = cpu_job_1b.clone();
        cpu_job_1c[0] = 0x1C;
        let mut replies = session();
        replies.extend(download_replies(&info, &cpu_job_1b, &cpu_job_1c, "7b19 a6f0"));
        let script = Script::new(replies);
        let sent = script.sent.clone();
        let log = temp_log("dl");
        let probe = S7Probe { op: S7Op::Download };
        let r = run(&probe, &config(&log), false, move |_, _| async move { Ok(script) })
            .await
            .unwrap();
        assert!(r.success, "{}", r.message);
        assert!(!r.message.starts_with("[PARTIAL]"), "{}", r.message);
        for want in [
            "DB99 not on the CPU (block information 0xd209 (no such block)); DB99 (104 bytes",
            "its job 0x1C acknowledged -- and PI _INSE acknowledged",
            "DB99 104 bytes, 32 data bytes, author SBENCH, name T0843",
            "checksums 7b19a6f0 -> 1a2b3c4d",
            "PI _DELE acknowledged (block information 0xd209 (no such block)), checksums 7b19a6f0",
        ] {
            assert!(r.message.contains(want), "{want:?} not in {}", r.message);
        }
        let sent = sent.lock().unwrap().clone();
        let kinds: Vec<Kind> = sent.iter().map(|(k, _)| *k).collect();
        let dl = Kind::Change(StateChange::Download);
        let read = Kind::Read;
        assert_eq!(kinds, vec![read, read, read, read, dl, dl, dl, dl, read, read, dl, read, read]);
        // Block information of DB99 first: nothing is downloaded over the CPU's own.
        assert_eq!(sent[2].1, crate::techniques::ics::s7::block_info(nth(2), BLOCK_DB, 99));
        // The 0x1B answer: the CPU's reference, last part, the whole image.
        let part = parse_pdu(&sent[5].1[7..]).unwrap();
        assert_eq!((part.rosctr, part.pdu_ref, part.param.clone()), (3, 0xc100, vec![0x1B, 0x00]));
        // The image as sent (its timestamps are the run's own).
        assert_eq!(part.data.len(), 4 + image.len());
        assert_eq!(&part.data[4..20], &image[..16]);
        assert_eq!(&part.data[4 + 28..], &image[28..]);
        let end = parse_pdu(&sent[6].1[7..]).unwrap();
        assert_eq!((end.pdu_ref, end.param.clone()), (0xc300, vec![0x1C]));
        cleanup(&r.artifacts).await.unwrap();
        assert!(!std::path::Path::new(&log).exists());
    }

    /// The CPU's side of a download of DB99 it does not have: block
    /// information 0xD209, the checksums, request download with its own
    /// jobs, _INSE, block information `info`, the checksums, _DELE, block
    /// information 0xD209, the checksums `last`.
    fn download_replies(info: &[u8], job_1b: &[u8], job_1c: &[u8], last: &str) -> Vec<Vec<u8>> {
        vec![
            ud(nth(2), 3, 3, 0xD209, &[]),
            ud(nth(3), 4, 1, 0, &protection("7b19 a6f0")),
            [ack_data(nth(4), &[0x1A], &[]), job(0xc100, job_1b, &[])].concat(),
            job(0xc300, job_1c, &[]),
            vec![],
            ack_data(nth(5), &[0x28], &[]),
            ud(nth(6), 3, 3, 0, info),
            ud(nth(7), 4, 1, 0, &protection("1a2b 3c4d")),
            ack_data(nth(8), &[0x28], &[]),
            ud(nth(9), 3, 3, 0xD209, &[]),
            ud(nth(10), 4, 1, 0, &protection(last)),
        ]
    }

    /// Run `op` against `replies` (after the session): the result, the
    /// kinds sent, the frames sent (the log cleaned up), and the transcript
    /// of the same exchange made again.
    async fn scripted(op: S7Op, replies: Vec<Vec<u8>>) -> (SimulationResult, Vec<Kind>, Vec<Vec<u8>>, String) {
        let mut all = session();
        all.extend(replies);
        let mut again = Script::new(all.clone());
        let script = Script::new(all);
        let sent = script.sent.clone();
        let log = temp_log("sc");
        let r = run(&S7Probe { op }, &config(&log), false, move |_, _| async move { Ok(script) })
            .await
            .unwrap();
        cleanup(&r.artifacts).await.unwrap();
        let sent = sent.lock().unwrap().clone();
        let kinds = sent.iter().map(|(k, _)| *k).collect();
        let p = Params {
            step: Duration::from_secs(1),
            polls: 1,
            interval: Duration::from_millis(100),
        };
        let mut t = Transcript::default();
        let _ = S7Probe { op }.exchange(&mut again, &p, &mut t).await;
        (r, kinds, sent.into_iter().map(|(_, b)| b).collect(), t.lines().join("\n"))
    }

    fn db99_info() -> Vec<u8> {
        let image = benign_db(DOWNLOAD_DB, chrono::Utc::now());
        let mut info = h("0100004a2200");
        info.extend_from_slice(&image[..36]);
        info.extend_from_slice(&image[image.len() - 36..]);
        info
    }

    #[tokio::test]
    async fn a_db99_the_cpu_has_is_never_downloaded_over() {
        let (r, kinds, _, _) = scripted(S7Op::Download, vec![ud(nth(2), 3, 3, 0, &db99_info())]).await;
        assert!(r.success && !r.message.starts_with("[PARTIAL]"), "{}", r.message);
        assert!(
            r.message.contains("the CPU already has a DB99 (104 bytes, 32 data bytes, author SBENCH): nothing downloaded"),
            "{}",
            r.message
        );
        assert_eq!(kinds, vec![Kind::Read; 3]);
        // A DB99 not known either way (another error): nothing downloaded.
        let (r, kinds, _, _) = scripted(S7Op::Download, vec![ud(nth(2), 3, 3, 0xD402, &[])]).await;
        assert!(r.message.contains("whether the CPU has a DB99 is not known, so nothing was downloaded"), "{}", r.message);
        assert_eq!(kinds, vec![Kind::Read; 3]);
    }

    #[tokio::test]
    async fn a_download_whose_checksums_do_not_come_back_is_partial() {
        let file = file(SUB_DB, DOWNLOAD_DB, b'P');
        let mut job_1b = b"\x1b\x00\x00\x00\x00\x00\x00\x00\x09".to_vec();
        job_1b.extend_from_slice(&file);
        let mut job_1c = job_1b.clone();
        job_1c[0] = 0x1C;
        let (r, _, _, _) = scripted(S7Op::Download, download_replies(&db99_info(), &job_1b, &job_1c, "0bad 0bad")).await;
        assert!(r.message.starts_with("[PARTIAL] "), "{}", r.message);
        assert!(r.message.ends_with("PI _DELE acknowledged (block information 0xd209 (no such block)), checksums 0bad0bad -- the checksums are not back to 7b19a6f0"), "{}", r.message);
    }

    #[tokio::test]
    async fn a_download_broken_off_deletes_the_passive_copy_and_is_partial() {
        // The CPU acknowledges the request download, then never sends its job.
        let (r, kinds, sent, _) = scripted(
            S7Op::Download,
            vec![
                ud(nth(2), 3, 3, 0xD209, &[]),
                ud(nth(3), 4, 1, 0, &protection("7b19 a6f0")),
                ack_data(nth(4), &[0x1A], &[]),
                ack_data(nth(5), &[0x28], &[]),
                ud(nth(6), 3, 3, 0xD209, &[]),
                ud(nth(7), 4, 1, 0, &protection("7b19 a6f0")),
            ],
        )
        .await;
        assert!(r.message.starts_with("[PARTIAL] "), "{}", r.message);
        assert!(r.message.contains("DB99 (104 bytes) download broken off (the download: the CPU's job for _0A00099P: TPKT: ICS read timed out)"), "{}", r.message);
        assert!(r.message.contains("PI _DELE of the passive copy acknowledged (block information 0xd209 (no such block)), checksums 7b19a6f0 -- DB99 deleted, though an answer was lost"), "{}", r.message);
        let dl = Kind::Change(StateChange::Download);
        assert_eq!(kinds, vec![Kind::Read, Kind::Read, Kind::Read, Kind::Read, dl, dl, Kind::Read, Kind::Read]);
        assert_eq!(sent[5], crate::techniques::ics::s7::pi_block(nth(5), b"_DELE", &file(SUB_DB, DOWNLOAD_DB, b'P')));
    }

    #[tokio::test]
    async fn a_write_whose_answer_is_lost_is_put_back_all_the_same() {
        // The write's answer comes late, with the next read's: skipped.
        let (r, kinds, sent, log) = scripted(
            S7Op::ModifyParameter,
            vec![
                ack_data(nth(2), &[0x04, 0x01], &h("ff040020 00000334")),
                vec![],
                [ack_data(nth(3), &[0x05, 0x01], &[0xFF]), ack_data(nth(4), &[0x04, 0x01], &h("ff040020 53424943"))].concat(),
                ack_data(nth(5), &[0x05, 0x01], &[0xFF]),
                ack_data(nth(6), &[0x04, 0x01], &h("ff040020 00000334")),
            ],
        )
        .await;
        assert!(r.success && r.message.starts_with("[PARTIAL] "), "{}", r.message);
        assert!(r.message.contains("sent Write Var 0x53424943 ('SBIC'), its answer lost (Write Var DB1.DBD48 := 53424943: TPKT: ICS read timed out), read back 0x53424943; wrote 0x00000334 back (kept), read back 0x00000334 -- DB1.DBD48 put back, though the change's own answer was lost"), "{}", r.message);
        assert!(log.contains("a late reply to an earlier request, skipped"), "{log}");
        let write = Kind::Change(StateChange::Write);
        assert_eq!(kinds[3..], [write, Kind::Read, write, Kind::Read]);
        assert!(sent[5].ends_with(&h("0004002000000334")), "{}", hex::encode(&sent[5]));
    }

    #[tokio::test]
    async fn a_stop_whose_answer_is_lost_is_restarted_all_the_same() {
        let run_rec = h("0424 0000 0014 0001 5144ff08 0000000000000000 2612221116241234");
        let stop_rec = h("0424 0000 0014 0001 510bff03 c700000000107710 1512101547088875");
        let (r, kinds, _, _) = scripted(
            S7Op::ChangeMode,
            vec![
                ud(nth(2), 4, 1, 0, &run_rec),
                vec![],
                ud(nth(4), 4, 1, 0, &stop_rec),
                ack_data(nth(5), &[0x28], &[]),
                ud(nth(6), 4, 1, 0, &run_rec),
            ],
        )
        .await;
        assert!(r.message.starts_with("[PARTIAL] "), "{}", r.message);
        assert!(r.message.contains("-> PLC STOP (its answer lost: PLC STOP (P_PROGRAM): TPKT: ICS read timed out) -> STOP"), "{}", r.message);
        assert!(r.message.contains("PI P_PROGRAM (warm restart) acknowledged -> RUN (SZL 0x0424 event 0x5144, mode 0x08) -- the CPU is in RUN, though PLC STOP's own answer was lost"), "{}", r.message);
        let (stop, start) = (Kind::Change(StateChange::Stop), Kind::Change(StateChange::Start));
        assert_eq!(kinds[3..], [stop, Kind::Read, start, Kind::Read]);
        // A STOP refused changes nothing and restarts nothing.
        let (r, kinds, _, _) = scripted(
            S7Op::ChangeMode,
            vec![ud(nth(2), 4, 1, 0, &run_rec), ack_err(nth(3), &[0x29], 0x8104)],
        )
        .await;
        assert!(r.message.contains("PLC STOP refused: 0x8104 (function not implemented) -- nothing changed"), "{}", r.message);
        assert!(!r.message.starts_with("[PARTIAL]") && !kinds.contains(&start));
    }

    /// Answers to reference `r` that neither acknowledge nor refuse a
    /// request of function `func`, none with an error code: an Ack, Ack_Data
    /// of another function, Ack_Data with no parameter, a userdata PDU.
    fn neither(r: u16, func: u8) -> [Vec<u8>; 4] {
        let mut ack = vec![0x32, 0x02, 0x00, 0x00];
        ack.extend_from_slice(&r.to_be_bytes());
        ack.extend_from_slice(&[0x00; 6]);
        let other = if func == 0x29 { 0x28 } else { 0x29 };
        [dt(&ack), ack_data(r, &[other], &[]), ack_data(r, &[], &[]), ud(r, 4, 1, 0, &[])]
    }

    #[tokio::test]
    async fn a_stop_answered_neither_acknowledged_nor_refused_is_restarted_all_the_same() {
        let run_rec = h("0424 0000 0014 0001 5144ff08 0000000000000000 2612221116241234");
        let stop_rec = h("0424 0000 0014 0001 510bff03 c700000000107710 1512101547088875");
        for answer in neither(nth(3), 0x29) {
            let (r, kinds, sent, _) = scripted(
                S7Op::ChangeMode,
                vec![
                    ud(nth(2), 4, 1, 0, &run_rec),
                    answer.clone(),
                    ud(nth(4), 4, 1, 0, &stop_rec),
                    ack_data(nth(5), &[0x28], &[]),
                    ud(nth(6), 4, 1, 0, &run_rec),
                ],
            )
            .await;
            let shown = hex::encode(&answer);
            assert!(r.message.starts_with("[PARTIAL] "), "{shown}: {}", r.message);
            assert!(
                r.message.contains("-> PLC STOP (its answer lost: PLC STOP (P_PROGRAM): an answer neither acknowledging it nor refusing it (ROSCTR "),
                "{shown}: {}",
                r.message
            );
            assert!(!r.message.contains("refused"), "{shown}: {}", r.message);
            assert!(r.message.contains("the CPU is in RUN, though PLC STOP's own answer was lost"), "{shown}: {}", r.message);
            let (stop, start) = (Kind::Change(StateChange::Stop), Kind::Change(StateChange::Start));
            assert_eq!(kinds[3..], [stop, Kind::Read, start, Kind::Read], "{shown}");
            assert_eq!(sent[5], crate::techniques::ics::s7::restart(nth(5), false), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_download_step_answered_neither_acknowledged_nor_refused_is_undone_all_the_same() {
        let passive = file(SUB_DB, DOWNLOAD_DB, b'P');
        let active = file(SUB_DB, DOWNLOAD_DB, b'A');
        let mut job_1b = b"\x1b\x00\x00\x00\x00\x00\x00\x00\x09".to_vec();
        job_1b.extend_from_slice(&passive);
        let mut job_1c = job_1b.clone();
        job_1c[0] = 0x1C;
        let dl = Kind::Change(StateChange::Download);
        let read = Kind::Read;
        // _INSE: the block may be in the program, so the active block is
        // deleted (here it was: _DELE acknowledged).
        for answer in neither(nth(5), 0x28) {
            let (r, kinds, sent, _) = scripted(
                S7Op::Download,
                vec![
                    ud(nth(2), 3, 3, 0xD209, &[]),
                    ud(nth(3), 4, 1, 0, &protection("7b19 a6f0")),
                    [ack_data(nth(4), &[0x1A], &[]), job(0xc100, &job_1b, &[])].concat(),
                    job(0xc300, &job_1c, &[]),
                    vec![],
                    answer.clone(),
                    ack_data(nth(6), &[0x28], &[]),
                    ud(nth(7), 3, 3, 0xD209, &[]),
                    ud(nth(8), 4, 1, 0, &protection("7b19 a6f0")),
                ],
            )
            .await;
            let shown = hex::encode(&answer);
            assert!(r.message.starts_with("[PARTIAL] "), "{shown}: {}", r.message);
            assert!(
                r.message.contains("and PI _INSE PI _INSE of _0A00099P: an answer neither acknowledging it nor refusing it (ROSCTR "),
                "{shown}: {}",
                r.message
            );
            assert!(
                r.message.ends_with("PI _DELE acknowledged (block information 0xd209 (no such block)), checksums 7b19a6f0 -- DB99 deleted, though an answer was lost"),
                "{shown}: {}",
                r.message
            );
            assert_eq!(kinds, vec![read, read, read, read, dl, dl, dl, dl, dl, read, read], "{shown}");
            assert_eq!(sent[8], crate::techniques::ics::s7::pi_block(nth(6), b"_DELE", &active), "{shown}");
        }
        // Request download: a passive copy may have begun, so it is deleted.
        for answer in neither(nth(4), 0x1A) {
            let (r, kinds, sent, _) = scripted(
                S7Op::Download,
                vec![
                    ud(nth(2), 3, 3, 0xD209, &[]),
                    ud(nth(3), 4, 1, 0, &protection("7b19 a6f0")),
                    answer.clone(),
                    ack_err(nth(5), &[0x28], 0xD209),
                    ud(nth(6), 3, 3, 0xD209, &[]),
                    ud(nth(7), 4, 1, 0, &protection("7b19 a6f0")),
                ],
            )
            .await;
            let shown = hex::encode(&answer);
            assert!(r.message.starts_with("[PARTIAL] "), "{shown}: {}", r.message);
            assert!(
                r.message.contains("DB99 (104 bytes) download broken off (the download: Request download of _0A00099P: an answer neither acknowledging it nor refusing it (ROSCTR "),
                "{shown}: {}",
                r.message
            );
            assert!(!r.message.contains("nothing changed"), "{shown}: {}", r.message);
            assert!(
                r.message.ends_with("PI _DELE of the passive copy refused: 0xd209 (no such block) (block information 0xd209 (no such block)), checksums 7b19a6f0 -- DB99 deleted, though an answer was lost"),
                "{shown}: {}",
                r.message
            );
            assert_eq!(kinds, vec![read, read, read, read, dl, dl, read, read], "{shown}");
            assert_eq!(sent[5], crate::techniques::ics::s7::pi_block(nth(5), b"_DELE", &passive), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_cold_restart_reads_the_diagnostic_buffer_and_a_stopped_cpu_is_left_alone() {
        let run_rec = h("0424 0000 0014 0001 5144ff08 0000000000000000 2612221116241234");
        let stop_rec = h("0424 0000 0014 0001 510bff03 c700000000107710 1512101547088875");
        let diag = h("00a0 0000 0014 0001 4302ff68c700000008147714 2612221116241234");
        let (r, kinds, sent, _) = scripted(
            S7Op::Restart,
            vec![
                ud(nth(2), 4, 1, 0, &run_rec),
                ack_data(nth(3), &[0x29], &[]),
                ud(nth(4), 4, 1, 0, &stop_rec),
                ack_data(nth(5), &[0x28], &[]),
                ud(nth(6), 4, 1, 0, &run_rec),
                ud(nth(7), 4, 1, 0, &diag),
            ],
        )
        .await;
        assert!(r.success && !r.message.starts_with("[PARTIAL]"), "{}", r.message);
        assert!(r.message.contains("-> PI P_PROGRAM \"C \" (cold restart) acknowledged -> RUN"), "{}", r.message);
        assert!(r.message.contains("the diagnostic buffer, newest first: 0x4302 STARTUP -> RUN at "), "{}", r.message);
        let (stop, start) = (Kind::Change(StateChange::Stop), Kind::Change(StateChange::Start));
        assert_eq!(kinds[3..], [stop, Kind::Read, start, Kind::Read, Kind::Read]);
        assert_eq!(sent[5], crate::techniques::ics::s7::restart(nth(5), true));
        // A CPU found in STOP: nothing is sent but the mode read.
        let (r, kinds, _, _) = scripted(S7Op::Restart, vec![ud(nth(2), 4, 1, 0, &stop_rec)]).await;
        assert!(r.message.contains("not RUN: nothing was changed"), "{}", r.message);
        assert_eq!(kinds, vec![Kind::Read; 3]);
    }

    #[tokio::test]
    async fn outputs_are_commanded_read_back_and_put_back() {
        for (restore, last, partial) in [("ffff", "00000000", false), ("ff0a", "00015300", true)] {
            let rc = h(restore);
            let (r, kinds, sent, _) = scripted(
                S7Op::UnauthorizedMessage,
                vec![
                    ack_data(nth(2), &[0x04, 0x01], &h("ff040020 00000000")),
                    ack_data(nth(3), &[0x05, 0x02], &[0xFF, 0xFF]),
                    ack_data(nth(4), &[0x04, 0x01], &h("ff040020 00015300")),
                    ack_data(nth(5), &[0x05, 0x02], &rc),
                    ack_data(nth(6), &[0x04, 0x01], &h(&format!("ff040020 {last}"))),
                ],
            )
            .await;
            assert_eq!(r.message.starts_with("[PARTIAL] "), partial, "{}", r.message);
            assert!(
                r.message.contains("outputs QB0-QB3 00000000: commanded Q1.0 := 1 and QB2 := 0x53 ('S') (kept/kept), read back 00015300; put back Q1.0 := 0 and QB2 := 0x00"),
                "{}",
                r.message
            );
            assert_eq!(r.message.contains("the outputs NOT restored"), partial, "{}", r.message);
            let write = Kind::Change(StateChange::Write);
            assert_eq!(kinds[2..], [Kind::Read, write, Kind::Read, write, Kind::Read]);
            // One Write Var of two items: Q1.0 as a BIT, QB2 as a BYTE.
            let w = parse_pdu(&sent[3][7..]).unwrap();
            assert_eq!((w.param[0], w.param[1]), (0x05, 2));
            assert_eq!(w.data, h("00030001 01 00 00040008 53"));
        }
    }

    #[tokio::test]
    async fn ob1_is_uploaded_whole_and_saved() {
        let mut image = benign_db(1, chrono::Utc::now());
        image[5] = SUB_OB;
        let (a, b) = image.split_at(60);
        let part = |more: u8, bytes: &[u8], n: u16| {
            let mut data = (bytes.len() as u16).to_be_bytes().to_vec();
            data.extend_from_slice(&[0x00, 0xFB]);
            data.extend_from_slice(bytes);
            ack_data(nth(n), &[0x1E, more], &data)
        };
        let mut start = h("1d 00 01 00 00000007 07");
        start.extend_from_slice(b"0000104");
        let mut all = session();
        all.extend([ack_data(nth(2), &start, &[]), part(1, a, 3), part(0, b, 4), ack_data(nth(5), &[0x1F], &[])]);
        let script = Script::new(all);
        let sent = script.sent.clone();
        let dir = std::env::temp_dir();
        let n: u32 = rand::random();
        let block = dir.join(format!("sb-ics-test-ob1-{n:08x}.mc7")).to_string_lossy().into_owned();
        let log = temp_log("up");
        let mut c = config(&log);
        c.parameters.insert("block_file".into(), block.clone());
        let r = run(&S7Probe { op: S7Op::Upload }, &c, false, move |_, _| async move { Ok(script) })
            .await
            .unwrap();
        assert!(r.success && !r.message.starts_with("[PARTIAL]"), "{}", r.message);
        // The image whole, in order (its SHA-256), and saved to block_file.
        let sha = hex::encode(Sha256::digest(&image));
        assert!(r.message.contains("OB1 uploaded: 104 bytes (") && r.message.ends_with(&sha), "{}", r.message);
        assert_eq!(r.artifacts.len(), 2);
        assert_eq!(r.artifacts[1], block);
        assert!(std::path::Path::new(&block).exists());
        let up = Kind::Change(StateChange::Upload);
        let sent = sent.lock().unwrap().clone();
        let kinds: Vec<Kind> = sent.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds, vec![Kind::Read, Kind::Read, up, up, up, up]);
        assert_eq!(sent[5].1, crate::techniques::ics::s7::upload_end(nth(5), 7));
        cleanup(&r.artifacts).await.unwrap();
        assert!(!std::path::Path::new(&block).exists() && !std::path::Path::new(&log).exists());
    }

    #[tokio::test]
    async fn a_cpu_silent_after_the_stop_is_said_not_to_be_back_in_run() {
        // Nothing answers after the mode is read: the STOP and the restart
        // still go out, and the result says the CPU is not back.
        let run_rec = h("0424 0000 0014 0001 5144ff08 0000000000000000 2612221116241234");
        let (r, kinds, _, _) = scripted(S7Op::ChangeMode, vec![ud(nth(2), 4, 1, 0, &run_rec)]).await;
        assert!(r.message.starts_with("[PARTIAL] "), "{}", r.message);
        assert!(r.message.ends_with("-- the CPU was NOT brought back to RUN"), "{}", r.message);
        assert!(kinds.contains(&Kind::Change(StateChange::Start)), "{kinds:?}");
    }

    #[tokio::test]
    async fn a_parameter_is_written_read_back_and_put_back() {
        for (restore_rc, partial) in [(0xFFu8, false), (0x03, true)] {
            let mut replies = session();
            replies.extend([
                ack_data(nth(2), &[0x04, 0x01], &h("ff040020 00000334")),
                ack_data(nth(3), &[0x05, 0x01], &[0xFF]),
                ack_data(nth(4), &[0x04, 0x01], &h("ff040020 53424943")),
                ack_data(nth(5), &[0x05, 0x01], &[restore_rc]),
                ack_data(nth(6), &[0x04, 0x01], &h(if partial { "ff040020 53424943" } else { "ff040020 00000334" })),
            ]);
            let script = Script::new(replies);
            let sent = script.sent.clone();
            let log = temp_log("mp");
            let r = run(&S7Probe { op: S7Op::ModifyParameter }, &config(&log), false, move |_, _| async move {
                Ok(script)
            })
            .await
            .unwrap();
            assert!(r.success);
            assert!(
                r.message.contains("DB1.DBD48 (DWORD) 0x00000334: wrote 0x53424943 ('SBIC'), read back 0x53424943"),
                "{}",
                r.message
            );
            assert_eq!(r.message.starts_with("[PARTIAL] "), partial, "{}", r.message);
            assert_eq!(r.message.contains("NOT restored"), partial);
            let sent = sent.lock().unwrap().clone();
            let write = Kind::Change(StateChange::Write);
            assert_eq!(sent[3].0, write);
            assert_eq!(sent[5].0, write);
            assert!(sent[3].1.ends_with(&h("0004002053424943")), "{}", hex::encode(&sent[3].1));
            assert!(sent[5].1.ends_with(&h("0004002000000334")), "{}", hex::encode(&sent[5].1));
            cleanup(&r.artifacts).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_refused_write_changes_nothing_and_a_stop_restarts() {
        // Write Var refused (0x0A): nothing changed, nothing restored.
        let mut replies = session();
        replies.extend([
            ack_data(nth(2), &[0x04, 0x01], &h("ff040020 00000334")),
            ack_data(nth(3), &[0x05, 0x01], &[0x0A]),
        ]);
        let script = Script::new(replies);
        let log = temp_log("rw");
        let r = run(&S7Probe { op: S7Op::ModifyParameter }, &config(&log), false, move |_, _| async move {
            Ok(script)
        })
        .await
        .unwrap();
        assert!(r.message.contains("refused the write of 0x53424943: item 0x0a (object does not exist), nothing changed"), "{}", r.message);
        cleanup(&r.artifacts).await.unwrap();

        // Change Operating Mode: RUN -> STOP -> warm restart -> RUN.
        let run_rec = h("0424 0000 0014 0001 5144ff08 0000000000000000 2612221116241234");
        let stop_rec = h("0424 0000 0014 0001 510bff03 c700000000107710 1512101547088875");
        let mut replies = session();
        replies.extend([
            ud(nth(2), 4, 1, 0, &run_rec),
            ack_data(nth(3), &[0x29], &[]),
            ud(nth(4), 4, 1, 0, &stop_rec),
            ack_data(nth(5), &[0x28], &[]),
            ud(nth(6), 4, 1, 0, &run_rec),
        ]);
        let script = Script::new(replies);
        let sent = script.sent.clone();
        let log = temp_log("cm");
        let r = run(&S7Probe { op: S7Op::ChangeMode }, &config(&log), false, move |_, _| async move {
            Ok(script)
        })
        .await
        .unwrap();
        assert!(
            r.message.contains(
                "RUN (SZL 0x0424 event 0x5144, mode 0x08) -> PLC STOP -> STOP (SZL 0x0424 event 0x510b, mode 0x03) -> \
                 PI P_PROGRAM (warm restart) acknowledged -> RUN"
            ),
            "{}",
            r.message
        );
        assert!(!r.message.starts_with("[PARTIAL]"));
        let sent = sent.lock().unwrap().clone();
        assert_eq!(sent[3].0, Kind::Change(StateChange::Stop));
        assert_eq!(sent[5].0, Kind::Change(StateChange::Start));
        cleanup(&r.artifacts).await.unwrap();
    }

    #[tokio::test]
    async fn a_hostile_or_silent_cpu_ends_the_run_with_an_error() {
        for replies in [
            vec![],
            vec![h("0300000702f080")],
            vec![h("0300001611d00001000300c0010ac1020100c2020102"), h("0300000d02f0803201000000000000")],
            vec![h("0300001611d00001000300c0010ac1020100c2020102"), h("ffff")],
            vec![h("0300001611d00001000300c0010ac1020100c2020102"), ack_data(nth(9), &h("f000 0001 0001 00f0"), &[])],
        ] {
            let script = Script::new(replies);
            let log = temp_log("bad");
            let r = run(&S7Probe { op: S7Op::Identify }, &config(&log), false, move |_, _| async move {
                Ok(script)
            })
            .await
            .unwrap();
            assert!(!r.success && r.message.contains("ended early"), "{}", r.message);
            cleanup(&r.artifacts).await.unwrap();
        }
    }
}
