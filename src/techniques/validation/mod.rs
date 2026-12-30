//! First-wave Linux validation adapter. The registry uses this boundary for six
//! techniques; their legacy implementations are NOT invoked by this adapter.
//! Keep AttackTechnique/SimulationResult wire formats stable for Voltron.
pub mod evidence;
pub mod workspace;

use super::{
    AttackTechnique, CleanupFuture, ExecuteFuture, SimulationResult, Technique, TechniqueParameter,
};
use crate::config::TechniqueConfig;
use async_trait::async_trait;
use evidence::{Evidence, State};
use std::path::Path;
use std::time::Duration;
use workspace::Workspace;

#[derive(Clone, Copy)]
enum Kind {
    Shell,
    Python,
    Credentials,
    Service,
    Ransom,
    Network,
}

pub fn wrap(inner: Box<dyn AttackTechnique>) -> Box<dyn AttackTechnique> {
    let info = inner.info();
    let kind = match (info.id.as_str(), info.name.as_str()) {
        ("T1059.004", _) => Some(Kind::Shell),
        ("T1059.006", _) => Some(Kind::Python),
        ("T1552.001", _) => Some(Kind::Credentials),
        ("T1543", _) => Some(Kind::Service),
        ("T1486-RANSOM", _) => Some(Kind::Ransom),
        ("T1016", "System Network Configuration Discovery") => Some(Kind::Network),
        _ => None,
    };
    match kind {
        Some(kind) => Box::new(Validated { info, kind }),
        None => inner,
    }
}

struct Validated {
    info: Technique,
    kind: Kind,
}

fn parameter(name: &str, description: &str, default: &str) -> TechniqueParameter {
    TechniqueParameter {
        name: name.into(),
        description: description.into(),
        required: false,
        default: Some(default.into()),
    }
}

#[async_trait]
impl AttackTechnique for Validated {
    fn info(&self) -> Technique {
        let mut info = self.info.clone();
        // "Linux", as every other technique and v1.8.8's list lines say it.
        info.platforms = vec!["Linux".into()];
        info.parameters = vec![parameter("workspace_parent",
            "Existing absolute lab parent; a new private session directory is created; no symlink components",
            "/tmp")];
        info.description = match self.kind {
            Kind::Shell => "Bounded Unix shell execution of fixed benign scripts, a real parent/child shell chain, and decoding a fixed marker. No reverse shell, download, injection or arbitrary command input.",
            Kind::Python => "Isolated Python execution with a bounded loopback marker exchange, self-only file-descriptor enumeration and a synthetic report. No other-process environment reads or live credentials.",
            Kind::Credentials => "Credential-file access against session-owned synthetic fixtures only. Runs fixed grep patterns without retaining matches; never scans live home, /etc or /proc credentials.",
            Kind::Service => "Stages inert systemd, init or rc fixtures in a private lab workspace. No installation, activation or system configuration changes; explicitly reported as staged-only.",
            Kind::Ransom => "Encrypts only newly generated synthetic files in a private session workspace and renames them to .locked. No service stops, recovery destruction, Windows or ESXi commands. Counts are workload parameters, not guaranteed Cortex thresholds.",
            Kind::Network => "Runs a bounded, fixed set of read-only network configuration commands. Discards command output and reports missing tools, nonzero exits and completed phases individually.",
        }.into();
        if matches!(self.kind, Kind::Ransom) {
            info.parameters.push(parameter(
                "victim_file_count",
                "Synthetic files, integer 1-150",
                "150",
            ));
            info.parameters.push(parameter(
                "concurrent",
                "One bounded worker per fixture directory",
                "false",
            ));
        }
        if matches!(self.kind, Kind::Service) {
            info.parameters.push(parameter(
                "technique",
                "Fixture style: systemd, init or rc",
                "systemd",
            ));
            info.parameters.push(parameter(
                "install_service",
                "Must remain false; activation is not supported",
                "false",
            ));
        }
        info.detection = "Local evidence records operations and child exit status, NOT sensor receipt or alert generation. Cortex Linux policy and telemetry must be checked separately; built-in, analytics and custom-rule alerts are different outcomes.".into();
        info.permissions = vec!["user".into()];
        info
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let info = self.info();
            for key in config.parameters.keys() {
                // Voltron transports context in the same map as technique
                // options. These exact fields are accepted but never used to
                // choose a command, a remote endpoint or a filesystem path.
                let transport_context = matches!(
                    key.as_str(),
                    "__voltron_role" | "__voltron_target_ip" | "__voltron_target_port"
                );
                if !transport_context && !info.parameters.iter().any(|p| &p.name == key) {
                    return Err(format!("{} no longer accepts '{key}'; use workspace_parent and the documented bounded parameters. No legacy behaviour was executed.", info.id));
                }
            }
            let count = config
                .parameters
                .get("victim_file_count")
                .map(|s| {
                    s.parse::<usize>()
                        .map_err(|_| "victim_file_count must be an integer")
                })
                .transpose()?
                .unwrap_or(150);
            if !(1..=150).contains(&count) {
                return Err("victim_file_count must be 1-150".into());
            }
            let concurrent = boolean(config, "concurrent")?;
            if boolean(config, "install_service")? {
                return Err(
                    "install_service=true refused: this validation flow only stages inert fixtures"
                        .into(),
                );
            }
            let style = config
                .parameters
                .get("technique")
                .map(String::as_str)
                .unwrap_or("systemd");
            if !matches!(style, "systemd" | "init" | "rc") {
                return Err("Unsupported service fixture style".into());
            }
            let parent = config
                .parameters
                .get("workspace_parent")
                .map(String::as_str)
                .unwrap_or("/tmp");
            if dry_run {
                return Ok(SimulationResult {technique_id: info.id, success: true,
                    message: format!("[PLANNED] {}. New session under {parent}; no files or processes created. Cortex telemetry and alerts unverified.", info.description),
                    artifacts: Vec::new(), cleanup_required: false});
            }
            let workspace = Workspace::create(
                Path::new(parent),
                // (docs/config-example.json names the default.)
                matches!(self.kind, Kind::Ransom) && Path::new(parent) != Path::new("/tmp"),
            )
            .map_err(|e| format!("Workspace refused: {e}"))?;
            let root = workspace.path.to_string_lossy().to_string();
            let evidence = Evidence::new(workspace, &info.id, &info.name).map_err(|e| {
                format!("Evidence initialisation failed at {root}: {e}; {}", discard_data(&root))
            })?;
            println!(
                "Validation session {}: {root}/evidence.json",
                evidence.record.run_id
            );
            let limit = Duration::from_secs(config.timeout_seconds.unwrap_or(30).clamp(1, 30));
            let retained = !config.cleanup_after.unwrap_or(true);
            let run = Run { kind: self.kind, count, concurrent, style, limit, retained };
            let (state, phases) = run.recorded(evidence, &root).await?;
            Ok(SimulationResult {
                technique_id: info.id,
                success: matches!(state, State::Executed | State::StagedOnly),
                message: format!("[{}] {phases} phase records. Evidence: {root}/evidence.json. Cortex telemetry: unverified; alerts: unverified. Evidence and owner manifest are retained after fixture cleanup.", state.label()),
                artifacts: vec![root], cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { evidence::cleanup(artifacts) })
    }
}

/// What one run does, checked.
struct Run<'a> {
    kind: Kind,
    count: usize,
    concurrent: bool,
    style: &'a str,
    limit: Duration,
    retained: bool,
}

impl Run<'_> {
    /// Run it and write its evidence: the state and the number of phases.
    /// An Err is evidence that could not be written, at whichever step (a
    /// disk that fills fails the operation, and then the record of that):
    /// it names the session directory, and the fixtures are gone.
    async fn recorded(&self, mut evidence: Evidence, root: &str) -> Result<(State, usize), String> {
        let written = self.steps(&mut evidence).await;
        let phases = evidence.record.phases.len();
        drop(evidence);
        match written {
            Ok(state) => Ok((state, phases)),
            Err(e) => Err(format!("Evidence not written at {root}: {e}; {}", discard_data(root))),
        }
    }

    async fn steps(&self, evidence: &mut Evidence) -> std::io::Result<State> {
        let operation = perform(self.kind, evidence, self.count, self.concurrent, self.style);
        match tokio::time::timeout(self.limit, operation).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                evidence.phase("operation_error", "bounded simulation", State::Failed, &e.to_string())?
            }
            Err(_) => evidence.phase(
                "deadline",
                "bounded simulation",
                State::Failed,
                "overall deadline exceeded; active child group terminated",
            )?,
        }
        evidence.finish(matches!(self.kind, Kind::Service), self.retained)
    }
}

/// The fixtures of a run that ends in an Err (a full disk) go at once: the
/// run's record does not name the session directory, which stays.  Says how
/// that went, for the Err.
fn discard_data(root: &str) -> String {
    match Workspace::open(Path::new(root)).and_then(|w| w.cleanup_data()) {
        Ok(()) => "its data was removed, the session directory is kept".to_string(),
        Err(e) => format!("inspect the session directory, its data is still there: {e}"),
    }
}

fn boolean(config: &TechniqueConfig, key: &str) -> Result<bool, String> {
    match config.parameters.get(key).map(String::as_str) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(format!("{key} must be true or false")),
    }
}

async fn perform(
    kind: Kind,
    e: &mut Evidence,
    count: usize,
    concurrent: bool,
    style: &str,
) -> std::io::Result<()> {
    let timeout = Duration::from_secs(5);
    match kind {
        Kind::Shell => {
            let fixture = e.begin(
                "fixture_creation",
                "create fixed shell script and encoded marker",
            )?;
            e.workspace.create_file("data/marker.sh", b"#!/bin/sh\nset -euC\nprintf 'signalbench synthetic marker\\n' > shell-marker.txt\n")?;
            e.workspace
                .create_file("data/encoded.txt", b"U0lHTkFMQkVOQ0hfU1lOVEhFVElDCg==\n")?;
            e.complete(fixture, State::StagedOnly, "new private fixture files only")?;
            e.command("script_execution", "/bin/sh", &["marker.sh"], timeout)
                .await?;
            e.command("parent_child_chain", "/bin/sh",
                &["-c", "set -euC; /bin/sh -c 'printf signalbench > child-marker.txt'; test -s child-marker.txt; : chain_complete"], timeout).await?;
            e.command(
                "fixed_marker_decode",
                "base64",
                &["--decode", "encoded.txt"],
                timeout,
            )
            .await?;
        }
        Kind::Python => {
            let fixture = e.begin("fixture_creation", "create fixed Python worker")?;
            e.workspace
                .create_file("data/worker.py", PYTHON_WORKER.as_bytes())?;
            e.complete(fixture, State::StagedOnly, "new private worker only")?;
            e.command(
                "python_fixture_worker",
                "python3",
                &["-I", "-S", "worker.py"],
                timeout,
            )
            .await?;
        }
        Kind::Credentials => {
            let fixture = e.begin(
                "fixture_creation",
                "create three synthetic credential fixtures",
            )?;
            e.workspace.mkdir("data/credentials")?;
            for (file, content) in [
                (".env", "PASSWORD=SIGNALBENCH_FAKE_NOT_A_SECRET\nAPI_TOKEN=SIGNALBENCH_SYNTHETIC\n"),
                ("aws.ini", "[synthetic]\naws_access_key_id=AKIA0000000000000000\naws_secret_access_key=SIGNALBENCH_FAKE_VALUE\n"),
                ("key.txt", "-----BEGIN PRIVATE KEY-----\nNOT_A_VALID_KEY_SIGNALBENCH_FIXTURE\n"),
            ] { e.workspace.create_file(&format!("data/credentials/{file}"), content.as_bytes())?; }
            e.complete(
                fixture,
                State::StagedOnly,
                "no live credentials accessed; no matches retained",
            )?;
            for (phase, pattern) in [
                ("password_pattern", "PASSWORD|API_TOKEN"),
                ("aws_pattern", "AKIA[0-9A-Z]{16}|aws_secret_access_key"),
                ("key_header", "BEGIN PRIVATE KEY"),
            ] {
                e.command(
                    phase,
                    "grep",
                    &["-r", "-l", "-E", "--", pattern, "credentials"],
                    timeout,
                )
                .await?;
            }
        }
        Kind::Service => {
            let fixture = e.begin("service_fixture", "stage inert service fixture")?;
            let (file, content) = match style {
                "systemd" => ("signalbench-fixture.service", "[Unit]\nDescription=INERT SignalBench fixture - not installed\n[Service]\nType=oneshot\nExecStart=/bin/true\n"),
                "init" => ("signalbench-init.fixture", "#!/bin/sh\n# INERT fixture, not installed\nexit 0\n"),
                _ => ("rc.local.fixture", "#!/bin/sh\n# INERT fixture, not installed\nexit 0\n"),
            };
            e.workspace
                .create_file(&format!("data/{file}"), content.as_bytes())?;
            e.complete(
                fixture,
                State::StagedOnly,
                "no registration, reload, enable, start or startup-file mutation",
            )?;
        }
        Kind::Network => {
            for (phase, bin, args) in [
                ("interfaces", "ip", vec!["link", "show"]),
                ("addresses", "ip", vec!["addr", "show"]),
                ("routes", "ip", vec!["route", "show"]),
                ("neighbours", "ip", vec!["neigh", "show"]),
                ("listening_sockets", "ss", vec!["-tuln"]),
            ] {
                e.command(phase, bin, &args, timeout).await?;
            }
        }
        Kind::Ransom => {
            ransomware(e, count, concurrent)?;
            e.phase(
                "service_stop",
                "not performed",
                State::Unsupported,
                "no real or synthetic service stop; a status query would not be equivalent",
            )?;
            e.phase(
                "snapshot_deletion",
                "not performed",
                State::Unsupported,
                "no LVM, Windows VSS or ESXi impact commands executed",
            )?;
        }
    }
    Ok(())
}

const PYTHON_WORKER: &str = include_str!("python_worker.py");

fn ransomware(e: &mut Evidence, count: usize, concurrent: bool) -> std::io::Result<()> {
    use chacha20poly1305::{
        aead::{Aead, AeadCore, KeyInit, OsRng},
        ChaCha20Poly1305,
    };
    let fixture = e.begin(
        "fixture_creation",
        "create generated victim data in new session directories",
    )?;
    let cipher = ChaCha20Poly1305::new(&ChaCha20Poly1305::generate_key(&mut OsRng));
    let catalog = &super::impact::VICTIM_FILE_NAMES[..count];
    let dirs: std::collections::BTreeSet<_> = catalog.iter().map(|(dir, _)| *dir).collect();
    for dir in &dirs {
        e.workspace.mkdir(&format!("data/{dir}"))?;
    }
    for (index, (dir, file)) in catalog.iter().enumerate() {
        e.workspace.create_file(
            &format!("data/{dir}/{file}"),
            super::impact::generate_victim_content(file, index).as_bytes(),
        )?;
    }
    e.complete(
        fixture,
        State::StagedOnly,
        "generated synthetic data; no existing files selected",
    )?;
    let encryption = e.begin(
        "fixture_encryption_and_rename",
        "read/encrypt/overwrite/rename session-created fixtures only",
    )?;
    let encrypt = |(dir, file): &(&str, &str)| -> std::io::Result<()> {
        let source = format!("data/{dir}/{file}");
        let plaintext = e.workspace.read(&source)?;
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let mut bytes = nonce.to_vec();
        bytes.extend(
            cipher
                .encrypt(&nonce, plaintext.as_ref())
                .map_err(|_| std::io::Error::other("fixture encryption failed"))?,
        );
        e.workspace.overwrite(&source, &bytes)?;
        e.workspace.rename(&source, &format!("{source}.locked"))
    };
    let start = std::time::Instant::now();
    if concurrent {
        std::thread::scope(|scope| -> std::io::Result<()> {
            let mut workers = Vec::new();
            for dir in &dirs {
                let encrypt = &encrypt;
                workers.push(scope.spawn(move || {
                    for entry in catalog.iter().filter(|(d, _)| d == dir) {
                        encrypt(entry)?;
                    }
                    Ok::<_, std::io::Error>(())
                }));
            }
            for worker in workers {
                worker
                    .join()
                    .map_err(|_| std::io::Error::other("fixture worker panicked"))??;
            }
            Ok(())
        })?;
    } else {
        for entry in catalog {
            encrypt(entry)?;
        }
    }
    let reason = format!("{count} synthetic files renamed in {:.3}s; filesystem=0x{:x}; no vendor threshold or sensor receipt inferred", start.elapsed().as_secs_f64(), e.workspace.filesystem);
    e.complete(encryption, State::Executed, &reason)?;
    let notes = e.begin("synthetic_notes", "write clearly labelled simulation notes")?;
    for dir in dirs {
        e.workspace.create_file(&format!("data/{dir}/HOW_TO_RESTORE_YOUR_FILES.TXT"), b"SignalBench synthetic lab fixture. No real files affected. Remove session data to clean up.\n")?;
    }
    e.complete(
        notes,
        State::Executed,
        "notes contain no payment instructions or real victim data",
    )
}

/// No external verification is inferred from SimulationResult.success.
pub fn result_state(result: &SimulationResult, dry_run: bool) -> State {
    if dry_run {
        return State::Planned;
    }
    for state in [
        State::Executed,
        State::StagedOnly,
        State::Unavailable,
        State::Unsupported,
        State::Partial,
        State::Failed,
        State::Interrupted,
    ] {
        if result.message.starts_with(&format!("[{}]", state.label())) {
            return state;
        }
    }
    if !result.success && result.technique_id == "T1562.001" && result.message.contains("muted") {
        State::Unsupported
    } else if result.success {
        State::Executed
    } else {
        State::Failed
    }
}

#[cfg(test)]
mod tests;
