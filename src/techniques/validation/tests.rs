//! Only inert commands and private filesystem fixtures are exercised here.
//! No attack technique execute() method is run (except side-effect-free dry run).
use super::*;
use std::fs;
use std::os::unix::fs::symlink;

fn fixture() -> (tempfile::TempDir, Workspace) {
    let temp = tempfile::tempdir().unwrap();
    let ws = Workspace::create(temp.path(), false).unwrap();
    (temp, ws)
}

#[test]
fn refuses_traversal_relative_parents_and_symlink_components() {
    let (temp, ws) = fixture();
    assert!(Workspace::create(Path::new("relative"), false).is_err());
    assert!(Workspace::create(&temp.path().join(".."), false).is_err());
    assert!(Workspace::create(&temp.path().join("."), false).is_err());
    symlink(temp.path(), temp.path().join("redirect")).unwrap();
    assert!(Workspace::create(&temp.path().join("redirect"), false).is_err());
    assert!(ws.create_file("../escape", b"x").is_err());
    assert!(ws.create_file("/tmp/not-a-relative-child", b"x").is_err());
    assert!(!temp.path().join("escape").exists());
}

#[test]
fn refuses_preexisting_targets_hardlinks_and_symlinks() {
    let (temp, ws) = fixture();
    ws.create_file("data/original", b"untouched").unwrap();
    assert!(ws.create_file("data/original", b"replace").is_err());
    let outside = temp.path().join("outside");
    fs::write(&outside, b"outside-safe").unwrap();
    symlink(&outside, ws.path.join("data/link")).unwrap();
    assert!(ws.overwrite("data/link", b"damage").is_err());
    fs::hard_link(&outside, ws.path.join("data/hard")).unwrap();
    assert!(ws.overwrite("data/hard", b"damage").is_err());
    assert_eq!(fs::read(outside).unwrap(), b"outside-safe");
    assert!(ws.rename("data/original", "data/link").is_err());
}

#[test]
fn identity_and_cleanup_refuse_forged_or_redirected_roots() {
    let (temp, ws) = fixture();
    let path = ws.path.clone();
    ws.overwrite("owner.json", b"{}").unwrap();
    assert!(Workspace::open(&path).is_err());
    assert!(evidence::cleanup(&[path.to_string_lossy().into_owned()]).is_err());
    let empty = temp
        .path()
        .join(format!("signalbench-lab-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir(&empty).unwrap();
    assert!(Workspace::open(&empty).is_err());
}

#[test]
fn cleanup_is_idempotent_and_preserves_evidence() {
    let (_temp, ws) = fixture();
    let root = ws.path.to_string_lossy().into_owned();
    let mut e = Evidence::new(ws, "TEST", "inert fixture").unwrap();
    e.workspace.create_file("data/file", b"fixture").unwrap();
    e.phase(
        "fixture",
        "create inert data",
        State::Executed,
        "fixture only",
    )
    .unwrap();
    e.finish(false, true).unwrap();
    evidence::cleanup(std::slice::from_ref(&root)).unwrap();
    evidence::cleanup(std::slice::from_ref(&root)).unwrap();
    let record: evidence::Record =
        serde_json::from_slice(&fs::read(Path::new(&root).join("evidence.json")).unwrap()).unwrap();
    assert_eq!(record.sensor_telemetry, "unverified");
    assert_eq!(record.cortex_alert, "unverified");
    assert_eq!(record.cleanup, "completed; evidence retained");
    assert_eq!(record.remaining_artifacts, ["owner.json", "evidence.json"]);
    assert!(!Path::new(&root).join("data").exists());
}

#[test]
fn cleanup_reports_symlink_refusal_and_retains_evidence() {
    let (temp, ws) = fixture();
    let root = ws.path.to_string_lossy().into_owned();
    let outside = temp.path().join("outside");
    fs::write(&outside, b"keep").unwrap();
    symlink(&outside, ws.path.join("data/link")).unwrap();
    let mut e = Evidence::new(ws, "TEST", "inert fixture").unwrap();
    e.finish(true, false).unwrap();
    assert!(evidence::cleanup(std::slice::from_ref(&root)).is_err());
    assert_eq!(fs::read(outside).unwrap(), b"keep");
    let record: evidence::Record =
        serde_json::from_slice(&fs::read(Path::new(&root).join("evidence.json")).unwrap()).unwrap();
    assert!(record.cleanup.starts_with("failed"));
    assert!(!record.remaining_artifacts.is_empty());
}

#[test]
fn interrupted_evidence_is_checkpointed() {
    let (_temp, ws) = fixture();
    let root = ws.path.clone();
    {
        let mut e = Evidence::new(ws, "TEST", "inert fixture").unwrap();
        e.phase(
            "pending",
            "inert fixture",
            State::Attempted,
            "not confirmed",
        )
        .unwrap();
    }
    let record: evidence::Record =
        serde_json::from_slice(&fs::read(root.join("evidence.json")).unwrap()).unwrap();
    assert_eq!(record.status, State::Interrupted);
    assert!(record.cleanup.contains("incomplete"));
}

/// S14's class: a run whose evidence could not be written returned an Err
/// and left its fixtures behind.
#[test]
fn a_run_that_ends_in_an_error_leaves_no_fixtures() {
    let (_temp, ws) = fixture();
    ws.create_file("data/victim.csv", b"synthetic").unwrap();
    let root = ws.path.to_string_lossy().into_owned();
    assert!(discard_data(&root).contains("was removed"));
    assert!(ws.path.is_dir() && !ws.path.join("data").exists());
    assert!(discard_data("/tmp/not-a-session").contains("still there"));
}

/// rc3 RA-3: an operation that failed because the disk was full was followed
/// by a record that failed too, and that way out left the fixtures.
#[tokio::test]
async fn a_record_that_cannot_be_written_during_the_run_leaves_no_fixtures() {
    let (_temp, ws) = fixture();
    let path = ws.path.clone();
    let root = path.to_string_lossy().into_owned();
    let evidence = Evidence::new(ws, "TEST", "inert fixture").unwrap();
    evidence.workspace.create_file("data/victim.csv", b"synthetic").unwrap();
    // From here on no record can take evidence.json's place
    fs::remove_file(path.join("evidence.json")).unwrap();
    fs::create_dir(path.join("evidence.json")).unwrap();
    let limit = Duration::from_secs(30);
    let run = Run { kind: Kind::Ransom, count: 3, concurrent: false, style: "systemd", limit, retained: false };
    let e = run.recorded(evidence, &root).await.unwrap_err();
    assert!(e.contains(&root) && e.contains("its data was removed"), "{e}");
    let mut left: Vec<_> = fs::read_dir(&path).unwrap().map(|f| f.unwrap().file_name()).collect();
    left.sort();
    assert_eq!(left, ["evidence.json", "owner.json"], "nor a part of a record");
}

#[tokio::test]
async fn missing_tools_nonzero_exits_and_partial_completion_are_distinct() {
    let (_temp, ws) = fixture();
    let mut e = Evidence::new(ws, "TEST", "inert fixture").unwrap();
    e.command(
        "missing",
        "/signalbench-test-binary-does-not-exist",
        &[],
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(e.record.phases[0].status, State::Unavailable);
    assert_eq!(e.record.phases[0].child_pid, None);
    e.command(
        "nonzero",
        "/bin/sh",
        &["-c", "exit 7"],
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(e.record.phases[1].status, State::Failed);
    assert_eq!(e.record.phases[1].exit_code, Some(7));
    assert!(e.record.phases[1].child_pid.is_some());
    e.command("zero", "/bin/sh", &["-c", "exit 0"], Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(e.finish(false, false).unwrap(), State::Partial);
}

#[tokio::test]
async fn exact_python_fixture_runs_in_isolation_and_cleans_up() {
    // Execute the exact harmless worker, not an attack technique: one private
    // marker file and loopback-only exchange. CI/test prerequisite: python3.
    let (_temp, ws) = fixture();
    let root = ws.path.to_string_lossy().into_owned();
    let mut e = Evidence::new(ws, "FIXTURE", "isolated Python fixture").unwrap();
    e.workspace
        .create_file("data/worker.py", PYTHON_WORKER.as_bytes())
        .unwrap();
    e.command(
        "worker",
        "python3",
        &["-I", "-S", "worker.py"],
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(
        e.record.phases[0].status,
        State::Executed,
        "{:?}",
        e.record.phases[0]
    );
    assert_eq!(e.record.phases[0].exit_code, Some(0));
    assert!(e.record.phases[0].child_pid.is_some());
    let marker = String::from_utf8(e.workspace.read("data/python-marker.txt").unwrap()).unwrap();
    assert!(marker.starts_with("loopback_marker_exchange=completed\nself_fd_count="));
    e.finish(false, false).unwrap();
    evidence::cleanup(&[root]).unwrap();
}

#[tokio::test]
async fn only_exact_voltron_context_fields_are_accepted() {
    let t = crate::techniques::get_technique_by_id_or_name("T1059.006").unwrap();
    let mut cfg = TechniqueConfig::default();
    for key in [
        "__voltron_role",
        "__voltron_target_ip",
        "__voltron_target_port",
    ] {
        cfg.parameters
            .insert(key.into(), "context-not-a-command".into());
    }
    assert!(t.execute(&cfg, true).await.is_ok());
    cfg.parameters
        .insert("__voltron_command".into(), "not permitted".into());
    assert!(t.execute(&cfg, true).await.is_err());
}

#[tokio::test]
async fn timeout_and_cancellation_kill_inert_child_groups() {
    let (_temp, ws) = fixture();
    let mut e = Evidence::new(ws, "TEST", "inert fixture").unwrap();
    e.command(
        "timeout",
        "/bin/sh",
        &["-c", "sleep 30"],
        Duration::from_millis(30),
    )
    .await
    .unwrap();
    let pid = e.record.phases[0].child_pid.unwrap();
    assert_eq!(e.record.phases[0].status, State::Failed);
    assert!(e.record.phases[0].reason.contains("timeout"));
    assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
    let cancelled = tokio::time::timeout(
        Duration::from_millis(30),
        e.command(
            "cancelled",
            "/bin/sh",
            &["-c", "sleep 30"],
            Duration::from_secs(30),
        ),
    )
    .await;
    assert!(cancelled.is_err());
    assert_eq!(e.record.phases[1].status, State::Attempted);
}

#[tokio::test]
async fn six_registry_entries_use_safe_metadata_and_dry_run() {
    let mut selected = 0;
    for t in crate::techniques::get_all_techniques() {
        if t.info()
            .parameters
            .iter()
            .any(|p| p.name == "workspace_parent")
        {
            selected += 1;
            assert_eq!(t.info().platforms, ["Linux"]);
            let result = t.execute(&TechniqueConfig::default(), true).await.unwrap();
            assert_eq!(result_state(&result, true), State::Planned);
            assert!(result.artifacts.is_empty());
            assert!(!result.cleanup_required);
        }
    }
    assert_eq!(selected, 6);
    let dns = crate::techniques::get_technique_by_id_or_name(
        "DNS reconnaissance or enumeration via DNSRecon",
    )
    .unwrap();
    assert!(!dns
        .info()
        .parameters
        .iter()
        .any(|p| p.name == "workspace_parent"));
}

#[tokio::test]
async fn legacy_parameters_and_service_activation_are_refused_before_writes() {
    let t = crate::techniques::get_technique_by_id_or_name("T1543").unwrap();
    let mut cfg = TechniqueConfig::default();
    cfg.parameters
        .insert("install_service".into(), "true".into());
    assert!(t
        .execute(&cfg, false)
        .await
        .unwrap_err()
        .contains("refused"));
    cfg.parameters.clear();
    cfg.parameters.insert("command".into(), "exit 0".into());
    assert!(t
        .execute(&cfg, true)
        .await
        .unwrap_err()
        .contains("no longer accepts"));
}

#[test]
fn staged_and_unsupported_states_are_not_execution() {
    let result = SimulationResult {
        technique_id: "T1543".into(),
        success: true,
        message: "[STAGED_ONLY] fixture".into(),
        artifacts: vec![],
        cleanup_required: false,
    };
    assert_eq!(result_state(&result, false), State::StagedOnly);
    let muted = SimulationResult {
        technique_id: "T1562.001".into(),
        success: false,
        message: "muted; no action".into(),
        artifacts: vec![],
        cleanup_required: false,
    };
    assert_eq!(result_state(&muted, false), State::Unsupported);
    assert_eq!(evidence::aggregate(&[], true), State::Unsupported);
}

#[test]
fn child_path_symlink_ancestors_and_system_parents_are_refused() {
    let (temp, ws) = fixture();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, ws.path.join("data/redirect")).unwrap();
    assert!(ws.create_file("data/redirect/escaped", b"no").is_err());
    assert!(!outside.join("escaped").exists());
    for parent in ["/", "/etc", "/proc", "/sys", "/dev", "/usr/lib"] {
        assert!(Workspace::create(Path::new(parent), false).is_err());
    }
}

#[test]
fn explicit_disk_selection_refuses_other_filesystem_types_before_creating_data() {
    let (temp, ws) = fixture();
    let result = Workspace::create(temp.path(), true);
    if matches!(ws.filesystem, 0xef53 | 0x58465342 | 0x9123683e) {
        assert!(result.is_ok());
    } else {
        assert!(result.err().unwrap().to_string().contains("requires ext4"));
    }
}
