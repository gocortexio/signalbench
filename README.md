<div align="center">
  <img src="assets/signalbench-logo.png" alt="SignalBench Logo" width="240"/>
</div>

# SignalBench v1.11.1: Please Do Not Stop the PLC (feat. ATT&CK for ICS + Malware Check-ins to Sinkhole)

Endpoint Telemetry Generator from GoCortex.io

A Rust-based application for Linux that generates endpoint telemetry aligned with MITRE ATT&CK techniques for security analytics, research, and training environments.

## Overview

SignalBench enables security professionals to generate realistic endpoint telemetry patterns for analytics development, research, and training scenarios. It implements multiple techniques from the MITRE ATT&CK framework across categories including persistence, privilege escalation, defence evasion, credential access, discovery, lateral movement, collection, impact, command and control, and exfiltration.

### MITRE ATT&CK Enterprise and ATT&CK for ICS

Every technique names the ATT&CK matrix it belongs to: [Enterprise](https://attack.mitre.org/matrices/enterprise/) or [ICS](https://attack.mitre.org/matrices/ics/). `signalbench list` prints a **MITRE ATT&CK ENTERPRISE** section and a **MITRE ATT&CK FOR ICS** section, each grouped by category with the same grep-friendly lines as before (`  <ID> | <Name> | Platforms: <P>`). There are 37 ATT&CK for ICS techniques. 19 of them speak real S7comm and Modbus/TCP with Schneider's UMAS to the sinkhole, a responder that answers as a Siemens S7-300 and a Modicon M580 would -- discovery, operating mode, points and tags, process monitoring, I/O image, program upload, parameter and output writes, STOP/start, restart and program download, every change put back in the same connection. The other 18 are the commands of IEC 60870-5-104, IEC 61850 MMS, DNP3, EtherNet/IP, PCOM and TriStation, more Modbus/TCP, controllers' web pages and default logins, and eight simulations of malware and published attacks by their network traffic, such as Industroyer and TRITON (see Features and [docs/TECHNIQUES.md](docs/TECHNIQUES.md#attck-for-ics)).

`category` and `ALL_CAPS` select from Enterprise unless `--matrix ics` or `--matrix all` is given (ICS tactic names such as `discovery` and `collection` are Enterprise category names too; `ics-discovery` and `ics-collection`, as `list` prints them, always mean the ICS ones), and `run` looks a name, ID or slug up in Enterprise first, so an ICS technique whose name or ID an Enterprise technique also has runs only with `--matrix ics` (one whose name, ID and slug are its own is found by `run` without it, and never by `category` or `ALL_CAPS` unless `--matrix ics`, `--matrix all` or an `ics-` category name is given). The matrix is never inferred from an ID: ATT&CK for ICS numbers T08xx techniques but also T1691-T1695 and T1701.

**ICS target guard.** ICS techniques send industrial protocol requests (writes, PLC STOP/start, program download) that are harmless only because a sinkhole answers them. Like the destructive-write guard, the ICS target guard (`safety::ics_target`) is not overridable by `--force`, `ALL_CAPS` or any parameter: ICS traffic goes only to its service's sinkhole name (`s7.signalbench.sigre.xyz` for S7comm, `sinkhole.signalbench.sigre.xyz` for Modbus and other bare-address services), resolved through the system resolver, or to a Voltron peer named by an authenticated hive dispatch (on the port its dispatch names: the service's own or the Voltron device's fallback, such as 10102 for S7comm and 5020 for Modbus). A literal IP or any other host from `--config` is refused, and there is no fallback address: a name that does not resolve is an error. The name is taken from `/etc/hosts` when it is listed there, and otherwise asked of DNS as an absolute name, so a resolver `search` domain can never substitute another host; the third-party fallback sinkhole is refused in any form (IPv4, IPv4-mapped IPv6 or NAT64). A name that resolves to a private, loopback or link-local address is refused too, so a forged DNS answer cannot point it at a real PLC: for a lab, add the names to `/etc/hosts` and name your sinkhole's address in the environment, `sudo env SIGNALBENCH_ICS_LAB_SINKHOLE=10.0.0.66 signalbench ...` ([details](docs/TECHNIQUES.md#a-lab-sinkhole-for-ics)); no flag, parameter or `--config` replaces it. Every request is decoded before it is sent, whatever its protocol: reads go out through one call, and writes, PLC STOP/start, downloads, uploads, password requests and the UMAS PLC reservation only through the logged state-change call, which refuses a label the request contradicts. ICS techniques live in their own module (`src/techniques/ics/`), and a test refuses any socket, process or other way round the guard there.

### Important: Telemetry Generation Design

SignalBench executes actual OS commands that emulate technique-aligned activity patterns whilst remaining safe and non-destructive. This design generates realistic telemetry for security analytics:

- Activities perform real actions (network operations, file manipulation, process injection, etc.)
- Each technique executes commands that generate observable endpoint signals
- Activities are designed to be controlled and limited to avoid actual compromise
- Cleanup undoes what a technique changed, however the run ends: Ctrl-C, SIGTERM, a dropped SSH session (SIGHUP), or an error inside a technique; one that cannot put something back says so, keeps the backup and exits non-zero. Left on purpose: the `/tmp/signalbench-lab-<id>/` evidence of the contained validations, and kernel modules a technique caused to load (AF_ALG for T1068.004) until the next reboot. SIGKILL or a power cut leaves what the run had changed
- Port 22 of the sinkhole is never touched: it is that server's own SSH, not a test service. The port scans leave it out, and a parameter that names it is refused
- Safe beside other users: run as root, SignalBench works in new private directories with a random suffix (`/tmp/<name>_<random>/`), creates every file owner-only (umask 077), refuses a log or output path where something already is, and drops PATH directories that another user could change. **Do not run 1.8.7 or earlier as root on a host with other users.** The release notes of 1.11.1 say how to check a host where that was done
- Real data stays on the host, but it is copied there: as root, T1119, T1003.008, T1003.001 and T1003.007 stage real credentials (password hashes, keys, process memory) in those private directories until cleanup. `--no-cleanup` keeps them

### Simulation-Aware Environment Notice

Many modern security products are simulation-aware and may not generate alerts for research tools by design. This tool is intended for controlled lab environments, analytics development, and training scenarios.

## Voltron Mode - Multi-Host Attack Simulation

### What is Voltron Mode?

Voltron Mode transforms SignalBench from a single-host telemetry generator into a multi-host attack simulation platform. Techniques requiring lateral movement, network-based command and control, or distributed operations can now execute across actual networked systems, generating authentic cross-host telemetry.

### Architecture

- Server: Coordinator running on TCP 0.0.0.0:16969 with encrypted JSON-RPC 2.0 protocol
- Clients: Endpoint nodes executing techniques on command
- Control channel security (Voltron protocol v2): both ends prove the pre-shared key (PSK) during the handshake, session keys are derived per connection and per direction from the PSK and a fresh random nonce from each end, and every JSON-RPC message travels in a ChaCha20-Poly1305 frame that is accepted only in sequence
- Journal: SQLite database tracking execution state for crash recovery
- Dual-Plane: Control channel (TCP 16969) plus native protocol ports (SSH 2222, VNC 5900, the ICS device's S7comm 102 or 10102 and Modbus/TCP 502 or 5020, etc.)

### The Target: the Sinkhole, or a Peer

`voltron run` attacks the SignalBench sinkhole unless you name a victim:

```bash
# The default: client1 runs the technique against the sinkhole, exactly as `signalbench run` does
signalbench voltron run --server 192.168.1.10 --technique T0858-S7 --attacker client1

# The explicit choice: client1 attacks the peer client2, peer to peer
signalbench voltron run --server 192.168.1.10 --technique T0858-S7 --attacker client1 --victim client2
```

- Without `--victim`: each attacker runs the technique as it runs standalone, against the sinkhole's names (or on itself, for a technique that sends nothing). Two log in to the attacker's own sshd, as the sinkhole has no SSH service: T1110.002 (SSH brute force, `127.0.0.1:22` unless you give `target_host`) and T1021.004 (`127.0.0.1:22`). T1105 and T1059 download their test file from its own host unless you give another, T1105.001 asks `github.com` for repositories that do not exist, and T1016 (DNSRecon) only looks up names, under `simonsigre.com` unless you give a `domain`. T1021.005-PROTO holds its VNC session, both uploads included, with `sinkhole.signalbench.sigre.xyz:5900`; T1021.004-PROTO tries port 2222 there, where the sinkhole has no service today, and reports that nothing answered. Neither uses a fallback address
- With `--victim`: only the 37 ICS techniques, T1110.001-S7, T1071.005-MQTT, T1071.005-IOCONTROL, the nine malware check-ins (T1071-IOC-HAVEX to T1071-IOC-HADES), T1021.004-PROTO, T1021.005-PROTO and T1021.005 can attack a peer. Any other technique is refused before anything runs: drop `--victim` to use it. So are an attacker and a victim that are one client or one address, and a victim beside another target in `--params` (`target_host`)
- `--attacker client1,client2,client3`: one dispatch and one outcome each; with `--victim` one after another, as a victim serves one attacker at a time
- `voltron run` waits for every outcome, prints its status and reason, and exits 0 only when all succeeded (FLOW PROVEN, for a peer). It gives up on a result after 600 s and on a verdict after 240 s, and says so; `--no-wait` returns once dispatched
- `--params '{"target_host": "10.0.0.5", "target_port": 3390}'`: each value is text, a number, true or false. Anything else is refused before anything runs, never dropped
- The target (`target: sinkhole`, `target: peer client2`, or the host your `--params` name) is in `voltron run`'s output, the server's log, the journal and `voltron formed`, which also shows the reason of a failure
- A client that loses its connection to the server while a technique runs keeps the result and delivers it when it is back, also after a server restart. One that does not return within 20 seconds (45 after a server restart) has its dispatches settled with that reason; a result that still comes later settles them again

### Current Capabilities

Peer to peer, with a victim named: the hive only coordinates; the technique's traffic goes straight from the attacker to the victim. For the techniques below the hive dispatches the victim first (with the attacker's address); the victim listens on its own address on the hive's network, never on every address, serves one connection, or as many as the technique opens, from the attacker's IP alone (any other is closed unread and recorded) for at most 120 s, or 180 s for a technique with several or over UDP, and says when it listens; only then is the attacker dispatched. Both ends report what they sent, received and served, and the hive gives a verdict, which `voltron run` waits for (exit status 0 only for FLOW PROVEN)

T1021.004-PROTO - SSH-like exchange on port 2222
- Real SSH version lines (`SSH-2.0-SignalBench_SSH_1.0`, `SSH-2.0-SignalBench_Client_1.0`), then no SSH: 256 zero bytes each way where the key exchange would be, and cleartext lines (`password authentication`, command names, `Shell output data`) for 45 seconds
- No key exchange, authentication, encryption, channels or tunnels, and no command is run: it shows whether a sensor or a firewall sees SSH banners on a non-standard port and cleartext that is not SSH behind them

T1021.005-PROTO - VNC Remote Desktop on port 5900
- RFB 3.8 (RFC 6143): VNC Authentication, ServerInit, a framebuffer update for each request, pointer events, for 45 seconds
- TightVNC file transfer messages (132-133): uploads gocortex.sh (8 KB) and ssigre-malware.bin (24 KB); the victim counts and hashes them, and never writes or runs them

T1021.005 - VNC viewer session on port 5900 (`vnc_port`, or 5900 + `display`)
- With a victim, the viewer session of the standalone run (see below) at the victim, which serves it; no `vncviewer` is started there

These three are FLOW PROVEN only when both ends report the same connection, the victim read every message the attacker sent and the session came to its end -- and, for T1021.005-PROTO, both files arrived whole (names, sizes and SHA-256 as sent); otherwise NOT PROVEN with the reason

The nine malware check-ins (T1071-IOC-HAVEX to T1071-IOC-HADES) - HTTP between two endpoints
- Without a victim they go to the sinkhole, as standalone. `voltron run -t T1071-IOC-STUXNET -a <attacker> -v <victim>` sends the same requests, byte for byte, in the same order and a second apart, to the victim, which answers them as the sinkhole does; the published names stay text in the Host header, and the check request goes before them
- Its device listens on 80, or 10080 when it may not bind that, and serves, confirms and reports like the devices below: nothing is sent on a connection that it has not confirmed, so a proxy or a port forward on the path that takes one gets no byte of a request. FLOW PROVEN only when every request was answered with the device's own page; a firewall that stops one of them makes it NOT PROVEN, and the reason names it. Server and both clients must be 1.11.1 or later: the server refuses the run when one of the clients is older, and names it; nothing is sent

Every other Enterprise technique, T1071-IOC-HTTP and T1567.002-SP among them, has no peer half and refuses `--victim`; without it, it runs on the attacker as it does standalone (T1021.001 goes to the sinkhole)

The 37 ATT&CK for ICS techniques, and T1110.001-S7, T1071.005-MQTT and T1071.005-IOCONTROL - IT-to-OT between two endpoints
- `voltron run -t T0858-S7 -a <attacker> -v <victim>` (any of them): the victim answers as the sinkhole does, reply for reply -- as a SIMATIC S7-300 CPU 315-2 PN/DP, a Modicon M580, an IEC 104 remote terminal unit, an IEC 61850 relay, a DNP3 outstation, a proxy, a ControlLogix, a Unitronics Vision, three web servers, an SEL-2032 or an MQTT broker -- or as a Triconex safety controller, which the sinkhole does not (T1692.001-TRISTATION and -TRITON, UDP); and the attacker runs the technique at the victim's address, over the network between them
- The hive dispatches only when both ends are connected, and the victim first (with the attacker's address); its device listens on its own address on the hive's network, on 102 / 502 / 2404 / 20000 / 3128 / 44818 / 20256 / 80 / 21 / 23 / 1883, and UDP 1502, when it may bind them and otherwise on 10102 (10103 for IEC 61850) / 5020 / 12404 / 12000 / 13128 / 14818 / 12256 / 10080 / 10021 / 10023 / 11883, and UDP 11502, and says so; only then is the attacker dispatched, with that port
- Two hosts, no NAT between the victim and the hive: a dispatch whose ends are one client or one address is refused, and the attacker is never sent to an address the device does not listen on
- Nothing is sent before the victim's device has confirmed the attacker's connection: the attacker connects and waits, silent, until the device has said over the control channel that it accepted that very connection, addresses and ports; without that within 10 seconds it closes the connection and the dispatch is NOT PROVEN. So a victim that forwards 102 or 502 to other equipment (an OT gateway, a jump host or a container host with a DNAT rule) is safe to name by mistake: no PLC STOP, no write and no other byte of the technique reaches the controller behind it. The bare TCP connection, opened and closed, still does. This needs 1.11.1 or later at the server and at every client; nothing turns it off
- The device serves one connection, or as many as the technique opens (T1692.001-IEC104: three; T1692.001-INDUSTROYER: five, over three services; T0888-WEB: 23; T1110.001-S7: 60), each confirmed before its first byte, from the attacker's IP alone (any other is closed unread and recorded), every read and write bounded, for at most 120 s (180 s for a technique with several, or over UDP)
- Both ends report their evidence (the device's: who connected, each operation served, the state changes, the sources refused; the attacker's: its connection, the changes sent and put back, what it read) and the hive journals them and gives a verdict: FLOW PROVEN only when the device saw the attacker's IP connect and served it and the attacker got a valid answer to every request from the victim's IP, on 102 / 502 (a firewall that opens the session and stops one command gives NOT PROVEN); FLOW PROVEN ON FALLBACK PORT when that held on 10102 / 5020 only (the path on the service's port was not tested); otherwise NOT PROVEN with the reason. `voltron run` waits for it and prints both reports (exit status 0 only for FLOW PROVEN); `voltron formed` lists recent dispatches with their verdicts

### Getting Started with Voltron Mode

1. Generate Pre-Shared Key
```bash
# On server host
signalbench voltron keygen --output voltron.key

# Copy voltron.key to all client hosts
scp voltron.key user@client1:/path/to/voltron.key
scp voltron.key user@client2:/path/to/voltron.key
```

2. Start Server
```bash
# On server host
signalbench voltron server      # in a directory only you can write to: it keeps its journal, voltron.db, there

# Server listens on 0.0.0.0:16969
# Displays fingerprint for verification
# Monitors client connections and technique execution
```

3. Connect Clients
```bash
# On each client host
signalbench voltron client --server 192.168.1.10:16969

# Clients register with server
# Send heartbeat every 30 seconds
# Execute techniques on demand
# Reconnect with backoff (1-30 s) if the server goes away. If the key or the
# Voltron protocol version does not match the server's, or the server runs
# 1.8.7 or earlier, log why on every attempt and retry every 30 s, so the
# client joins once the server is fixed
```

4. Check Formation Status
```bash
# From any host with network access to server
signalbench voltron formed --server 192.168.1.10:16969

# Displays connected clients, versions, status, last seen times
```

5. Execute Distributed Techniques
```bash
# Against the sinkhole (no victim named: the default), on two clients
signalbench voltron run --server 192.168.1.10 --technique T1021.005-PROTO --attacker client1,client2

# SSH-like exchange (attacker -> victim), then the verdict
signalbench voltron run --server 192.168.1.10 --technique T1021.004-PROTO --attacker client1 --victim client2

# VNC remote desktop with file transfer, then the verdict
signalbench voltron run --server 192.168.1.10 --technique T1021.005-PROTO --attacker client1 --victim client2

# ATT&CK for ICS, IT-to-OT: client2 answers as a PLC would, client1 stops and restarts it; waits for the verdict
signalbench voltron run --server 192.168.1.10 --technique T0858-S7 --attacker client1 --victim client2
```

Both clients must join the hive by its network address (`--server 192.168.1.10:16969`, not `127.0.0.1`), so the hive knows each one's address on the other's network, and be two hosts: a peer-to-peer dispatch whose attacker and victim are one client, or one address, is refused. Run the same build on every host: the hive refuses a peer-to-peer dispatch when either client is too old to confirm the connection before the technique is sent. `--technique` takes the technique's ID or its name; the verdict judges the port by the technique it names. Run the victim's client as root (or with CAP_NET_BIND_SERVICE) so its device can listen on 102 / 502; on 10102 / 5020 the verdict is FLOW PROVEN ON FALLBACK PORT.

6. List Voltron-Compatible Techniques
```bash
# Show all techniques including Voltron-specific implementations
signalbench voltron list
```

### Security Considerations

- Controlled Environments Only: Voltron Mode is designed for isolated lab environments
- Pre-Shared Keys: Every connection to the server is mutually authenticated with the PSK before any message is accepted. Each end sends an HMAC-SHA256 proof over the handshake transcript (both random nonces and the protocol version); a peer holding a different key is rejected during the handshake on both ends, and a recorded session cannot be replayed to authenticate or to dispatch a technique. Any host holding the key is trusted: it can register under any hostname and dispatch any technique, so keep the key file private. keygen writes a new file, yours and mode 0600, and refuses a directory where another user could replace it. A key file that others can write to, or that belongs to another user, is refused (the caller's own is taken under `sudo`); one that others can read is loaded with a warning on every start
- Journal: a restarted server sends what its journal holds to the clients, so the server refuses a journal another user could have planted or changed: one that others can write to or that is not yours (or root's, or that of the user who ran `sudo`), the `-journal`, `-wal` or `-shm` file beside it likewise, and any journal in a directory others can write to, /tmp included. Start the server in a directory of your own, or name a journal in one with `--journal`. A journal that everyone could read becomes mode 0600
- Hostnames: each client needs its own. When two hosts join under one hostname (cloned VMs, `localhost`), the server warns and refuses every dispatch to that name while both are connected; start each client with `--hostname <name>`
- Encryption: ChaCha20-Poly1305 AEAD on the control channel (TCP 16969), with a separate HKDF-SHA256 key for each direction of each connection; a replayed, reordered or skipped frame closes the connection. Technique traffic between peers (SSH 2222, VNC 5900 and so on) uses the technique's own protocol and is not wrapped in this encryption
- Limits: The server gives a connection 10 seconds to complete the handshake and closes an authenticated connection that sends nothing for 90 seconds (clients send a heartbeat every 30). A client silent for over 60 seconds is listed as Timeout and gets no techniques until its next heartbeat, which makes it Connected and reachable again. The server holds at most 256 connections, 64 of them still in the handshake (8 per source address; one more from that address takes the slot of its own oldest, so silent connections cannot hold it shut to the endpoint behind it). When those 64 are taken, a connection from an address holding fewer takes the oldest slot of the address holding the most, but never one from an address a peer has already authenticated from (the server remembers up to 1,024 such addresses until it restarts); connections over a limit are otherwise refused at once. So a flood of unauthenticated connections cannot keep out an endpoint that has joined before, but an address that has never authenticated (a new endpoint's first join, or any endpoint right after the server restarts) can still be kept out by a flood from more source addresses than there are handshake slots, for as long as it lasts. Every frame is capped at 1 MiB before it is read: a reply that would not fit comes back as an error, and `run` and `formed` wait at most 30 seconds for their reply
- Compatibility: Voltron protocol v2 (SignalBench 1.11.1) is not wire-compatible with SignalBench 1.8.7 and earlier. A 1.8.7 client cannot join a v2 server and a v2 client cannot join a 1.8.7 server; the newer end reports it at once with an error naming the older release. `run` and `formed` then exit; `voltron client` logs the error on every attempt and retries every 30 seconds, so it joins once the server is upgraded. Run the same version, 1.11.1, on the server and on every client
- ICS device: an ICS dispatch's victim listens only for the attacker the hive named, on its own address, for one connection and at most 120 seconds (for a technique that opens several, for that many and at most 180 seconds; also 180 over UDP); it answers as the sinkhole does. The attacker is sent only to the address and port the device listens on (never through NAT to whatever answers at the address the hive sees), and only an attacker whose client registered that it goes to the dispatched port (the `ics-dispatch-port` capability) is sent at all: a client that ignored the port would go to 102 / 502, to whatever holds that port when the device fell back to 10102 / 5020, so the hive refuses the dispatch before the victim is told anything
- Confirmed connection: a host can forward a port in its kernel (a DNAT rule: an OT gateway, a jump host, a container host), and a victim's device listens there all the same while the attacker's connection goes past it to the equipment behind. So the attacker sends nothing until the victim's device has said, through the server, which connection it accepted, and that is its own: source address and port, destination address and port. No word within 10 seconds, or word of another connection: it is closed with nothing sent, the technique fails, the verdict is NOT PROVEN and says where to look (first the NAT rules, `iptables -t nat -S` and `nft list ruleset`, on the victim, on the attacker and on the path), and the victim's device is stopped at once. No parameter, `--force`, `--config` or environment variable turns it off. It covers every technique that takes `--victim`, and needs 1.11.1 or later at the server and at both clients: a client registers that it does this (the `confirmed-connection` capability), and the server refuses the dispatch, before the victim is told anything, when either end does not; an attacker whose server passes no confirmation on hears none and sends nothing. What it does not cover: the TCP connection itself still reaches whatever the port is forwarded to, and its device may log it. An attacker behind source NAT, whose connection arrives with another address or port, is refused likewise, as is one that reaches the victim from another interface than the server: the victim's report lists the address its device refused
- SSH-like and VNC victims (T1021.004-PROTO, T1021.005-PROTO, T1021.005): the same listener with other sessions, and the same confirmation first; T1021.005 starts no vncviewer at a victim, as that would open a connection nobody confirms; there is no fallback port, so a port in use is reported and nothing else is taken; every read is bounded, uploads are capped at 1 MiB and never stored
- Where traffic goes: with `--victim`, only between the two registered peers named; without it, where the technique goes standalone, which is the SignalBench sinkhole by default. In a lab with no internet, point the sinkhole's names at a lab sinkhole in `/etc/hosts`; the ICS techniques take a private address only from an attacker's client started with `SIGNALBENCH_ICS_LAB_SINKHOLE=<that address>` ([details](docs/TECHNIQUES.md#a-lab-sinkhole-for-ics))
- Reversibility: a client cleans up what it ran however the run ends, the hive's abort and a Ctrl-C at the client included. A Ctrl-C stops an ICS device at once, finishes and cleans up what the client is running, and sends the results to the server before it exits

## Features

### Telemetry Coverage

129 techniques -- 92 ATT&CK Enterprise and 37 ATT&CK for ICS -- across:

- Discovery: System/network reconnaissance, security tool detection, user/group enumeration
- Credential Access: Memory dumping, keylogging, credential-file searches (T1552.001, on synthetic files), password hash extraction, password guessing at an S7 controller (T1110.001-S7: 60 S7comm passwords, all refused)
- Privilege Escalation: SUID binaries, sudo manipulation, local account creation, kernel exploits (T1068.001 CVE-2024-1086 nftables, T1068.002 CVE-2025-38352 POSIX timer race, T1068.003 CVE-2025-40190 ext4 xattr, T1068.004 CVE-2026-31431 Copy Fail AF_ALG page-cache write primitive with Phase 3 behavioural tail: curl-staged copy.fail fetch pinned to sinkhole + setsid su correlated lineage); T1548.003, T1548.001 and T1068.001-.003 end with an EUID check: a child process, then `[VERIFIED] EUID=0` or `[UNVERIFIED] EUID=N`, and `[CRITICAL] Privilege escalation VERIFIED` only when SignalBench was not root to begin with (as root the line says "was already root -- no escalation")
- Defence Evasion: PATH hijacking, audit log manipulation, command history clearing, process masquerading, web shells, io_uring syscall-less recon and C2 (T1106-IOURING: RingReaper pattern -- five real post-exploitation ops driven entirely through io_uring SQEs so syscall-hooking EDR sensors see none of it; doubles as an XDR io_uring coverage test)
- Execution: Shell and Python scripts (T1059.004, T1059.006: fixed benign ones, no reverse shell), command interpreter abuse and tool downloads (T1059), uncommon binaries
- Command and Control: Port knocking, DNS tunnelling, ICMP beaconing, tool transfer, C2 framework profiling split across five independent techniques (T1071-IOC-HTTP: HTTP beaconing for 10 frameworks and a web shell probe; T1071-IOC-STRATUM: Stratum v1 mining sessions; T1071-IOC-ASYNCRAT: TLS handshake CN=AsyncRAT Server; T1071-IOC-DNS: raw UDP/53 dnscat2 and Cobalt Strike beacon probes + T1048-style 120-query DNS exfil burst; T1572-SOFTETHER: SoftEther / PacketiX VPN protocol tunneling -- 9 HTTPS PACK exchanges on port 992, Palo Alto App-ID softether-vpn); all five run together via `signalbench suite c2-framework-profiling`; malware check-ins over HTTP to the sinkhole's port 80, one technique for each threat with every method known for it, 19 requests in all, then 19 more with the servers the malware itself used named in the Host header, as text to the same sinkhole and only after a check request (T1071-IOC-HAVEX, T1071-IOC-STUXNET, T1071-IOC-BLACKENERGY, T1071-IOC-TELEBOTS, T1071-IOC-DRAGONFLY, T1071-IOC-VPNFILTER, T1071-IOC-VOLTTYPHOON, T1071-IOC-KAPEKA, and T1071-IOC-HADES, which is not an OT threat), all nine via `signalbench suite ot-malware-check-ins`, or each from one SignalBench host to another with `voltron run -v <victim>`; MQTT, as any client speaks it (T1071.005-MQTT) and as the IOCONTROL malware does (T1071.005-IOCONTROL: two orders received and answered with made-up text, none run)
- Exfiltration: Network protocols, DNS tunnelling, ICMP data transfer, SharePoint/OneDrive chunked upload exfiltration (T1567.002-SP: 10 HTTPS requests across two *.sharepoint.com tenant sessions, 256 KB synthetic payload, CASB/DLP trigger)
- Lateral Movement: RDP (T1021.001: an NLA login attempt as xfreerdp makes it against the sinkhole's RDP service -- X.224 with a `Cookie: mstshash=` routing cookie, TLS, CredSSP with NTLM, refused with STATUS_LOGON_FAILURE; the NTLM proofs are random, so it cannot log in anywhere), SSH (T1021.004), VNC (T1021.005: a real RFB 3.8 viewer session against the sinkhole's VNC service -- VNC Authentication with a lab password, ClientInit, framebuffer update requests), an SSH-like exchange between two hosts -- SSH version lines on port 2222, then cleartext that is not SSH (T1021.004-PROTO) -- and RFB/VNC per RFC 6143 with TightVNC file uploads between two hosts (T1021.005-PROTO); the two PROTO techniques are peer to peer under Voltron with a victim named, and go to the sinkhole otherwise; `list`, `category` and `ALL_CAPS` leave them out
- Persistence: Cron jobs, startup scripts, SSH keys, web shell files, systemd service files (T1543: staged, never installed)
- Collection: Automated collection of sensitive files from known directories into a private archive (T1119)
- Impact: Resource hijacking, file deletion, anti-forensics
- Software: BPFDoor/Symbiote-class fileless ELF execution via memfd_create + fexecve (S1161); PACEMAKER healthcare device simulation (S1109)
- ICS (MITRE ATT&CK for ICS, `--matrix ics`): to the sinkhole, a responder that answers each protocol as a real device would: S7comm as Snap7 and TIA Portal speak it, answered as by a SIMATIC S7-300 CPU 315-2 PN/DP (`s7.signalbench.sigre.xyz:102`) -- T0888-S7 identification (SZL 0x0011/0x001C), T0868-S7 operating mode (SZL 0x0424), T0861-S7 blocks and block information, T0801-S7 process values polled, T0877-S7 process images, T0845-S7 OB1 upload, T0836-S7 a DB set point written and put back, T1692.001-S7 outputs commanded and put back, T0858-S7 PLC STOP and warm restart, T0816-S7 STOP and cold restart with the diagnostic buffer read back, T0843.003-S7 (Program Append) a benign DB added to the running program in TIA's exchange (the CPU's own 0x1B/0x1C jobs answered), inserted and deleted again (never over a DB99 the CPU has); Modbus/TCP and UMAS, answered as by a Modicon M580 (`sinkhole.signalbench.sigre.xyz:502`) -- T0888-MODBUS (FC 2B/0E, FC 11, UMAS READ_ID), T0868-MODBUS (UMAS READ_PLC_INFO, a scanning program), T0861-MODBUS (project info, project memory, the register and coil map), T0801-MODBUS, T0877-MODBUS, T0836-MODBUS (FC 06/10 set points, put back), T1692.001-MODBUS (FC 05/0F coils, put back), T0858-MODBUS (INIT_COMM and the UMAS reservation, then STOP_PLC and START_PLC only if the program is seen scanning, the reservation released); IEC 60870-5-104, as by a remote terminal unit (`sinkhole.signalbench.sigre.xyz:2404`) -- T1692.001-IEC104 (interrogations, the clock set, outputs and a breaker switched with single and double commands, select before execute, and put back); IEC 61850 MMS, as by a protection relay (102) -- T1692.001-MMS (names listed, switches read, opened and put back); DNP3, as by an outstation (20000) -- T1692.001-DNP3 (reads, a breaker tripped, the application stopped, warm and cold restart, unsolicited reports, a scan and a broadcast); EtherNet/IP, as by a ControlLogix (44818) -- T1692.001-ENIP (a tag written and put back, the controller stopped, started and reset); PCOM, as by a Unitronics Vision (20256) -- T1692.001-PCOM (an integer written and put back, the controller stopped and started); more Modbus/TCP -- T0846-MODBUS (every unit number asked, registers and functions that do not exist) and T0816-MODBUS (FC 08: counters cleared, communications restarted, listen-only mode forced); controllers' web pages (80) -- T0888-WEB (23 pages of a Rockwell controller, an SEL device and a Siemens S7-1200); the default logins of an SEL device (21, 23) -- T1694.001-SEL (FTP and Telnet, no file goes over); TriStation, UDP 1502, only between two Voltron clients -- T1692.001-TRISTATION (a safety controller's status, a download change, halt and run); and eight simulations of malware and published attacks by their network traffic, each its own technique -- T1692.001-INDUSTROYER (its IEC 104, IEC 61850 and proxy check-in methods: 2404, 102, 3128), T1692.001-INDUSTROYER2 (two stations' breakers opened every 3 s, 48 s), T1692.001-COSMICENERGY (LIGHTWORK's single commands and clock synchronisation), T0836-FROSTYGOOP (Modbus reads and writes to unit 254), T0858-CYBERAV3NGERS (a Unitronics controller written, stopped and started), T1692.001-FORESCOUT (the attack on Forescout's decoy: a Modbus sweep, coils, S7comm), T0858-POLAND (eight ports swept, then an S7 PLC STOP) and T1692.001-TRITON (TriStation, only between two Voltron clients). Only the ICS target guard's destinations, never another host; `--dry-run` sends nothing; suites `ics-s7-attack-chain`, `ics-modbus-attack-chain`, `ics-protocol-flows` (the protocols' own commands) and `ics-named-attacks` (the malware and the published attacks); under Voltron (`voltron run -t <ICS ID> -a <attacker> -v <victim>`) the victim answers the attacker as the sinkhole would and the hive says whether the IT-to-OT flow is proven
- Container Escape: Docker socket abuse (T1611-SOCK), privileged container breakout (T1611-PRIV), sensitive mount exploitation (T1611-MOUNT), cgroup escape (T1611-CGROUP), kernel module loading (T1611-MODULE), container reconnaissance (T1611-RECON), PID namespace escape (T1611-PIDNS), SUID binary exploitation (T1611-SUID), chroot breakout (T1611-BREAKOUT), kernel CVE checks (T1611-CVE), namespace escape (T1611-NS), RunC masked path escape (T1611.012), RunC console escape (T1611.013), RunC procfs escape (T1611.014)

#### Container Escape Host Access Verification

T1611-SOCK, T1611-PRIV, T1611-MOUNT, T1611-CGROUP, and T1611-PIDNS each
exercise host-side access after attempting their escape and emit consistent
verification markers in the log stream:

- `[T1611-XXXX] [VERIFIED] <evidence>` - host-side action succeeded.
- `[T1611-XXXX] [UNVERIFIED] <evidence>` - escape primitive ran but the
  follow-up host-access probe did not confirm host reach.
- `[T1611-XXXX] [CRITICAL] Host filesystem access VERIFIED: <evidence>` -
  emitted alongside `[VERIFIED]` for the four filesystem/process escapes
  (SOCK reads `/host/etc/shadow` looking for a `root:` line; PRIV reads
  `/proc/1/comm` via nsenter and requires it to match a known host init
  name like `systemd`/`init`; MOUNT reads `/etc/machine-id` through the
  chroot and requires it to differ from the container's own machine-id;
  CGROUP polls the release_agent marker for up to 10 s; PIDNS checks
  `/proc/1/comm` and `/proc/1/cmdline` against a host-init baseline
  combined with a visible-PID count above 50). From inside a container it
  is the highest-confidence post-escape signal. On a plain host the checks
  succeed as well, with nothing escaped: there the result message says
  "Host, not a container: escape verdict not applicable".

Successful verifications always emit an explicit `[VERIFIED]` line first;
the `[CRITICAL] Host filesystem access VERIFIED` line is added immediately
afterwards for the four filesystem/process escapes (and PIDNS) so SIEM
rules can key on either marker.

Cleanup runs unchanged regardless of the verification outcome, and dry-run
mode describes each verification step without performing it.

Network techniques target external addresses by default for realistic telemetry: T1046-COMMON, T1046-HIGH-VALUE and T1095 use the address `sinkhole.signalbench.sigre.xyz` resolves to (the Palo Alto sinkhole, 198.135.184.22, when it does not resolve); T1048 uses the GoCortex-controlled sink domain (`t1048.signalbench.sigre.xyz`), with the same fallback. T1021.001 (RDP) connects to `rdp.signalbench.sigre.xyz:3389` and T1021.005 (VNC) to `sinkhole.signalbench.sigre.xyz:5900`, both resolved through the system resolver with no fallback address (`target_host` in `--config` overrides them; `/etc/hosts` can point the names at a lab sinkhole); T1021.004 (SSH) uses localhost. The ICS techniques, and the three Enterprise ones that go through the same guard (T1110.001-S7, T1071.005-MQTT, T1071.005-IOCONTROL), reach only `s7.signalbench.sigre.xyz:102` (S7comm) and `sinkhole.signalbench.sigre.xyz` on the port of their protocol (502 for Modbus/TCP, the others in [docs/TECHNIQUES.md](docs/TECHNIQUES.md#attck-for-ics)), or a Voltron peer, T1692.001-TRISTATION and T1692.001-TRITON that peer alone; T0858-POLAND also opens and closes a connection to seven more ports of `s7.signalbench.sigre.xyz`: `target_host` cannot name anything else, and `/etc/hosts` with `SIGNALBENCH_ICS_LAB_SINKHOLE` points them at a lab sinkhole.

### T1071-IOC Security Protections

The suspicious domain techniques (T1071-IOC-HTTP and T1071-IOC-STRATUM) include protections to prevent IP exposure:

- **Safe domains**: Connections to `*.sigre.xyz` (controlled infrastructure) and RFC 5737 TEST-NET IPs (192.0.2.x, 198.51.100.x, 203.0.113.x) are always tested
- **Unowned domains**: Domains not controlled by GoCortex (e.g., `.tk`, `.ru`, `.cn` TLDs, plus `pool.signalbench-mining.com` and `stratum.signalbench-crypto.net`) are intentionally unregistered and only tested via `/etc/hosts` pointing to the dynamically resolved sinkhole IP
- **Root mode**: When running as root, SignalBench resolves the sinkhole IP from `sinkhole.signalbench.sigre.xyz` then automatically adds safe `/etc/hosts` entries pointing all unowned domains to that IP
- **Non-root mode**: Skips unowned domains and displays a warning with instructions to configure `/etc/hosts` manually
- **Cleanup**: Removes the `/etc/hosts` entries the run added, after an error too

This prevents accidental IP exposure to potentially malicious infrastructure whilst still allowing complete testing in controlled environments.

The malware check-ins (T1071-IOC-HAVEX to T1071-IOC-HADES) also name the malware's own published servers, as text in the Host header: SignalBench connects only to the sinkhole's address, or to a Voltron victim's when one is named, and looks up no such name. Before the first one a check request with a name that cannot exist (`signalbench.invalid`) must bring back a page only the sinkhole (or the victim's device) gives; if it does not, a proxy on the path may be forwarding by the Host header, and none of them is sent. The check has a limit: a proxy that forwards by the Host header but takes a name that does not exist to the address after all passes it, and would then take a published name to the real server. A technique stops at the first answer that may have come from there.

### Contained Validations

T1016 (System Network Configuration Discovery), T1059.004, T1059.006, T1486-RANSOM, T1543 and T1552.001 run as contained validations: fixed scripts and synthetic files in a private `/tmp/signalbench-lab-<id>/`, nothing installed, no live credentials read, no reverse shell. Their cleanup removes the fixtures and keeps `evidence.json` and `owner.json` there.

### Capabilities

- Command-line interface for Linux environments
- Multi-category execution support for running multiple technique categories simultaneously
- Universal Linux compatibility with static musl builds
- Configurable activity parameters via JSON configuration
- Safe execution environment with controlled parameters
- Comprehensive logging of all activities
- Dry-run mode to preview actions without executing
- Automatic cleanup of what a technique made or changed
- `--no-cleanup` flag to preserve artefacts for debugging and analysis (a technique log a kept run left is never overwritten: T1021.001, T1021.005, the Voltron SSH and VNC protocol techniques and the ICS techniques log beside it, to a new file, the next time)
- Support for selecting techniques by exact name when multiple techniques share the same MITRE ATT&CK ID
- Comprehensive documentation of all implemented techniques
- Voltron Mode for multi-host distributed attack simulation

## Installation

### Option 1: Download Pre-built Binary (Recommended)

SignalBench provides pre-built binaries for maximum compatibility across Linux distributions.

For Universal Linux Compatibility (Recommended):
```bash
# Download static binary that works on any Linux distribution
wget https://github.com/gocortexio/signalbench/releases/download/v1.11.1/signalbench-v1.11.1-linux-musl-x86_64
chmod +x signalbench-v1.11.1-linux-musl-x86_64
sudo mv signalbench-v1.11.1-linux-musl-x86_64 /usr/local/bin/signalbench

# For ARM64 systems (Apple Silicon, ARM servers)
wget https://github.com/gocortexio/signalbench/releases/download/v1.11.1/signalbench-v1.11.1-linux-musl-aarch64
chmod +x signalbench-v1.11.1-linux-musl-aarch64
sudo mv signalbench-v1.11.1-linux-musl-aarch64 /usr/local/bin/signalbench
```

### Option 2: Build from Source

1. Ensure you have Rust and Cargo installed
2. Clone this repository
3. Build the application:

```bash
cargo build --release
```

### Optional System Dependencies

SignalBench includes built-in fallbacks for most external tools. However, for **test systems** where you want comprehensive technique coverage, consider installing:

| Package | Purpose | Fallback Available |
|---------|---------|-------------------|
| `binutils` | Memory dump string extraction (strings command) | Yes (Rust implementation) |
| `attr` | Extended attribute manipulation (setfattr command) | Yes (libc syscalls) |
| `gcc` | Some runtime compilation techniques | No |
| `gcore` | Process memory dumping | Partial (dd fallback) |

**Note:** These are only required on test systems running SignalBench. Production systems being monitored do **not** need these packages installed.

## Usage

### Single-Host Mode

```bash
# List all available techniques (Enterprise, then ICS); --matrix enterprise|ics|all
signalbench list
signalbench list --matrix ics

# Generate telemetry for a specific technique
signalbench run <technique_id_or_name> [--dry-run] [--no-cleanup] [--force] [--debug]

# Generate telemetry for all techniques in a category (ATT&CK Enterprise unless --matrix says otherwise)
signalbench category <category> [--dry-run] [--no-cleanup] [--force] [--debug]
signalbench category collection                  # Enterprise only
signalbench category ics-collection [--dry-run]  # ICS only (the same as: category collection --matrix ics)
signalbench category collection ics-collection   # both

# Look a technique up in one matrix only (default: Enterprise first, then ICS)
signalbench run <technique_id_or_name> --matrix ics

# Generate telemetry for multiple categories simultaneously
signalbench category <category1> <category2> <category3> [--dry-run] [--no-cleanup] [--force]

# Run with custom configuration
signalbench run <technique_id_or_name> --config <config_file.json>

# Preserve artefacts for debugging (skip cleanup)
signalbench run <technique_id_or_name> --no-cleanup

# Force mode - bypass pre-checks, run ALL fallback methods for maximum telemetry
signalbench run <technique_id_or_name> --force

# Debug mode - verbose logging (replaces RUST_LOG=debug environment variable)
signalbench run <technique_id_or_name> --debug

# Chain mode - build a genuine parent/child process tree across techniques
signalbench run <technique_id_or_name> --chain
signalbench category <category> --chain

# ALL_CAPS meta-category - run ALL techniques across ALL categories
# Automatically enables force mode for maximum telemetry generation
# (MF DOOM tribute - 1971-2020 - "JUST REMEMBER ALL CAPS WHEN YOU SPELL THE MAN NAME")
signalbench category ALL_CAPS [--dry-run] [--matrix enterprise|ics|all]

# Run a named suite of related techniques as a group
signalbench suite <suite_name> [--dry-run] [--force] [--step-delay N]
# Available suites: c2-framework-profiling, network-port-scan, ot-malware-check-ins, ics-s7-attack-chain,
# ics-modbus-attack-chain, ics-protocol-flows, ics-named-attacks
```

### Results and Exit Status

`run` and `suite` print `Execution status: <STATE>` for each technique, `category` prints `<STATE>: <name>`. A technique whose tool is missing is reported as skipped, one that ends in an error as failed. The states: EXECUTED, PARTIAL (some of it), STAGED_ONLY (files made, nothing activated), PLANNED (`--dry-run`), UNAVAILABLE or UNSUPPORTED (a tool, privilege or service is missing here; also T1562.001, Disable or Modify Tools, which is muted and does nothing), or FAILED. `run`, `category` and `suite` exit 0 unless a technique failed or was partial or a cleanup was incomplete (then 1, with `--chain` too; earlier versions exited 0 for most of these); 130 after a Ctrl-C, SIGTERM or SIGHUP, once the technique in flight is cleaned up. `voltron run` waits for every outcome and exits 0 only when all succeeded.

### Force Mode

The `--force` flag enables maximum telemetry generation by:
- Bypassing all environment pre-checks (capability detection, tool availability)
- Attempting operations that would normally be skipped
- Running BOTH primary AND fallback methods (e.g., gcore AND /proc/mem for memory dumps)
- Executing commands even when tools are not found on PATH

It never lifts a safety rule: the destructive-write guard, the ICS target guard and the refusals of unsafe paths stay, `core_pattern`, `modprobe` and `panic` are never written, and T1562.001 stays muted.

This is particularly useful when:
- Security products detect the attempt itself (failed operations still generate telemetry)
- Testing detection coverage regardless of environment conditions
- Generating maximum signal for security product evaluation

### Debug Mode

The `--debug` flag enables verbose logging without requiring environment variables:
- Replaces `RUST_LOG=debug` environment variable
- Shows detailed execution flow and command outputs
- Useful for troubleshooting and understanding technique behaviour

### Chain Execution Mode

The `--chain` flag builds a genuine parent/child process tree across a sequence of techniques. Each technique spawns the next as a child process rather than running all within the same process, producing realistic multi-stage process genealogy visible in `ps`, `pstree`, and EDR process trees.

```bash
# Chain a single technique (renames the process to the TTP ID)
signalbench run T1082 --chain

# Chain all techniques in a category
signalbench category credential_access --chain

# Chain across multiple categories with force mode
signalbench category discovery credential_access execution --chain --force
```

How it works:
- All queued techniques are written to a session file, `/tmp/signalbench_chain_<random>/chain.txt`, in a directory only its owner can read: by TTP ID, or by name where two techniques share an ID (T1016, T1059), so that each of them runs
- Each process renames itself to the TTP ID (e.g. `T1003-001`) using `prctl(PR_SET_NAME)`
- After executing, the process spawns its child with `argv[0]` set to the next TTP alias
- All flags propagate to every child in the chain
- `category --chain`, `ALL_CAPS` too, runs what `category` runs without it: the Voltron-only techniques are left out with the same `[SKIP]` line. `run <technique> --chain` runs every technique you name
- A failed or partial technique does not stop the chain: the rest still run, then the chain exits 1, as without `--chain`, and its last line names those that failed or were partial
- The chain aborts, and exits 1, if a child process crashes or cannot run; the session file is always cleaned up

Available on the `run`, `category` and `suite` subcommands. Not available in Voltron Mode.

### Delay Cleanup Mode

The `--delay-cleanup <seconds>` flag pauses before removing artefacts after technique execution:
- Gives security tools time to scan and detect artefacts before cleanup
- Default: 0 seconds (no delay)
- ALL_CAPS mode automatically uses 5 seconds if not specified
- Useful when security products need time to analyse created files

Example:
```bash
signalbench category discovery --delay-cleanup 10
signalbench run T1003.001 --delay-cleanup 5
```

### Suite Execution Mode

The `suite` subcommand runs a named, pre-defined group of related techniques in sequence, automatically applying a step delay between them:

```bash
# C2 framework traffic profiling (T1071-IOC-HTTP, -STRATUM, -ASYNCRAT and -DNS, then T1572-SOFTETHER)
signalbench suite c2-framework-profiling [--dry-run] [--force] [--step-delay 10]

# Two-phase network port scan (common ports then high-value ports)
signalbench suite network-port-scan [--dry-run] [--force] [--step-delay 5]

# Malware check-ins to the sinkhole: Havex, Stuxnet, BlackEnergy, TeleBots, Dragonfly, VPNFilter, Volt Typhoon, Kapeka, Hades
# (19 requests, then 19 with the malware's published servers in the Host header; all of them to the sinkhole's address)
signalbench suite ot-malware-check-ins [--dry-run] [--force] [--step-delay 10]

# ATT&CK for ICS kill chains against the sinkhole (S7comm; Modbus/TCP and UMAS)
signalbench suite ics-s7-attack-chain [--dry-run] [--step-delay 5]
signalbench suite ics-modbus-attack-chain [--dry-run] [--step-delay 5]

# The other control network protocols' own commands; the malware and the published attacks on them
signalbench suite ics-protocol-flows [--dry-run] [--step-delay 5]
signalbench suite ics-named-attacks [--dry-run] [--step-delay 5]
```

Suites are equivalent to running each constituent technique individually, but the grouping is recorded in the help output and the step delay is applied automatically. The step delay defaults to 5 seconds unless overridden with `--step-delay`.

### Step Delay Mode

The `--step-delay <seconds>` flag inserts a pause between each technique when running a `suite` or `category` batch:
- Gives the target security product time to process and alert on each technique before the next one begins
- Default: 5 seconds, in suite and category mode
- Useful when evaluating detection latency or preventing technique overlap in SIEM telemetry

Example:
```bash
signalbench suite c2-framework-profiling --step-delay 10
signalbench category command_and_control --step-delay 30
```

### Multi-Host Mode (Voltron)

```bash
# Generate and distribute pre-shared key
signalbench voltron keygen --output voltron.key

# Start server
signalbench voltron server [--debug]

# Connect client
signalbench voltron client --server <server_ip>:16969 [--debug]

# Check formation status
signalbench voltron formed --server <server_ip>:16969

# List Voltron-compatible techniques
signalbench voltron list

# Execute distributed technique
signalbench voltron run --server <server_ip> --technique <technique_id> --attacker <client1>[,<client2>...]     # against the sinkhole
signalbench voltron run --server <server_ip> --technique <technique_id> --attacker <client1> --victim <client2>  # peer to peer
```

### Configuration Files

You can customise technique parameters using a JSON configuration file:

```bash
# Generate telemetry with custom parameters
signalbench run T1003.001 --config docs/config-example.json

# Generate telemetry for all techniques in a category with custom parameters
signalbench category credential_access --config docs/config-example.json

# Generate telemetry for multiple categories with custom parameters
signalbench category discovery execution credential_access --config docs/config-example.json
```

A sample configuration file is provided at [docs/config-example.json](docs/config-example.json), containing configurations for 123 technique IDs: every technique `category ALL_CAPS --matrix all` runs, with the parameters it has by default. Every value is a JSON string. As root, SignalBench refuses a `--config` file another user could change.

The configuration can come from a pipe, `--config <(...)`. In earlier versions that worked only for one technique, or for `category` without `--chain`.

### Multi-Category Execution

SignalBench supports running multiple technique categories simultaneously for comprehensive analytics scenarios:

```bash
# Discovery and execution techniques together
signalbench category discovery execution --dry-run

# Privilege escalation and credential access techniques
signalbench category privilege_escalation credential_access

# Comprehensive telemetry across multiple categories
signalbench category discovery execution credential_access command_and_control exfiltration
```

For detailed information on available techniques and implementations, refer to the comprehensive [Technical Documentation](docs/TECHNIQUES.md).

## Contact & Support

For documentation, updates, and support, visit [GoCortex.io](https://gocortex.io).

Developed by Simon Sigre at GoCortex.io.
