// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

pub struct Suite {
    pub name: &'static str,
    pub description: &'static str,
    pub technique_ids: &'static [&'static str],
}

pub fn get_all_suites() -> &'static [Suite] {
    &[
        Suite {
            name: "c2-framework-profiling",
            description: "Full C2 framework traffic profile: HTTP beaconing, Stratum mining, AsyncRAT TLS handshake, DNS channel probes, SoftEther/PacketiX VPN tunnel simulation",
            technique_ids: &[
                "T1071-IOC-HTTP",
                "T1071-IOC-STRATUM",
                "T1071-IOC-ASYNCRAT",
                "T1071-IOC-DNS",
                "T1572-SOFTETHER",
            ],
        },
        Suite {
            name: "network-port-scan",
            description: "Two-phase network service discovery: common ports (1-1024 + backdoors) then targeted high-value ports",
            technique_ids: &["T1046-COMMON", "T1046-HIGH-VALUE"],
        },
        Suite {
            name: "ot-malware-check-ins",
            description: "Malware check-ins over HTTP to the sinkhole's port 80, 19 requests and then 19 with the malware's published servers as text in the Host header: Havex, Stuxnet, BlackEnergy, TeleBots, Dragonfly, VPNFilter, Volt Typhoon and Kapeka, known from attacks on energy, industry and other infrastructure, and Hades, which is not an OT threat",
            technique_ids: &[
                "T1071-IOC-HAVEX",
                "T1071-IOC-STUXNET",
                "T1071-IOC-BLACKENERGY",
                "T1071-IOC-TELEBOTS",
                "T1071-IOC-DRAGONFLY",
                "T1071-IOC-VPNFILTER",
                "T1071-IOC-VOLTTYPHOON",
                "T1071-IOC-KAPEKA",
                "T1071-IOC-HADES",
            ],
        },
        Suite {
            name: "ics-s7-attack-chain",
            description: "ATT&CK for ICS kill chain over S7comm against the sinkhole (s7.signalbench.sigre.xyz:102), which answers as a Siemens S7-300: identify, operating mode, blocks and tags, process values, I/O image, program upload, modify a parameter, command outputs, STOP and restart, program download, device restart -- each change put back",
            technique_ids: &[
                "T0888-S7",
                "T0868-S7",
                "T0861-S7",
                "T0801-S7",
                "T0877-S7",
                "T0845-S7",
                "T0836-S7",
                "T1692.001-S7",
                "T0858-S7",
                "T0843.003-S7",
                "T0816-S7",
            ],
        },
        Suite {
            name: "ics-modbus-attack-chain",
            description: "ATT&CK for ICS kill chain over Modbus/TCP and UMAS against the sinkhole (sinkhole.signalbench.sigre.xyz:502), which answers as a Modicon M580: identify, operating mode, project and memory map, process values, I/O image, modify set points, command coils, STOP and START -- each change put back",
            technique_ids: &[
                "T0888-MODBUS",
                "T0868-MODBUS",
                "T0861-MODBUS",
                "T0801-MODBUS",
                "T0877-MODBUS",
                "T0836-MODBUS",
                "T1692.001-MODBUS",
                "T0858-MODBUS",
            ],
        },
        Suite {
            name: "ics-protocol-flows",
            description: "The standard information flows of control networks to the sinkhole, each protocol's own commands and nothing said of good or bad: controller web pages (HTTP), Modbus scans, IEC 104, IEC 61850 MMS, DNP3, EtherNet/IP and PCOM reads and commands, a Modbus restart, FTP and Telnet default logins, MQTT -- T1692.001-TRISTATION is UDP and left out: it needs a Voltron peer",
            technique_ids: &[
                "T0888-WEB",
                "T0846-MODBUS",
                "T1692.001-IEC104",
                "T1692.001-MMS",
                "T1692.001-DNP3",
                "T1692.001-ENIP",
                "T1692.001-PCOM",
                "T0816-MODBUS",
                "T1694.001-SEL",
                "T1071.005-MQTT",
            ],
        },
        Suite {
            name: "ics-named-attacks",
            description: "The named attacks on control networks to the sinkhole, each with the methods we can send (docs/TECHNIQUES.md names what is left out): Industroyer, Industroyer2, COSMICENERGY, FrostyGoop, the attack on Forescout's decoy, CyberAv3ngers (Unitronics) and its IOCONTROL, Poland 2025, S7 password guessing -- T1692.001-TRITON is UDP and left out: it needs a Voltron peer",
            technique_ids: &[
                "T1692.001-INDUSTROYER",
                "T1692.001-INDUSTROYER2",
                "T1692.001-COSMICENERGY",
                "T0836-FROSTYGOOP",
                "T1692.001-FORESCOUT",
                "T0858-CYBERAV3NGERS",
                "T1071.005-IOCONTROL",
                "T0858-POLAND",
                "T1110.001-S7",
            ],
        },
    ]
}

pub fn get_suite_by_name(name: &str) -> Option<&'static Suite> {
    get_all_suites().iter().find(|s| s.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::techniques::{get_technique_in, Matrix, MatrixSelection};

    #[test]
    fn every_suite_step_is_a_registered_technique() {
        for suite in get_all_suites() {
            for id in suite.technique_ids {
                let t = get_technique_in(id, MatrixSelection::All)
                    .unwrap_or_else(|| panic!("{}: {id} is not registered", suite.name));
                assert_eq!(t.info().id, *id);
                assert!(!t.info().voltron_only, "{}: {id} cannot run against the sinkhole", suite.name);
                // Enterprise's own go through the guard too.
                if suite.name.starts_with("ics-") {
                    assert!(crate::techniques::ics::legs_of(id).is_some(), "{id}");
                }
                if suite.name.ends_with("-attack-chain") {
                    assert_eq!(t.info().matrix, Matrix::Ics, "{id}");
                }
            }
        }
        assert_eq!(get_suite_by_name("ics-s7-attack-chain").unwrap().technique_ids.len(), 11);
        assert_eq!(get_suite_by_name("ics-modbus-attack-chain").unwrap().technique_ids.len(), 8);
        assert_eq!(get_suite_by_name("ot-malware-check-ins").unwrap().technique_ids.len(), 9);
        assert_eq!(get_suite_by_name("ics-protocol-flows").unwrap().technique_ids.len(), 10);
        assert_eq!(get_suite_by_name("ics-named-attacks").unwrap().technique_ids.len(), 9);
    }

    /// The malware check-ins have a suite of their own: whoever runs the
    /// older one goes on sending what it always sent.
    #[test]
    fn the_c2_suite_sends_no_malware_check_in() {
        let ids = get_suite_by_name("c2-framework-profiling").unwrap().technique_ids;
        let released = ["T1071-IOC-HTTP", "T1071-IOC-STRATUM", "T1071-IOC-ASYNCRAT", "T1071-IOC-DNS", "T1572-SOFTETHER"];
        assert_eq!(ids, released);
    }

    /// What goes through the guard and is new since the two chains is in one
    /// of the two suites, unless it can only go to a peer.
    #[test]
    fn no_control_network_technique_is_in_no_suite() {
        let in_a_suite = |id: &str| get_all_suites().iter().any(|s| s.technique_ids.contains(&id));
        let without: Vec<String> = crate::techniques::get_all_techniques()
            .iter()
            .map(|t| t.info().id)
            .filter(|id| crate::techniques::ics::legs_of(id).is_some() && !in_a_suite(id))
            .collect();
        assert_eq!(without, ["T1692.001-TRISTATION", "T1692.001-TRITON"]);
    }
}
