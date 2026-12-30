// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! MITRE ATT&CK for ICS techniques -- every one of them, and nothing else.
//!
//! An ICS technique's PDUs (Write Var, PLC STOP, program download) are
//! harmless only because a sinkhole answers them, so this module is fenced:
//!
//!   * Every technique declaring `Matrix::Ics` is defined here and registered
//!     through `techniques()`; `get_all_techniques` is the Enterprise list
//!     followed by this one.  tests/ics_target_safety.rs fails if the
//!     Enterprise list holds an ICS technique, if this list holds a technique
//!     of another matrix, or if the registry is anything but the two lists.
//!     An Enterprise technique whose traffic a controller would obey is
//!     defined here too and registered through `guarded_enterprise()`, which
//!     the Enterprise list takes in whole.
//!   * Every file under src/techniques/ics/ -- helpers included -- reaches the
//!     network only through `crate::safety::ics_target` (`IcsTarget`,
//!     `IcsConnection`).  The same test scans each file and refuses sockets
//!     and name resolution (`TcpStream`, `net::`, `lookup_host` ...),
//!     processes and shells (`Command`, `process::`, `shell_attempt`),
//!     `unsafe`, `extern`, `libc`, `macro_rules`, other network crates, the
//!     library crate path, the Voltron peer (`VoltronPeer`, its constructor,
//!     `TechniqueConfig::voltron_peer`), and every `crate::`
//!     path but a short list (the guard's typed API -- `IcsTarget`,
//!     `IcsService`, `IcsConnection`, `IcsRefusal`, `StateChange` --
//!     `TechniqueConfig`, the technique types in `crate::techniques`, this
//!     module, and the guarded log helpers in `crate::utils`).  Raw
//!     identifiers and global `::` paths are read as what they name, and every
//!     `use` is checked where it imports, so a rename (`use std::fs as F`,
//!     `use crate as C`) is refused too.  So code here cannot borrow a socket
//!     from another technique module either.
//!   * In this file `super` is refused (it is `crate::techniques`); in the
//!     files below it, `super::super::` is.  Use `crate::techniques::ics::`.
//!
//! The Enterprise techniques' `validation::wrap` is not applied here: it
//! selects by ID, and IDs are unique only within a matrix.
//!
//! The files: `wire` (the `Wire` over the guard's connection and the shared
//! executor: parameters, the guard's decision, the dry run that sends
//! nothing, the log, the bounded exchange, the result), `flow` (the executor
//! of a technique with several connections), `s7`, `modbus`, `iec104`, `mms`,
//! `dnp3`, `enip`, `pcom`, `tristation`, `mqtt` and `http` (the protocols'
//! frames, parsers and sessions), `s7_probes`, `modbus_probes`,
//! `iec104_flows`, `grid_flows`, `controller_flows` and `service_flows` (the
//! techniques).

pub mod controller_flows;
pub mod dnp3;
pub mod enip;
pub mod flow;
pub mod grid_flows;
pub mod http;
pub mod iec104;
pub mod iec104_flows;
pub mod mms;
pub mod modbus;
pub mod modbus_probes;
pub mod mqtt;
pub mod pcom;
pub mod s7;
pub mod s7_probes;
pub mod service_flows;
pub mod tristation;
pub mod wire;

use crate::safety::ics_target::{IcsService, Leg};
use crate::techniques::AttackTechnique;
use controller_flows::{ControllerFlow, ControllerOp};
use grid_flows::{GridFlow, GridOp};
use iec104_flows::{Iec104Flow, Iec104Op};
use modbus_probes::{ModbusOp, ModbusProbe};
use s7_probes::{S7Op, S7Probe};
use service_flows::{ServiceFlow, ServiceOp};

/// The services of the technique `id` (as `info().id` gives it, in any case)
/// and the connections it opens to each: what the hive follows a dispatch of
/// it by.  None for a technique that does not go through the guard.
/// tests/ics_target_safety.rs checks every one against its `Spec`.
pub fn legs_of(id: &str) -> Option<&'static [Leg]> {
    // The rest are 1.10.0's: one connection each.
    const S7: &[Leg] = &[Leg { service: IcsService::S7comm, connections: 1 }];
    const MODBUS: &[Leg] = &[Leg { service: IcsService::ModbusTcp, connections: 1 }];
    let ends = |end: &str| id.to_ascii_uppercase().ends_with(end);
    flow_legs(id).or_else(|| if ends("-S7") { Some(S7) } else { ends("-MODBUS").then_some(MODBUS) })
}

/// `legs_of` for the techniques that came with 1.11.0: each a `Flow`.
pub fn flow_legs(id: &str) -> Option<&'static [Leg]> {
    let id = id.to_ascii_uppercase();
    Some(match id.as_str() {
        "T1692.001-IEC104" => iec104_flows::legs(Iec104Op::Control),
        "T1692.001-MMS" => grid_flows::legs(GridOp::Mms),
        "T1692.001-DNP3" => grid_flows::legs(GridOp::Dnp3),
        "T1692.001-INDUSTROYER" => grid_flows::legs(GridOp::Industroyer),
        "T1692.001-INDUSTROYER2" => grid_flows::legs(GridOp::Industroyer2),
        "T1692.001-COSMICENERGY" => grid_flows::legs(GridOp::Cosmicenergy),
        "T0846-MODBUS" => controller_flows::legs(ControllerOp::Discovery),
        "T0836-FROSTYGOOP" => controller_flows::legs(ControllerOp::FrostyGoop),
        "T1692.001-ENIP" => controller_flows::legs(ControllerOp::EtherNetIp),
        "T1692.001-PCOM" => controller_flows::legs(ControllerOp::Pcom),
        "T1692.001-FORESCOUT" => controller_flows::legs(ControllerOp::Forescout),
        "T0858-CYBERAV3NGERS" => controller_flows::legs(ControllerOp::CyberAv3ngers),
        "T0858-POLAND" => controller_flows::legs(ControllerOp::Poland),
        "T0816-MODBUS" => controller_flows::legs(ControllerOp::Restart),
        "T1110.001-S7" => controller_flows::legs(ControllerOp::PasswordGuessing),
        "T0888-WEB" => service_flows::legs(ServiceOp::WebPages),
        "T1692.001-TRISTATION" => service_flows::legs(ServiceOp::TriStation),
        "T1692.001-TRITON" => service_flows::legs(ServiceOp::Triton),
        "T1694.001-SEL" => service_flows::legs(ServiceOp::DefaultLogins),
        "T1071.005-MQTT" => service_flows::legs(ServiceOp::Mqtt),
        "T1071.005-IOCONTROL" => service_flows::legs(ServiceOp::Iocontrol),
        _ => return None,
    })
}

/// Whether the technique `id` can only go to a Voltron peer: a service of it
/// has no sinkhole (TriStation, which is UDP).
pub fn peer_only(id: &str) -> bool {
    legs_of(id).is_some_and(|legs| legs.iter().any(|leg| leg.service.sinkhole_host().is_none()))
}

/// The Enterprise techniques whose traffic a controller, or a device of its
/// network, would obey, which go through the guard like the ICS ones;
/// `enterprise_techniques` ends with them.
pub fn guarded_enterprise() -> Vec<Box<dyn AttackTechnique>> {
    let controller = |op: ControllerOp| -> Box<dyn AttackTechnique> { Box::new(ControllerFlow { op }) };
    let service = |op: ServiceOp| -> Box<dyn AttackTechnique> { Box::new(ServiceFlow { op }) };
    vec![
        controller(ControllerOp::PasswordGuessing),
        service(ServiceOp::Mqtt),
        service(ServiceOp::Iocontrol),
    ]
}

/// The ATT&CK-for-ICS techniques, in registry order: each tactic's S7comm
/// technique, then its Modbus TCP one, then the other protocols', in the
/// order of the kill chain.
pub fn techniques() -> Vec<Box<dyn AttackTechnique>> {
    let s7 = |op: S7Op| -> Box<dyn AttackTechnique> { Box::new(S7Probe { op }) };
    let modbus = |op: ModbusOp| -> Box<dyn AttackTechnique> { Box::new(ModbusProbe { op }) };
    let iec104 = |op: Iec104Op| -> Box<dyn AttackTechnique> { Box::new(Iec104Flow { op }) };
    let grid = |op: GridOp| -> Box<dyn AttackTechnique> { Box::new(GridFlow { op }) };
    let controller = |op: ControllerOp| -> Box<dyn AttackTechnique> { Box::new(ControllerFlow { op }) };
    let service = |op: ServiceOp| -> Box<dyn AttackTechnique> { Box::new(ServiceFlow { op }) };
    vec![
        s7(S7Op::Identify),
        modbus(ModbusOp::Identify),
        service(ServiceOp::WebPages),
        controller(ControllerOp::Discovery),
        s7(S7Op::Mode),
        modbus(ModbusOp::Mode),
        s7(S7Op::PointsAndTags),
        modbus(ModbusOp::PointsAndTags),
        s7(S7Op::Monitor),
        modbus(ModbusOp::Monitor),
        s7(S7Op::IoImage),
        modbus(ModbusOp::IoImage),
        s7(S7Op::Upload),
        s7(S7Op::ModifyParameter),
        modbus(ModbusOp::ModifyParameter),
        controller(ControllerOp::FrostyGoop),
        s7(S7Op::UnauthorizedMessage),
        modbus(ModbusOp::UnauthorizedMessage),
        iec104(Iec104Op::Control),
        grid(GridOp::Mms),
        grid(GridOp::Dnp3),
        grid(GridOp::Industroyer),
        grid(GridOp::Industroyer2),
        grid(GridOp::Cosmicenergy),
        controller(ControllerOp::EtherNetIp),
        controller(ControllerOp::Pcom),
        controller(ControllerOp::Forescout),
        service(ServiceOp::TriStation),
        service(ServiceOp::Triton),
        s7(S7Op::ChangeMode),
        modbus(ModbusOp::ChangeMode),
        controller(ControllerOp::CyberAv3ngers),
        controller(ControllerOp::Poland),
        s7(S7Op::Restart),
        controller(ControllerOp::Restart),
        s7(S7Op::Download),
        service(ServiceOp::DefaultLogins),
    ]
}
