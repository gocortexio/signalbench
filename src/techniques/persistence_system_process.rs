// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - System Process Persistence Techniques
// Create or Modify System Process (T1543)
//
// This module implements system process creation and modification techniques
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

use crate::config::TechniqueConfig;
use crate::techniques::{
    AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, Technique, TechniqueParameter,
};
use async_trait::async_trait;

// ======================================
// T1543 - Create or Modify System Process
// ======================================
pub struct CreateOrModifySystemProcess {}

#[async_trait]
impl AttackTechnique for CreateOrModifySystemProcess {
    fn info(&self) -> Technique {
        Technique {
            id: "T1543".to_string(),
            name: "Create or Modify System Process".to_string(),
            description: "Creates or modifies system services and processes for persistence"
                .to_string(),
            category: "PERSISTENCE".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "technique".to_string(),
                    description: "Specific technique to use (systemd, init, rc)".to_string(),
                    required: false,
                    default: Some("systemd".to_string()),
                },
                TechniqueParameter {
                    name: "service_name".to_string(),
                    description: "Name for the service to create".to_string(),
                    required: false,
                    default: Some("signalbench-persistence".to_string()),
                },
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory to save service files and artifacts".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_system_process".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save execution log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_system_process.log".to_string()),
                },
                TechniqueParameter {
                    name: "install_service".to_string(),
                    description: "Whether to attempt installation of the service (requires root)"
                        .to_string(),
                    required: false,
                    default: Some("false".to_string()),
                },
            ],
            detection: "Monitor for creation or modification of system services and processes"
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string(), "root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    /// Never reached: the registry runs T1543 through `validation::wrap`,
    /// which only stages inert fixtures in a private workspace.  What stood
    /// here installed and enabled a unit whose ExecStart was a script in /tmp
    /// and, on cleanup, trusted fixed paths there; it was removed in 1.10.0
    /// so nothing can bring it back by constructing the type.
    fn execute<'a>(&'a self, _config: &'a TechniqueConfig, _dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async { Err("T1543 runs only through the validation adapter".to_string()) })
    }

    fn cleanup<'a>(&'a self, _artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}
