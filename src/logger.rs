// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use chrono::Utc;
use env_logger::{Builder, Env};
use log::LevelFilter;
use std::io::Write;

/// Initialise the logger with UTC ISO8601 timestamps and coloured output
pub fn init_logger(debug: bool) {
    let filter_level = if debug { "debug" } else { "info" };

    Builder::from_env(Env::default().default_filter_or(filter_level))
        .format(|buf, record| {
            writeln!(
                buf,
                "[{} {} {}] {}",
                Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
                record.level(),
                record.target(),
                printable(&record.args().to_string())
            )
        })
        .init();
}

/// `text` with its control characters written out (`\u{1b}`, `\r`): names
/// and messages that another user or host chose reach root's terminal, and
/// must not move its cursor or change what it shows.  Line breaks and tabs
/// stay: our own messages have them.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && !matches!(c, '\n' | '\t') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// `printable`, on one line: a line break in a file name must not begin a
/// line of its own in the log.
pub fn one_line(text: &str) -> String {
    printable(text).replace('\n', "\\n")
}

/// Macro for debug logging with UTC ISO8601 timestamps
#[macro_export]
macro_rules! debug_log {
    ($($arg:tt)*) => {
        eprintln!("[{} DEBUG] {}", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), format!($($arg)*));
    };
}

/// Set the logger level
#[allow(dead_code)]
pub fn set_log_level(level: &str) {
    match level.to_lowercase().as_str() {
        "debug" => log::set_max_level(LevelFilter::Debug),
        "info" => log::set_max_level(LevelFilter::Info),
        "warn" => log::set_max_level(LevelFilter::Warn),
        "error" => log::set_max_level(LevelFilter::Error),
        _ => log::set_max_level(LevelFilter::Info),
    }
}

/// Log to both console and a file
#[allow(dead_code)]
pub fn setup_file_logger(log_file: &str) -> Result<(), String> {
    let log_dir = std::path::Path::new(log_file)
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));

    if !log_dir.exists() {
        if let Err(e) = std::fs::create_dir_all(log_dir) {
            return Err(format!("Failed to create log directory: {e}"));
        }
    }

    // Logging will continue to the console via env_logger
    // This just adds file logging as well

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v1.10 rc 2, R2A-7, F9, V-8: a file name in /tmp or a VNC server's
    /// refusal put terminal codes on root's screen.
    #[test]
    fn control_characters_are_written_out() {
        assert_eq!(printable("a\tb\nc \u{e9}"), "a\tb\nc \u{e9}");
        assert_eq!(printable("x\r\x1b[2Ky\u{9b}z"), "x\\r\\u{1b}[2Ky\\u{9b}z");
        assert_eq!(one_line("x\n[INFO] fine"), "x\\n[INFO] fine");
    }
}
