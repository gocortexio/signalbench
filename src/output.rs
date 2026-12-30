// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `println!`, `print!` and `eprintln!` that cannot end the process.
//!
//! The standard macros panic when the write fails: a terminal that is gone
//! (a dropped SSH session, EIO) or a closed pipe (`signalbench ... | head`,
//! EPIPE) ended the process between a technique's execute and its cleanup,
//! with whatever it had changed left in place (v1.10 safety review S13).
//! This module comes first in main.rs and lib.rs, so these macros shadow the
//! standard ones in every module after it, techniques included: a line that
//! cannot be written is lost, and the run goes on to its cleanup.

use std::fmt;

/// Write to stdout; an error is ignored.
pub fn to_stdout(text: fmt::Arguments<'_>, newline: bool) {
    // In unit tests through the standard macro, which the test harness
    // captures; its panic, should there be one, ends here too.
    #[cfg(test)]
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        std::print!("{text}{}", if newline { "\n" } else { "" })
    }));
    #[cfg(not(test))]
    {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = out.write_fmt(text);
        if newline {
            let _ = out.write_all(b"\n");
        }
    }
}

/// Write to stderr; an error is ignored.
pub fn to_stderr(text: fmt::Arguments<'_>, newline: bool) {
    #[cfg(test)]
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        std::eprint!("{text}{}", if newline { "\n" } else { "" })
    }));
    #[cfg(not(test))]
    {
        use std::io::Write;
        let mut out = std::io::stderr().lock();
        let _ = out.write_fmt(text);
        if newline {
            let _ = out.write_all(b"\n");
        }
    }
}

macro_rules! println {
    () => { $crate::output::to_stdout(::std::format_args!(""), true) };
    ($($arg:tt)*) => { $crate::output::to_stdout(::std::format_args!($($arg)*), true) };
}

macro_rules! print {
    ($($arg:tt)*) => { $crate::output::to_stdout(::std::format_args!($($arg)*), false) };
}

macro_rules! eprintln {
    () => { $crate::output::to_stderr(::std::format_args!(""), true) };
    ($($arg:tt)*) => { $crate::output::to_stderr(::std::format_args!($($arg)*), true) };
}
