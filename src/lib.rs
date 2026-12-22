// Copyright 2026 Philip Bonev
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://apache.org
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A lightweight VNC server for Wayland desktops.
//!
//! The crate is split into independent layers:
//!
//! - [`cli`] parses and validates command-line arguments.
//! - [`capture`] owns the XDG Desktop Portal and PipeWire capture session.
//! - [`framebuffer`] normalizes captured frames into a transport-neutral form.
//! - [`rfb`] implements the RFB protocol without depending on Wayland or
//!   PipeWire.
//! - [`server`] wires capture and RFB together.

pub mod capture;
pub mod cli;
pub mod clipboard;
pub mod composite;
pub mod cursor;
pub mod error;
pub mod framebuffer;
pub mod input;
pub mod logging;
pub mod media;
pub mod media_rtp;
pub mod rfb;
pub mod server;

/// Print a diagnostic message with a UTC timestamp, without logging secrets
/// or requiring an external logging dependency.
#[macro_export]
macro_rules! timestamped_log {
    ($($argument:tt)*) => {{
        $crate::logging::log(format_args!("[{}] {}", $crate::logging::timestamp(), format_args!($($argument)*)));
    }};
}

/// Logical CPUs usable by this process: hardware threads as the kernel sees
/// them, restricted by CPU affinity or cgroup limits.
pub fn logical_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .max(1)
}

/// Physical CPU cores, counting hyperthreading siblings once. Falls back to
/// the logical count when the CPU topology cannot be read, and never exceeds
/// it, since a restricted environment may expose fewer CPUs than cores.
pub fn physical_cpus() -> usize {
    let logical = logical_cpus();
    let mut cores = std::collections::BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("cpu") || !name[3..].bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let topology = entry.path().join("topology");
            let package = std::fs::read_to_string(topology.join("physical_package_id"));
            let core = std::fs::read_to_string(topology.join("core_id"));
            if let (Ok(package), Ok(core)) = (package, core) {
                cores.insert((package.trim().to_string(), core.trim().to_string()));
            }
        }
    }
    match cores.len() {
        0 => logical,
        count => count.min(logical).max(1),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cpu_counts_are_sane() {
        assert!(crate::logical_cpus() >= 1);
        let physical = crate::physical_cpus();
        assert!(physical >= 1);
        assert!(physical <= crate::logical_cpus());
    }
}

/// Log a failure that ends work: panics, rejected clients, broken sessions.
#[macro_export]
macro_rules! log_error {
    ($($argument:tt)*) => {{
        if $crate::logging::enabled($crate::logging::LogLevel::Error) {
            $crate::timestamped_log!($($argument)*);
        }
    }};
}

/// Log a recoverable problem or security-relevant downgrade.
#[macro_export]
macro_rules! log_warn {
    ($($argument:tt)*) => {{
        if $crate::logging::enabled($crate::logging::LogLevel::Warn) {
            $crate::timestamped_log!($($argument)*);
        }
    }};
}

/// Log session and capability lifecycle: connections, capture, clipboard.
#[macro_export]
macro_rules! log_info {
    ($($argument:tt)*) => {{
        if $crate::logging::enabled($crate::logging::LogLevel::Info) {
            $crate::timestamped_log!($($argument)*);
        }
    }};
}

/// Log per-event detail: input events, protocol selections, encoding state.
#[macro_export]
macro_rules! log_debug {
    ($($argument:tt)*) => {{
        if $crate::logging::enabled($crate::logging::LogLevel::Debug) {
            $crate::timestamped_log!($($argument)*);
        }
    }};
}
