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

//! Command-line entry point.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rvncserver::capture::{CaptureConfig, CaptureSession, wait_for_first_frame_with_fallback};
use rvncserver::cli::{self, AuthMode, Command, Config, LogTarget, RfbEncoding};
use rvncserver::error::AppError;
use rvncserver::server;

const CAPTURE_PROBE_TIMEOUT: Duration = Duration::from_secs(20);

/// Report written by the daemon child once the server is fully started.
const STARTUP_STARTED: &str = "started";
/// Report written by the daemon child when startup fails.
const STARTUP_ERROR_PREFIX: &str = "error: ";
/// Upper bound for a startup report read from the child.
const STARTUP_REPORT_LIMIT: u64 = 64 * 1024;
/// How long the parent waits for the daemon's startup report. Starting may
/// legitimately take minutes while the user answers the portal dialog, so the
/// bound is generous; it only prevents an unbounded hang on a wedged child.
const STARTUP_REPORT_TIMEOUT: Duration = Duration::from_secs(600);
/// How long the parent waits for a failed child to finish its cleanup.
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    let command = match cli::parse_args(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            rvncserver::log_error!("rvncserver: {error}\n");
            eprint!("{}", cli::help_text());
            return ExitCode::from(2);
        }
    };

    match command {
        Command::Help => {
            print!("{}", cli::help_text());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("rvncserver {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Stop(pid_file) => match stop_daemon(&pid_file) {
            Ok(true) => {
                println!("rvncserver: stop requested; daemon exited");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("rvncserver: no daemon is running");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("rvncserver: could not stop daemon: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Status(pid_file) => match daemon_status(&pid_file) {
            Ok(DaemonStatus::Running { pid, config }) => {
                println!("rvncserver: running (PID {pid})");
                match config {
                    Some(config) => println!("Active configuration:\n{config}"),
                    None => println!("Active configuration is not available."),
                }
                ExitCode::SUCCESS
            }
            Ok(DaemonStatus::Starting) => {
                println!("rvncserver: starting (PID file is reserved; PID not recorded yet)");
                ExitCode::from(2)
            }
            Ok(DaemonStatus::Stopped) => {
                println!("rvncserver: not running");
                ExitCode::from(1)
            }
            Err(error) => {
                eprintln!("rvncserver: could not determine daemon status: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Run(config) => {
            if let Some(address) = config.apple_discover.clone() {
                let Some(password) = config.password_file.clone() else {
                    eprintln!("rvncserver: --apple-discover requires --password-file");
                    return ExitCode::FAILURE;
                };
                return match rvncserver::rfb::apple_discover::discover(
                    &address,
                    &password,
                    config.apple_offer.as_deref(),
                ) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("rvncserver: apple discovery failed: {error}");
                        ExitCode::FAILURE
                    }
                };
            }
            match configure_process(&config) {
                Ok(ProcessSetup::DaemonParent(pid)) => {
                    rvncserver::log_info!("rvncserver: daemon started with pid {pid}");
                    ExitCode::SUCCESS
                }
                Ok(ProcessSetup::Run {
                    guard: _pid_file_guard,
                    startup,
                }) => {
                    let notify_started = || {
                        if let Some(report) = startup.as_ref() {
                            report.started();
                        }
                    };
                    // One runtime worker per physical core: the runtime only
                    // plumbs portal, capture and input events, and hyperthreading
                    // siblings stay free for the encoder.
                    match tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(rvncserver::physical_cpus())
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => match runtime.block_on(run_server(*config, &notify_started))
                        {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(error) => {
                                if let Some(report) = startup.as_ref() {
                                    report.failed(&error.to_string());
                                }
                                report_error(error)
                            }
                        },
                        Err(error) => {
                            if let Some(report) = startup.as_ref() {
                                report.failed(&format!("failed to initialize runtime: {error}"));
                            }
                            rvncserver::log_error!(
                                "rvncserver: failed to initialize runtime: {error}"
                            );
                            ExitCode::FAILURE
                        }
                    }
                }
                Err(error) => {
                    rvncserver::log_error!("rvncserver: {error}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn report_error(error: AppError) -> ExitCode {
    if let AppError::Cli(error) = error {
        rvncserver::log_error!("rvncserver: {error}\n");
        eprint!("{}", cli::help_text());
        ExitCode::from(2)
    } else {
        rvncserver::log_error!("rvncserver: {error}");
        ExitCode::FAILURE
    }
}

async fn run_server(config: Config, on_started: &dyn Fn()) -> Result<(), AppError> {
    if let Some(path) = config.capture_probe.clone() {
        let mut capture_config = CaptureConfig::default();
        let mut capture = CaptureSession::start(capture_config.clone()).await?;
        rvncserver::log_info!("capture: waiting for the first frame...");
        let captured = wait_for_first_frame_with_fallback(
            &mut capture,
            &mut capture_config,
            CAPTURE_PROBE_TIMEOUT,
            false,
        )
        .await?;
        captured.frame.write_ppm(&path)?;
        rvncserver::log_info!(
            "capture: wrote {}x{} frame to {}",
            captured.frame.width,
            captured.frame.height,
            path.display()
        );
        capture.shutdown();
        Ok(())
    } else {
        server::run(config, on_started).await
    }
}

/// Configure logging output and optionally detach before Tokio creates threads.
///
/// When daemonizing, the child reports its startup outcome to the parent over
/// a pipe: the parent only reports a running daemon after the server is fully
/// started, and any startup failure is printed instead.
fn configure_process(config: &Config) -> io::Result<ProcessSetup> {
    rvncserver::logging::set_level(config.log_level);
    if config.daemonize && config.pid_file.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot determine PID file; set XDG_RUNTIME_DIR, HOME, or --pid-file",
        ));
    }
    if !config.daemonize {
        match config.log_target {
            LogTarget::Stderr => {
                return Ok(ProcessSetup::Run {
                    guard: None,
                    startup: None,
                });
            }
            LogTarget::File => {
                let path = config.log_file.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "file log target requires a path",
                    )
                })?;
                rvncserver::logging::use_rotating_file(
                    path,
                    config.log_max_size,
                    config.log_max_rotations,
                )?;
                return Ok(ProcessSetup::Run {
                    guard: None,
                    startup: None,
                });
            }
            LogTarget::Journald => {
                rvncserver::logging::use_journald();
                return Ok(ProcessSetup::Run {
                    guard: None,
                    startup: None,
                });
            }
        }
    }

    let pid_file_path = config.pid_file.as_deref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot determine PID file; set XDG_RUNTIME_DIR, HOME, or --pid-file",
        )
    })?;
    // Reserve the PID file before forking. A second launch then fails in its
    // original process instead of reporting success while its child exits.
    let pid_file_reservation = PidFileReservation::acquire(pid_file_path)?;

    let output = match config.log_target {
        LogTarget::File => {
            let path = config.log_file.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "file log target requires a path",
                )
            })?;
            rvncserver::logging::open_log_file(path)?
        }
        LogTarget::Stderr | LogTarget::Journald => {
            OpenOptions::new().write(true).open("/dev/null")?
        }
    };

    // The child reports success or failure through this pipe so a failed
    // start is never announced as a running daemon.
    let (startup, mut startup_reader) = StartupReport::create()?;

    // SAFETY: fork is performed before Tokio or any worker threads are started.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid > 0 {
        // Close the parent's copy of the write end so EOF marks the end of
        // the child's report.
        drop(startup);
        return wait_for_startup(&mut startup_reader, pid);
    }

    // Child process: close the read end, then redirect diagnostics before
    // operations that may fail.
    drop(startup_reader);
    match setup_daemon_child(config, pid_file_reservation, output) {
        Ok(guard) => Ok(ProcessSetup::Run {
            guard: Some(guard),
            startup: Some(startup),
        }),
        Err(error) => {
            // The child's stderr may already point at /dev/null or the log
            // file, so the failure must go through the pipe to the parent's
            // original terminal.
            startup.failed(&error.to_string());
            Err(error)
        }
    }
}

/// Detach the forked child and take ownership of the PID file.
fn setup_daemon_child(
    config: &Config,
    pid_file_reservation: PidFileReservation,
    output: File,
) -> io::Result<PidFileGuard> {
    redirect_output(output)?;
    let null_input = File::open("/dev/null")?;
    // SAFETY: both descriptors are valid process file descriptors; dup2 only
    // replaces the child's stdin and returns an error if the operation fails.
    if unsafe { libc::dup2(null_input.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: this is the single-threaded post-fork child. setsid creates a
    // session and process group for the detached server.
    if unsafe { libc::setsid() } < 0 {
        return Err(io::Error::last_os_error());
    }
    if config.log_target == LogTarget::Journald {
        rvncserver::logging::use_journald();
    }
    if config.log_target == LogTarget::File {
        let path = config.log_file.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "file log target requires a path",
            )
        })?;
        rvncserver::logging::use_rotating_file(
            path,
            config.log_max_size,
            config.log_max_rotations,
        )?;
    }
    pid_file_reservation.activate(config)
}

/// Block until the forked child reports its startup outcome.
///
/// Returns [`ProcessSetup::DaemonParent`] only after the child reports that
/// the server is fully started; a failed or missing report becomes an error.
fn wait_for_startup(reader: &mut File, pid: libc::pid_t) -> io::Result<ProcessSetup> {
    let bytes = read_startup_report(reader)?;
    match parse_startup_report(&String::from_utf8_lossy(&bytes)) {
        Ok(()) => Ok(ProcessSetup::DaemonParent(pid)),
        Err(detail) => {
            // A failed child exits right after reporting; wait for it so its
            // PID file is released before this process reports the error.
            wait_for_child_exit(pid);
            Err(io::Error::other(detail))
        }
    }
}

/// Read the child's startup report with a hard deadline.
///
/// The pipe delivers EOF as soon as the child finishes reporting, but a child
/// that wedges before reporting would otherwise block this process forever.
fn read_startup_report(reader: &mut File) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + STARTUP_REPORT_TIMEOUT;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 1024];
    while (bytes.len() as u64) < STARTUP_REPORT_LIMIT {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(startup_report_timeout());
        }
        let mut descriptor = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: descriptor references a live file descriptor owned by the
        // caller and poll reports failures through its return value.
        let ready = unsafe {
            libc::poll(
                &mut descriptor,
                1,
                remaining.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            return Err(startup_report_timeout());
        }
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => bytes.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(bytes)
}

fn startup_report_timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "daemon did not report startup in time; it may still be waiting for portal approval (check with --status)",
    )
}

/// Interpret a startup report. `Ok(())` means the server is fully started.
fn parse_startup_report(report: &str) -> Result<(), String> {
    if report == STARTUP_STARTED {
        return Ok(());
    }
    if let Some(detail) = report.strip_prefix(STARTUP_ERROR_PREFIX) {
        return Err(detail.to_string());
    }
    if report.is_empty() {
        return Err("daemon exited during startup without reporting a reason".to_string());
    }
    let preview: String = report.chars().take(100).collect();
    Err(format!(
        "daemon reported an unreadable startup report: {preview}"
    ))
}

/// Reap a failed daemon child, bounded so a stuck child cannot hang the
/// parent indefinitely.
fn wait_for_child_exit(pid: libc::pid_t) {
    let deadline = Instant::now() + CHILD_EXIT_TIMEOUT;
    loop {
        // SAFETY: pid is this process's forked child and the null status
        // pointer only requests reaping without inspecting the exit state.
        let reaped = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        if reaped == pid {
            return;
        }
        if reaped < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return;
            }
            continue;
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Write end of the child-to-parent startup report pipe.
///
/// Only the first report is delivered, so a later failure cannot corrupt an
/// already-completed handshake.
struct StartupReport {
    file: Mutex<Option<File>>,
}

impl StartupReport {
    fn create() -> io::Result<(Self, File)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds is a two-element array and pipe reports failure via -1.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success both descriptors are open and owned by this
        // process; ownership moves into the File values here.
        let writer = unsafe { File::from_raw_fd(fds[1]) };
        let reader = unsafe { File::from_raw_fd(fds[0]) };
        Ok((
            Self {
                file: Mutex::new(Some(writer)),
            },
            reader,
        ))
    }

    /// Report that the server is fully started; closes the pipe.
    fn started(&self) {
        self.write_report(STARTUP_STARTED);
    }

    /// Report a startup failure; closes the pipe.
    fn failed(&self, message: &str) {
        self.write_report(&format!("{STARTUP_ERROR_PREFIX}{message}"));
    }

    fn write_report(&self, message: &str) {
        let mut slot = match self.file.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(mut file) = slot.take() else {
            return;
        };
        let _ = file.write_all(message.as_bytes());
        let _ = file.flush();
    }
}

enum ProcessSetup {
    DaemonParent(libc::pid_t),
    Run {
        guard: Option<PidFileGuard>,
        startup: Option<StartupReport>,
    },
}

struct PidFileGuard {
    path: std::path::PathBuf,
    contents: String,
    _lock_file: File,
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        remove_pid_file_if_matches(&self.path, &self.contents);
    }
}

struct PidFileReservation {
    path: std::path::PathBuf,
    file: File,
}

impl PidFileReservation {
    fn acquire(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        // SAFETY: flock operates on the valid descriptor owned by `file`.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EWOULDBLOCK)
                || error.raw_os_error() == Some(libc::EAGAIN)
            {
                let running_pid = fs::read_to_string(path)
                    .ok()
                    .and_then(|contents| parse_pid_file(&contents).ok())
                    .filter(|(pid, start)| process_start_time(*pid).ok() == Some(*start))
                    .map(|(pid, _)| format!(" (PID {pid})"))
                    .unwrap_or_default();
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("daemon is already running or starting{running_pid}"),
                ));
            }
            return Err(error);
        }

        file.seek(SeekFrom::Start(0))?;
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        if let Ok((pid, start_time)) = parse_pid_file(&contents)
            && process_start_time(pid).ok() == Some(start_time)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("daemon is already running with PID {pid}"),
            ));
        }
        if !contents.is_empty() {
            let _ = fs::remove_file(active_config_path(path));
        }
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    fn activate(mut self, config: &Config) -> io::Result<PidFileGuard> {
        // SAFETY: getpid has no preconditions and returns this process's PID.
        let pid = unsafe { libc::getpid() };
        let start_time = process_start_time(pid)?;
        let contents = format!("{pid}\n{start_time}\n");
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(contents.as_bytes())?;
        self.file.sync_all()?;

        let active_config = active_config_json(config)?;
        let active_config_path = active_config_path(&self.path);
        let mut config_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&active_config_path)?;
        config_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        config_file.write_all(active_config.as_bytes())?;
        config_file.sync_all()?;

        Ok(PidFileGuard {
            path: self.path.clone(),
            contents,
            _lock_file: self.file,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum DaemonStatus {
    Stopped,
    Starting,
    Running {
        pid: libc::pid_t,
        config: Option<String>,
    },
}

fn daemon_status(path: &Path) -> io::Result<DaemonStatus> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(DaemonStatus::Stopped),
        Err(error) => return Err(error),
    };

    if let Ok((pid, start_time)) = parse_pid_file(&contents)
        && process_start_time(pid).ok() == Some(start_time)
    {
        let config_path = active_config_path(path);
        let config = match fs::read_to_string(config_path) {
            Ok(text) if serde_json::from_str::<serde_json::Value>(&text).is_ok() => Some(text),
            Ok(_) => None,
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        return Ok(DaemonStatus::Running { pid, config });
    }

    if pid_file_lock_is_held(path)? {
        return Ok(DaemonStatus::Starting);
    }
    if !contents.is_empty() {
        remove_pid_file_if_matches(path, &contents);
    }
    Ok(DaemonStatus::Stopped)
}

fn pid_file_lock_is_held(path: &Path) -> io::Result<bool> {
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    // SAFETY: flock operates on the valid descriptor owned by `file`.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK)
            || error.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(true);
        }
        return Err(error);
    }
    // SAFETY: this unlocks the exclusive flock acquired above.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(false)
}

fn active_config_path(pid_file: &Path) -> std::path::PathBuf {
    let mut path = pid_file.as_os_str().to_os_string();
    path.push(".config.json");
    path.into()
}

fn active_config_json(config: &Config) -> io::Result<String> {
    let encodings = config.encodings.as_ref().map(|encodings| {
        encodings
            .iter()
            .map(|encoding| match encoding {
                RfbEncoding::Raw => "raw",
                RfbEncoding::Hextile => "hextile",
                RfbEncoding::Tight => "tight",
                RfbEncoding::Zlib => "zlib",
                RfbEncoding::Zrle => "zrle",
                RfbEncoding::CopyRect => "copyrect",
            })
            .collect::<Vec<_>>()
    });
    let auth_mode = match config.auth_mode {
        AuthMode::VeNCrypt => "vencrypt",
        AuthMode::Vnc => "vnc",
        AuthMode::AppleDh => "apple-dh",
    };
    let log_target = match config.log_target {
        LogTarget::Stderr => "stderr",
        LogTarget::File => "file",
        LogTarget::Journald => "journald",
    };
    let path_value = |path: Option<&Path>| path.map(|path| path.to_string_lossy().into_owned());
    let value = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "listen": config.listen.to_string(),
        "port": config.port,
        "capture_probe": path_value(config.capture_probe.as_deref()),
        "enable_input": config.enable_input,
        "enable_cursor": config.enable_cursor,
        "enable_clipboard": config.enable_clipboard,
        "enable_apple_media": config.enable_apple_media,
        "max_clients": config.max_clients,
        "client_timeout": config.client_timeout,
        "handshake_timeout": config.handshake_timeout,
        "compression_level": config.compression_level,
        "scale_filter": config.scale_filter.name(),
        "encodings": encodings,
        "auth_mode": auth_mode,
        "tls_cert": path_value(config.tls_cert.as_deref()),
        "tls_key": path_value(config.tls_key.as_deref()),
        "password_file": path_value(config.password_file.as_deref()),
        "daemonize": config.daemonize,
        "log_target": log_target,
        "log_file": path_value(config.log_file.as_deref()),
        "log_max_size": config.log_max_size,
        "log_level": config.log_level.name(),
        "log_max_rotations": config.log_max_rotations,
        "pid_file": path_value(config.pid_file.as_deref()),
        "config_file": path_value(config.config_file.as_deref()),
    });
    serde_json::to_string_pretty(&value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn stop_daemon(path: &Path) -> io::Result<bool> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let (pid, expected_start_time) = parse_pid_file(&contents)?;
    if process_start_time(pid).ok() != Some(expected_start_time) {
        remove_pid_file_if_matches(path, &contents);
        return Ok(false);
    }

    // SAFETY: pid was parsed and validated against /proc; SIGTERM requests a
    // graceful shutdown and does not access memory in this process.
    if unsafe { libc::kill(pid, libc::SIGTERM) } < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            remove_pid_file_if_matches(path, &contents);
            return Ok(false);
        }
        return Err(error);
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if process_start_time(pid).ok() != Some(expected_start_time) {
            remove_pid_file_if_matches(path, &contents);
            return Ok(true);
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("daemon PID {pid} did not exit after SIGTERM"),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn parse_pid_file(contents: &str) -> io::Result<(libc::pid_t, u64)> {
    let mut fields = contents.split_whitespace();
    let pid = fields
        .next()
        .and_then(|value| value.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid daemon PID file"))?;
    let start_time = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid daemon PID file"))?;
    Ok((pid, start_time))
}

fn process_start_time(pid: libc::pid_t) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let closing_paren = stat
        .rfind(')')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid proc stat"))?;
    stat[closing_paren + 1..]
        .split_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing process start time"))
}

fn remove_pid_file_if_matches(path: &Path, expected_contents: &str) {
    if fs::read_to_string(path).is_ok_and(|contents| contents == expected_contents) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(active_config_path(path));
    }
}

fn redirect_output(output: File) -> io::Result<()> {
    let source_fd = output.as_raw_fd();
    for target_fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: source_fd refers to the open output file and target_fd is a
        // standard output descriptor; dup2 reports any OS-level failure.
        if unsafe { libc::dup2(source_fd, target_fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let source_fd = output.into_raw_fd();
    if source_fd > libc::STDERR_FILENO {
        // SAFETY: into_raw_fd transfers ownership, so close source_fd here
        // after stdout/stderr have their own duplicated descriptors.
        if unsafe { libc::close(source_fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pid_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "rvncserver-main-test-{}-{}.pid",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ))
    }

    #[test]
    fn pid_file_reservation_rejects_a_second_instance_and_reports_starting() {
        let path = test_pid_path();
        let _ = fs::remove_file(&path);
        let reservation = PidFileReservation::acquire(&path).unwrap();

        assert_eq!(daemon_status(&path).unwrap(), DaemonStatus::Starting);
        let second = match PidFileReservation::acquire(&path) {
            Ok(_) => panic!("second reservation unexpectedly succeeded"),
            Err(error) => error,
        };
        assert_eq!(second.kind(), io::ErrorKind::AlreadyExists);

        drop(reservation);
        assert_eq!(daemon_status(&path).unwrap(), DaemonStatus::Stopped);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn status_reads_the_active_config_sidecar_for_a_live_pid() {
        let path = test_pid_path();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(active_config_path(&path));
        let pid = unsafe { libc::getpid() };
        let start_time = process_start_time(pid).unwrap();
        let contents = format!("{pid}\n{start_time}\n");
        fs::write(&path, &contents).unwrap();
        fs::write(active_config_path(&path), "{\"port\": 5901}").unwrap();

        assert_eq!(
            daemon_status(&path).unwrap(),
            DaemonStatus::Running {
                pid,
                config: Some("{\"port\": 5901}".to_string()),
            }
        );
        remove_pid_file_if_matches(&path, &contents);
    }

    #[test]
    fn active_config_snapshot_is_valid_json_and_includes_effective_defaults() {
        let config_path = test_pid_path().with_extension("config.json");
        fs::write(&config_path, "{}").unwrap();
        let command = cli::parse_args([
            std::ffi::OsString::from("--config"),
            config_path.as_os_str().to_owned(),
        ])
        .unwrap();
        fs::remove_file(config_path).unwrap();
        let Command::Run(config) = command else {
            panic!("expected default run configuration");
        };
        let snapshot = active_config_json(&config).unwrap();
        let value: serde_json::Value = serde_json::from_str(&snapshot).unwrap();
        assert_eq!(value["listen"], config.listen.to_string());
        assert_eq!(value["port"], config.port);
        assert_eq!(value["enable_cursor"], config.enable_cursor);
        assert_eq!(value["daemonize"], config.daemonize);
    }

    #[test]
    fn startup_report_delivers_only_the_first_message() {
        let (report, mut reader) = StartupReport::create().unwrap();
        report.started();
        report.failed("late failure");

        let mut contents = String::new();
        reader.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, STARTUP_STARTED);
    }

    #[test]
    fn startup_report_classification() {
        assert_eq!(parse_startup_report(STARTUP_STARTED), Ok(()));
        assert_eq!(
            parse_startup_report("error: failed to bind 127.0.0.1:5900: Address already in use"),
            Err("failed to bind 127.0.0.1:5900: Address already in use".to_string())
        );
        assert_eq!(
            parse_startup_report(""),
            Err("daemon exited during startup without reporting a reason".to_string())
        );
        assert!(parse_startup_report("unexpected text").is_err());
    }

    #[test]
    fn startup_report_read_stops_at_eof() {
        let (mut writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
        let reader: std::os::fd::OwnedFd = reader.into();
        let mut reader = File::from(reader);
        writer.write_all(b"started").unwrap();
        drop(writer);

        assert_eq!(read_startup_report(&mut reader).unwrap(), b"started");
    }
}
