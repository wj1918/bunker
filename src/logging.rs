//! Structured logging setup using tracing.

use crate::config::{FileLoggingConfig, LogFormat, LogRotation, LoggingConfig};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, IsTerminal};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::Subscriber;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

/// Guard that must be kept alive for the duration of the program.
/// When dropped, flushes and closes the file writer.
pub struct LogGuard {
    _file_guard: Option<WorkerGuard>,
}

/// The file writer's guard, parked where `shutdown` can reach it. The process
/// usually ends through `std::process::exit` (tray Quit, Ctrl-C), which runs
/// no destructors — so a guard owned by `main` would never be dropped and the
/// last buffered log lines would be lost.
static FILE_GUARD: std::sync::Mutex<Option<WorkerGuard>> = std::sync::Mutex::new(None);

impl LogGuard {
    fn holding(guard: Option<WorkerGuard>) -> LogGuard {
        if let Some(guard) = guard {
            *FILE_GUARD.lock().unwrap_or_else(|p| p.into_inner()) = Some(guard);
        }
        LogGuard { _file_guard: None }
    }
}

/// Flush buffered log lines to the log file. Call before exiting the process.
pub fn shutdown() {
    // Dropping the guard flushes the writer thread and waits for it.
    drop(FILE_GUARD.lock().unwrap_or_else(|p| p.into_inner()).take());
}

/// The level used when neither `RUST_LOG` nor `logging.level` sets one.
///
/// `log_requests: false` used to switch logging off entirely, which also
/// silenced warnings and errors — including every request the proxy refused.
/// It now only lowers the default to "warn": the routine lines go, the ones
/// that report a problem stay.
fn default_level(log_requests: bool) -> &'static str {
    if log_requests {
        "info"
    } else {
        "warn"
    }
}

/// Initialize the logging system based on configuration.
/// Returns a guard that must be kept alive for file logging to work.
///
/// `cli_level` comes from `-v`, `-q` or `--log-level`, and replaces
/// `logging.level` for this run.
pub fn init_logging(config: &LoggingConfig, cli_level: Option<&str>) -> LogGuard {
    // Precedence: RUST_LOG env var (ad-hoc debugging) > command line >
    // logging.level config > built-in default. A malformed config value is
    // logged-and-fallen-back rather than panicked at startup so a typo in YAML
    // doesn't take the proxy down.
    let fallback = default_level(config.log_requests);
    let env_filter = if let Ok(env) = std::env::var("RUST_LOG") {
        EnvFilter::try_new(&env).unwrap_or_else(|_| {
            eprintln!("WARNING: invalid RUST_LOG ({env:?}), falling back to '{fallback}'");
            EnvFilter::new(fallback)
        })
    } else if let Some(level) = cli_level {
        EnvFilter::try_new(level).unwrap_or_else(|_| {
            eprintln!("WARNING: invalid --log-level ({level:?}), falling back to '{fallback}'");
            EnvFilter::new(fallback)
        })
    } else if let Some(cfg_level) = config
        .level
        .as_deref()
        .filter(|s| !s.is_empty() && config.log_requests)
    {
        EnvFilter::try_new(cfg_level).unwrap_or_else(|_| {
            eprintln!(
                "WARNING: invalid logging.level ({cfg_level:?}), falling back to '{fallback}'"
            );
            EnvFilter::new(fallback)
        })
    } else {
        EnvFilter::new(fallback)
    };

    // The console uses `logging.format`. The file uses `logging.file.format`
    // when set, and otherwise the same format as the console.
    //
    // A log folder that cannot be created or written used to panic at
    // startup — at every login, for a startup entry. Now Bunker runs with
    // console logging only and says why.
    let mut file_problem = None;
    let (file_layer, guard) = match config.file.as_ref().map(create_file_writer) {
        Some(Ok((file_writer, guard))) => {
            FILE_LOGGING.store(true, Ordering::Relaxed);
            let layer = format_layer(&config.file_format(), file_writer, Target::File);
            (Some(layer), Some(guard))
        }
        Some(Err(problem)) => {
            file_problem = Some(problem);
            (None, None)
        }
        None => (None, None),
    };

    // Messages already printed as plain text (see `warning`) are kept off
    // the console layer, so they appear there once.
    let console = format_layer(&config.format, io::stdout, Target::Console)
        .with_filter(filter_fn(|meta| meta.target() != FILE_ONLY));
    tracing_subscriber::registry()
        .with(env_filter)
        .with(console)
        .with(file_layer)
        .init();
    if let Some(problem) = file_problem {
        // Only the console is left, so plain text alone.
        eprintln!("ERROR: {problem}. Logging to the console only.");
    }
    LogGuard::holding(guard)
}

/// Target of events meant for the log file only: their text has already
/// been printed to the console as plain text.
const FILE_ONLY: &str = "bunker::notice";

/// Report a problem at startup: `WARNING: <message>` on stderr, and a
/// warning line in the log file when there is one.
///
/// Each startup warning used to be printed twice in a terminal: once plain,
/// and once more by the console log layer as "WARN ... WARNING: ...".
pub fn warning(message: &str) {
    eprintln!("WARNING: {message}");
    tracing::warn!(target: FILE_ONLY, "{message}");
}

/// Like `warning`, for text that carries its own label ("Tip: ...",
/// "WARNING: ..."): printed as it is, logged without a doubled label.
// Only the Windows firewall and folder checks have such text so far.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn notice(text: &str) {
    match text.strip_prefix("WARNING: ") {
        Some(message) => warning(message),
        None => {
            eprintln!("{text}");
            tracing::info!(target: FILE_ONLY, "{text}");
        }
    }
}

/// Put an error that stops Bunker, already printed to stderr, into the log
/// file. Before logging is set up this does nothing.
pub fn record_error(message: &str) {
    tracing::error!(target: FILE_ONLY, "{message}");
}

/// A status line for stdout that is also worth a line in the log file.
/// A failed write is ignored: `println!` panics when stdout is a pipe whose
/// reader has gone away.
pub fn status(text: &str) {
    status_logged_as(text, text);
}

/// Like `status`, with a different text for the log file: a block meant
/// for a person reading the console reads badly as one log entry.
pub fn status_logged_as(text: &str, log_line: &str) {
    use std::io::Write;
    let _ = writeln!(io::stdout(), "{}", text.trim_end());
    tracing::info!(target: FILE_ONLY, "{log_line}");
}

/// Whether the console may use colour codes: only for a terminal, and not
/// when `NO_COLOR` is set to anything (https://no-color.org).
fn console_colour(is_terminal: bool, no_color: Option<std::ffi::OsString>) -> bool {
    is_terminal && no_color.is_none_or(|v| v.is_empty())
}

/// Whether log lines are going to a file: set once `init_logging` has opened
/// it. The cleanup task has nothing to do otherwise.
static FILE_LOGGING: AtomicBool = AtomicBool::new(false);

/// Where a log layer writes.
#[derive(Clone, Copy, PartialEq)]
enum Target {
    Console,
    File,
}

/// A layer that writes events to `writer` in `format`.
fn format_layer<S, W>(
    format: &LogFormat,
    writer: W,
    target: Target,
) -> Box<dyn Layer<S> + Send + Sync + 'static>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    match format {
        LogFormat::Json => fmt::layer().json().with_writer(writer).boxed(),
        // Colour codes are for a terminal; in a file they are just noise.
        LogFormat::Text if target == Target::File => {
            fmt::layer().with_ansi(false).with_writer(writer).boxed()
        }
        // The console layer writes to stdout. Colour codes in a pipe or a
        // redirected file are just noise too.
        LogFormat::Text => {
            let colour = console_colour(io::stdout().is_terminal(), std::env::var_os("NO_COLOR"));
            fmt::layer().with_ansi(colour).with_writer(writer).boxed()
        }
    }
}

fn create_file_writer(
    config: &FileLoggingConfig,
) -> Result<(tracing_appender::non_blocking::NonBlocking, WorkerGuard), String> {
    let cannot = |e: &dyn std::fmt::Display| {
        format!(
            "cannot write log files in logging.file.log_dir {:?}: {e}",
            config.log_dir
        )
    };
    fs::create_dir_all(&config.log_dir).map_err(|e| cannot(&e))?;

    let rotation = match config.rotation {
        LogRotation::Daily => Rotation::DAILY,
        LogRotation::Hourly => Rotation::HOURLY,
        LogRotation::Never => Rotation::NEVER,
    };

    // `RollingFileAppender::new` panics when it cannot open the file; the
    // builder reports it instead.
    let file_appender = RollingFileAppender::builder()
        .rotation(rotation)
        .filename_prefix(&config.file_prefix)
        .build(&config.log_dir)
        .map_err(|e| cannot(&e))?;

    Ok(tracing_appender::non_blocking(file_appender))
}

/// Spawn a background task to compress rotated logs and clean up old files.
pub fn spawn_log_cleanup_task(config: Arc<LoggingConfig>) {
    if !FILE_LOGGING.load(Ordering::Relaxed) {
        return;
    }
    if let Some(ref file_config) = config.file {
        let log_dir = file_config.log_dir.clone();
        let file_prefix = file_config.file_prefix.clone();
        let rotation = file_config.rotation.clone();
        let max_age_days = file_config.max_age_days;
        let max_total_bytes = file_config.max_total_size_mb.saturating_mul(1024 * 1024);
        let compress = file_config.compress;

        tokio::spawn(async move {
            // Initial run after 1 minute
            tokio::time::sleep(Duration::from_secs(60)).await;
            loop {
                if compress {
                    compress_rotated_logs(&log_dir, &file_prefix, &rotation);
                }
                if max_age_days > 0 {
                    cleanup_old_logs(&log_dir, &file_prefix, &rotation, max_age_days);
                }
                if max_total_bytes > 0 {
                    enforce_size_cap(&log_dir, &file_prefix, &rotation, max_total_bytes);
                }
                // Then every 10 minutes: often enough for the size cap to
                // keep up with a flood, and to catch rotated logs promptly.
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
        });
    }
}

/// A file in the log folder that Bunker's file writer produced, told by its
/// name: `{prefix}.{date}`, optionally gzipped, where the date is
/// `YYYY-MM-DD` (daily rotation) or `YYYY-MM-DD-HH` (hourly).
#[derive(Debug, PartialEq, Eq)]
struct RotatedLog<'a> {
    /// The date part, which sorts in time order.
    date: &'a str,
    compressed: bool,
}

/// Recognise a rotated log file by its name. Anything else in the folder —
/// even a name that merely starts with the prefix, such as `proxy.log.bak` —
/// is not Bunker's to compress or delete.
fn rotated_log<'a>(filename: &'a str, prefix: &str) -> Option<RotatedLog<'a>> {
    let rest = filename.strip_prefix(prefix)?.strip_prefix('.')?;
    let (date, compressed) = match rest.strip_suffix(".gz") {
        Some(date) => (date, true),
        None => (rest, false),
    };
    let shape_ok = |pattern: &str| {
        date.len() == pattern.len()
            && date.bytes().zip(pattern.bytes()).all(|(c, p)| match p {
                b'9' => c.is_ascii_digit(),
                _ => c == p,
            })
    };
    (shape_ok("9999-99-99") || shape_ok("9999-99-99-99")).then_some(RotatedLog { date, compressed })
}

/// The date part of the file being written now, in the writer's own format
/// (tracing-appender names files in UTC). `None` without rotation: then the
/// file is the bare prefix, which `rotated_log` never matches.
fn active_log_date(rotation: &LogRotation) -> Option<String> {
    let format = match rotation {
        LogRotation::Daily => "%Y-%m-%d",
        LogRotation::Hourly => "%Y-%m-%d-%H",
        LogRotation::Never => return None,
    };
    Some(chrono::Utc::now().format(format).to_string())
}

/// Compress rotated log files that haven't been compressed yet.
/// Rotated files have a date suffix like "proxy.log.2024-01-15". The file for
/// the current period, and the newest one whatever the clock says, may still
/// be written to and are left alone.
fn compress_rotated_logs(log_dir: &str, file_prefix: &str, rotation: &LogRotation) {
    let active = active_log_date(rotation);

    let entries = match fs::read_dir(log_dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read log directory for compression");
            return;
        }
    };

    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();

        // Reject symlinks (and anything that isn't a regular file).
        // `path.is_file()` would follow symlinks — letting an attacker who
        // can write to the log directory swap a benign rotated log for a
        // symlink to any file the bunker user can read, then have us
        // compress and rewrite it. Use DirEntry::file_type which calls
        // fstatat with AT_SYMLINK_NOFOLLOW (no separate stat). A narrow
        // TOCTOU window remains between this check and `compress_file`'s
        // File::open — closing it fully requires O_NOFOLLOW (Unix) /
        // FILE_FLAG_OPEN_REPARSE_POINT (Windows), which we defer behind
        // a direct libc dep when the hourly job's threat model warrants it.
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }

        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(log) = rotated_log(filename, file_prefix) else {
            continue;
        };
        if !log.compressed {
            candidates.push((log.date.to_string(), path));
        }
    }

    // The newest file may be the one being written, even when the clock and
    // the writer disagree on the period (or nothing was logged since it
    // turned); it is compressed once a newer one appears. The file for the
    // current period is never compressed.
    candidates.sort();
    candidates.pop();
    candidates.retain(|(date, _)| active.as_deref() != Some(date.as_str()));

    for (_, path) in candidates {
        if let Err(e) = compress_file(&path) {
            tracing::warn!(path = %path.display(), error = %e, "Failed to compress log file");
        } else {
            tracing::info!(path = %path.display(), "Compressed rotated log file");
        }
    }
}

/// Compress a single file with gzip and remove the original.
fn compress_file(path: &Path) -> io::Result<()> {
    let gz_path = path.with_extension(
        path.extension()
            .map(|e| format!("{}.gz", e.to_string_lossy()))
            .unwrap_or_else(|| "gz".to_string()),
    );

    // Open input file
    let input = File::open(path)?;
    let reader = BufReader::new(input);

    // Create the compressed file, never replacing one: an existing .gz holds
    // an earlier copy of these lines.
    let output = File::options()
        .write(true)
        .create_new(true)
        .open(&gz_path)?;
    let writer = BufWriter::new(output);
    let mut encoder = GzEncoder::new(writer, Compression::default());

    // Copy data through compressor
    io::copy(&mut BufReader::new(reader), &mut encoder)?;
    encoder.finish()?;

    // Remove original file
    fs::remove_file(path)?;

    Ok(())
}

fn cleanup_old_logs(log_dir: &str, file_prefix: &str, rotation: &LogRotation, max_age_days: u64) {
    let max_age = Duration::from_secs(max_age_days.saturating_mul(24 * 60 * 60));
    let active = active_log_date(rotation);

    let entries = match fs::read_dir(log_dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read log directory for cleanup");
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();

        // Reject symlinks — see compress_rotated_logs for rationale. Without
        // this check, an attacker who can write to the log dir could swap a
        // benign rotated log for a symlink to an arbitrary file the bunker
        // user can delete, and we'd happily unlink it.
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }

        // Only rotated log files, never the one being written.
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        match rotated_log(filename, file_prefix) {
            Some(log) if active.as_deref() != Some(log.date) => {}
            _ => continue,
        }

        // Check file age via symlink_metadata so we never follow a symlink
        // installed between the file_type check above and this stat.
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if metadata.is_symlink() {
            // Defense in depth — file_type already rejected symlinks above,
            // but if a swap happened in the window in between, catch it here.
            continue;
        }

        let modified = match metadata.modified() {
            Ok(m) => m,
            Err(_) => continue,
        };

        let age = match SystemTime::now().duration_since(modified) {
            Ok(a) => a,
            Err(_) => continue,
        };

        if age > max_age {
            if let Err(e) = fs::remove_file(&path) {
                tracing::warn!(path = %path.display(), error = %e, "Failed to delete old log file");
            } else {
                tracing::info!(path = %path.display(), age_days = age.as_secs() / 86400, "Deleted old log file");
            }
        }
    }
}

/// Keep the log files under `max_bytes` in total by deleting rotated ones,
/// oldest first. The file being written — the current period's, the newest
/// one, or with `rotation: never` the bare prefix — counts toward the total
/// but is never deleted.
fn enforce_size_cap(log_dir: &str, file_prefix: &str, rotation: &LogRotation, max_bytes: u64) {
    let active = active_log_date(rotation);

    let entries = match fs::read_dir(log_dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read log directory for the size cap");
            return;
        }
    };

    let mut total: u64 = 0;
    let mut rotated = Vec::new();
    for entry in entries.flatten() {
        // Regular files only, never through a symlink; see
        // compress_rotated_logs.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name == file_prefix {
            total = total.saturating_add(metadata.len());
        } else if let Some(log) = rotated_log(name, file_prefix) {
            total = total.saturating_add(metadata.len());
            rotated.push((log.date.to_string(), entry.path(), metadata.len()));
        }
    }
    if total <= max_bytes {
        return;
    }

    // Oldest first; the newest and the current period's stay.
    rotated.sort();
    let newest = rotated.last().map(|(date, _, _)| date.clone());
    rotated.retain(|(date, _, _)| Some(date) != newest.as_ref() && Some(date) != active.as_ref());

    for (_, path, len) in rotated {
        if total <= max_bytes {
            return;
        }
        match fs::remove_file(&path) {
            Ok(()) => {
                total = total.saturating_sub(len);
                tracing::info!(path = %path.display(), "Deleted log file to stay under max_total_size_mb");
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "Failed to delete log file");
            }
        }
    }
    if total > max_bytes {
        tracing::warn!(
            total_mb = total / (1024 * 1024),
            "Log files are over logging.file.max_total_size_mb, but only the file being written is left"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_format_default() {
        assert_eq!(LogFormat::default(), LogFormat::Text);
    }

    #[test]
    fn test_log_rotation_default() {
        assert_eq!(LogRotation::default(), LogRotation::Daily);
    }

    #[test]
    fn test_file_logging_config_default() {
        let config = FileLoggingConfig::default();
        assert_eq!(config.log_dir, "logs");
        assert_eq!(config.file_prefix, "proxy.log");
        assert_eq!(config.max_age_days, 7);
        assert!(config.compress);
    }

    #[test]
    fn test_logging_config_default() {
        let config = LoggingConfig::default();
        assert!(config.log_requests);
        assert_eq!(config.format, LogFormat::Text);
        assert!(config.file.is_none());
    }

    /// Regression: `log_requests: false` disabled logging altogether, so
    /// refusals, warnings and errors went unrecorded.
    #[test]
    fn log_requests_off_still_leaves_warnings_on() {
        assert_eq!(default_level(true), "info");
        assert_eq!(default_level(false), "warn");
    }

    #[test]
    fn only_dated_files_with_the_prefix_are_rotated_logs() {
        let log = |date, compressed| Some(RotatedLog { date, compressed });
        assert_eq!(
            rotated_log("proxy.log.2026-01-15", "proxy.log"),
            log("2026-01-15", false)
        );
        assert_eq!(
            rotated_log("proxy.log.2026-01-15-07", "proxy.log"),
            log("2026-01-15-07", false)
        );
        assert_eq!(
            rotated_log("proxy.log.2026-01-15.gz", "proxy.log"),
            log("2026-01-15", true)
        );
        for other in [
            "proxy.log",
            "proxy.log.bak",
            "proxy.logs-old.zip",
            "proxy.log.2026-01-15.bak",
            "proxy.log.2026-1-15",
            "proxy.log.2026-01-15-7",
            "proxy.log2026-01-15",
            "config.yaml",
        ] {
            assert_eq!(rotated_log(other, "proxy.log"), None, "{other}");
        }
    }

    /// A fresh, empty folder for one test.
    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("bunker-log-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Regression: every file whose name merely started with the prefix was
    /// compressed and later deleted, and with hourly rotation the file being
    /// written was too (the "current file" was worked out as a daily one).
    #[test]
    fn compression_touches_only_finished_rotated_logs() {
        let dir = scratch_dir("compress");
        let current = active_log_date(&LogRotation::Hourly).unwrap();
        for name in [
            "config.yaml".to_string(),
            "proxy.log.bak".to_string(),
            "proxy.log.2020-01-01-00".to_string(),
            "proxy.log.2020-01-01-01".to_string(),
            format!("proxy.log.{current}"),
        ] {
            fs::write(dir.join(name), "line\n").unwrap();
        }

        compress_rotated_logs(dir.to_str().unwrap(), "proxy.log", &LogRotation::Hourly);
        assert_eq!(
            names_in(&dir),
            [
                "config.yaml".to_string(),
                "proxy.log.2020-01-01-00.gz".to_string(),
                "proxy.log.2020-01-01-01.gz".to_string(),
                format!("proxy.log.{current}"),
                "proxy.log.bak".to_string(),
            ]
        );

        // An existing .gz is never overwritten.
        fs::write(dir.join("proxy.log.2020-01-01-00"), "again\n").unwrap();
        compress_rotated_logs(dir.to_str().unwrap(), "proxy.log", &LogRotation::Hourly);
        assert!(dir.join("proxy.log.2020-01-01-00").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_newest_rotated_log_is_left_for_the_writer() {
        let dir = scratch_dir("newest");
        // Dates in the past: the writer may not have rolled over yet.
        fs::write(dir.join("proxy.log.2020-01-01"), "a\n").unwrap();
        fs::write(dir.join("proxy.log.2020-01-02"), "b\n").unwrap();
        compress_rotated_logs(dir.to_str().unwrap(), "proxy.log", &LogRotation::Daily);
        assert_eq!(
            names_in(&dir),
            ["proxy.log.2020-01-01.gz", "proxy.log.2020-01-02"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deletion_by_age_touches_only_rotated_logs() {
        let dir = scratch_dir("delete");
        for name in [
            "config.yaml",
            "proxy.log.bak",
            "proxy.log.2020-01-01.gz",
            "proxy.log",
        ] {
            fs::write(dir.join(name), "x\n").unwrap();
        }
        let old = SystemTime::now() - Duration::from_secs(30 * 24 * 3600);
        for name in names_in(&dir) {
            File::options()
                .write(true)
                .open(dir.join(&name))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }

        cleanup_old_logs(dir.to_str().unwrap(), "proxy.log", &LogRotation::Daily, 7);
        assert_eq!(
            names_in(&dir),
            ["config.yaml", "proxy.log", "proxy.log.bak"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression (C1): nothing bounded the total size of the log files, so
    /// a flood of logged connections could fill the disk within the
    /// max_age_days window.
    #[test]
    fn the_size_cap_deletes_the_oldest_rotated_logs_first() {
        let dir = scratch_dir("sizecap");
        let current = active_log_date(&LogRotation::Daily).unwrap();
        let kb = |n: usize| "x".repeat(n * 1024);
        for (name, size) in [
            ("proxy.log.2020-01-01.gz".to_string(), 10),
            ("proxy.log.2020-01-02.gz".to_string(), 10),
            ("proxy.log.2020-01-03".to_string(), 10),
            (format!("proxy.log.{current}"), 30),
            ("config.yaml".to_string(), 50),
            ("proxy.log.bak".to_string(), 50),
        ] {
            fs::write(dir.join(name), kb(size)).unwrap();
        }
        let path = dir.to_str().unwrap();

        // Under the cap: nothing happens. (Other files do not count.)
        enforce_size_cap(path, "proxy.log", &LogRotation::Daily, 60 * 1024);
        assert_eq!(names_in(&dir).len(), 6);

        // 60 KiB of logs against a 45 KiB cap: the two oldest go.
        enforce_size_cap(path, "proxy.log", &LogRotation::Daily, 45 * 1024);
        assert_eq!(
            names_in(&dir),
            [
                "config.yaml".to_string(),
                "proxy.log.2020-01-03".to_string(),
                format!("proxy.log.{current}"),
                "proxy.log.bak".to_string(),
            ]
        );

        // A cap below the current file: everything else rotated goes, the
        // current file stays.
        enforce_size_cap(path, "proxy.log", &LogRotation::Daily, 1);
        assert_eq!(
            names_in(&dir),
            [
                "config.yaml".to_string(),
                format!("proxy.log.{current}"),
                "proxy.log.bak".to_string(),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_size_cap_leaves_the_newest_log_when_the_clock_disagrees() {
        let dir = scratch_dir("sizecap-newest");
        fs::write(dir.join("proxy.log.2020-01-01"), "a".repeat(1024)).unwrap();
        fs::write(dir.join("proxy.log.2020-01-02"), "b".repeat(1024)).unwrap();
        enforce_size_cap(dir.to_str().unwrap(), "proxy.log", &LogRotation::Daily, 1);
        assert_eq!(names_in(&dir), ["proxy.log.2020-01-02"]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression: a log folder that could not be created made the file
    /// writer panic at startup.
    #[test]
    fn an_unusable_log_folder_is_an_error_not_a_panic() {
        let dir = scratch_dir("unusable");
        // A file where the folder should be.
        let blocked = dir.join("not-a-folder");
        fs::write(&blocked, "x").unwrap();
        let config = FileLoggingConfig {
            log_dir: blocked.join("logs").to_string_lossy().into_owned(),
            ..FileLoggingConfig::default()
        };
        let problem = create_file_writer(&config).err().unwrap();
        assert!(problem.contains("logging.file.log_dir"), "{problem}");

        // And a usable one still works.
        let config = FileLoggingConfig {
            log_dir: dir.join("logs").to_string_lossy().into_owned(),
            ..FileLoggingConfig::default()
        };
        let (_writer, guard) = create_file_writer(&config).unwrap();
        drop(guard);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression: colour codes were written to pipes and files, and
    /// NO_COLOR was ignored.
    #[test]
    fn colour_only_for_a_terminal_without_no_color() {
        assert!(console_colour(true, None));
        assert!(!console_colour(false, None));
        assert!(!console_colour(true, Some("1".into())));
        // An empty NO_COLOR does not count (no-color.org).
        assert!(console_colour(true, Some("".into())));
    }

    #[test]
    fn shutdown_is_safe_without_a_file_writer_and_when_repeated() {
        shutdown();
        shutdown();
    }
}
