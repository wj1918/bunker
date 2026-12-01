//! Structured logging setup using tracing.

use crate::config::{FileLoggingConfig, LogFormat, LogRotation, LoggingConfig};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::Subscriber;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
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
pub fn init_logging(config: &LoggingConfig) -> LogGuard {
    // Precedence: RUST_LOG env var (ad-hoc debugging) > logging.level config >
    // built-in default. A malformed config value is logged-and-fallen-back
    // rather than panicked at startup so a typo in YAML doesn't take the proxy down.
    let fallback = default_level(config.log_requests);
    let env_filter = if let Ok(env) = std::env::var("RUST_LOG") {
        EnvFilter::try_new(&env).unwrap_or_else(|_| {
            eprintln!("WARNING: invalid RUST_LOG ({env:?}), falling back to '{fallback}'");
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
    let (file_layer, guard) = match &config.file {
        Some(file_config) => {
            let (file_writer, guard) = create_file_writer(file_config);
            let layer = format_layer(&config.file_format(), file_writer, Target::File);
            (Some(layer), Some(guard))
        }
        None => (None, None),
    };

    tracing_subscriber::registry()
        .with(env_filter)
        .with(format_layer(&config.format, io::stdout, Target::Console))
        .with(file_layer)
        .init();
    LogGuard::holding(guard)
}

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
        LogFormat::Text => fmt::layer().with_writer(writer).boxed(),
    }
}

fn create_file_writer(
    config: &FileLoggingConfig,
) -> (tracing_appender::non_blocking::NonBlocking, WorkerGuard) {
    // Ensure log directory exists
    fs::create_dir_all(&config.log_dir).ok();

    let rotation = match config.rotation {
        LogRotation::Daily => Rotation::DAILY,
        LogRotation::Hourly => Rotation::HOURLY,
        LogRotation::Never => Rotation::NEVER,
    };

    let file_appender = RollingFileAppender::new(rotation, &config.log_dir, &config.file_prefix);

    tracing_appender::non_blocking(file_appender)
}

/// Spawn a background task to compress rotated logs and clean up old files.
pub fn spawn_log_cleanup_task(config: Arc<LoggingConfig>) {
    if let Some(ref file_config) = config.file {
        let log_dir = file_config.log_dir.clone();
        let file_prefix = file_config.file_prefix.clone();
        let max_age_days = file_config.max_age_days;
        let compress = file_config.compress;

        tokio::spawn(async move {
            // Initial run after 1 minute
            tokio::time::sleep(Duration::from_secs(60)).await;
            if compress {
                compress_rotated_logs(&log_dir, &file_prefix);
            }
            if max_age_days > 0 {
                cleanup_old_logs(&log_dir, &file_prefix, max_age_days);
            }

            // Then hourly (to catch rotated logs promptly)
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                if compress {
                    compress_rotated_logs(&log_dir, &file_prefix);
                }
                if max_age_days > 0 {
                    cleanup_old_logs(&log_dir, &file_prefix, max_age_days);
                }
            }
        });
    }
}

/// Compress rotated log files that haven't been compressed yet.
/// Rotated files have a date suffix like "proxy.log.2024-01-15".
/// With tracing-appender DAILY rotation, current file is "proxy.log.{today's date}".
fn compress_rotated_logs(log_dir: &str, file_prefix: &str) {
    // Get today's date suffix (UTC) - tracing-appender uses this format
    let today_suffix = chrono::Utc::now().format(".%Y-%m-%d").to_string();
    let today_filename = format!("{}{}", file_prefix, today_suffix);

    let entries = match fs::read_dir(log_dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read log directory for compression");
            return;
        }
    };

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

        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        // Skip if not a log file with our prefix
        if !filename.starts_with(file_prefix) {
            continue;
        }

        // Skip the current active log file (exact match with prefix, or today's dated file)
        if filename == file_prefix || filename == today_filename {
            continue;
        }

        // Skip already compressed files
        if filename.ends_with(".gz") {
            continue;
        }

        // This is a rotated log file - compress it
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

    // Create compressed output file
    let output = File::create(&gz_path)?;
    let writer = BufWriter::new(output);
    let mut encoder = GzEncoder::new(writer, Compression::default());

    // Copy data through compressor
    io::copy(&mut BufReader::new(reader), &mut encoder)?;
    encoder.finish()?;

    // Remove original file
    fs::remove_file(path)?;

    Ok(())
}

fn cleanup_old_logs(log_dir: &str, file_prefix: &str, max_age_days: u64) {
    let max_age = Duration::from_secs(max_age_days * 24 * 60 * 60);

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

        // Only process files starting with our prefix
        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) if name.starts_with(file_prefix) => name,
            _ => continue,
        };

        // Skip the current log file (exact match with prefix)
        if filename == file_prefix {
            continue;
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
    fn shutdown_is_safe_without_a_file_writer_and_when_repeated() {
        shutdown();
        shutdown();
    }
}
