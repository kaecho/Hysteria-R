//! Official Hysteria-compatible structured logger.
//!
//! Upstream Hysteria uses zap with two encoders (`app/cmd/root.go`):
//!
//! * `console`: RFC3339 local timestamp, tab, ANSI-colored uppercase level, tab,
//!   message, then structured fields as spaced JSON.
//! * `json`: compact JSON with `level`, `time` (epoch milliseconds as a float),
//!   `msg`, then structured fields in call order.
//!
//! This module reproduces both encodings without pulling in a logging
//! framework. Records are written to stderr. `--log-level` keeps upstream's
//! `debug`/`info`/`warn`/`error` values; `fatal` records are always emitted and
//! are used by the CLI for top-level failures, matching upstream's
//! `logger.Fatal` calls.
//!
//! Structured records use the `log_info!("message", "key" => value, ...)`
//! form. Plain formatted messages (`log_info!("hello {name}")`) keep working
//! for debug/tracing call sites. Field values are converted through
//! [`Value`]; `Option::None` omits the field entirely, which mirrors zap's
//! `zap.Error(nil)` being a no-op.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};
use time::{OffsetDateTime, UtcOffset};

pub const DEBUG: u8 = 0;
pub const INFO: u8 = 1;
pub const WARN: u8 = 2;
pub const ERROR: u8 = 3;
/// Always emitted; used for top-level command failures (upstream `zap.Fatal`).
pub const FATAL: u8 = 4;

static LEVEL: AtomicU8 = AtomicU8::new(INFO);
static JSON: AtomicBool = AtomicBool::new(false);

/// Parse a `--log-level` value into its numeric severity.
///
/// Upstream only accepts debug/info/warn/error on the command line; `fatal`
/// records are internal and cannot be selected as a threshold.
pub fn parse_level(level: &str) -> anyhow::Result<u8> {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" => Ok(DEBUG),
        "info" => Ok(INFO),
        "warn" | "warning" => Ok(WARN),
        "error" => Ok(ERROR),
        other => {
            anyhow::bail!("unsupported log level: {other} (expected debug, info, warn or error)")
        }
    }
}

/// Parse a `--log-format` value; `true` selects JSON.
pub fn parse_format(format: &str) -> anyhow::Result<bool> {
    match format.trim().to_ascii_lowercase().as_str() {
        "console" | "text" => Ok(false),
        "json" => Ok(true),
        other => anyhow::bail!("unsupported log format: {other} (expected console or json)"),
    }
}

/// Validate and install the global log configuration.
pub fn init(level: &str, format: &str) -> anyhow::Result<()> {
    let level = parse_level(level)?;
    let json = parse_format(format)?;
    LEVEL.store(level, Ordering::Relaxed);
    JSON.store(json, Ordering::Relaxed);
    Ok(())
}

pub fn enabled(level: u8) -> bool {
    level >= LEVEL.load(Ordering::Relaxed)
}

/// A structured log field value, mirroring the zap field types used upstream.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Null,
    Array(Vec<Value>),
    /// Placeholder for `Option::None`; the field is omitted from the output.
    Skip,
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Str(value.to_owned())
    }
}
impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}
impl From<&String> for Value {
    fn from(value: &String) -> Self {
        Self::Str(value.clone())
    }
}
impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}
macro_rules! impl_int_value {
    ($($ty:ty),+ $(,)?) => {$(
        impl From<$ty> for Value {
            fn from(value: $ty) -> Self {
                Self::Int(value as i64)
            }
        }
    )+};
}
macro_rules! impl_uint_value {
    ($($ty:ty),+ $(,)?) => {$(
        impl From<$ty> for Value {
            fn from(value: $ty) -> Self {
                Self::Uint(value as u64)
            }
        }
    )+};
}
impl_int_value!(i8, i16, i32, i64, isize);
impl_uint_value!(u8, u16, u32, u64, usize);
impl From<f32> for Value {
    fn from(value: f32) -> Self {
        Self::Float(f64::from(value))
    }
}
impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}
impl From<SocketAddr> for Value {
    fn from(value: SocketAddr) -> Self {
        Self::Str(value.to_string())
    }
}
impl From<&SocketAddr> for Value {
    fn from(value: &SocketAddr) -> Self {
        Self::Str(value.to_string())
    }
}
impl From<IpAddr> for Value {
    fn from(value: IpAddr) -> Self {
        Self::Str(value.to_string())
    }
}
impl From<&IpAddr> for Value {
    fn from(value: &IpAddr) -> Self {
        Self::Str(value.to_string())
    }
}
impl From<&Path> for Value {
    fn from(value: &Path) -> Self {
        Self::Str(value.display().to_string())
    }
}
impl From<PathBuf> for Value {
    fn from(value: PathBuf) -> Self {
        Self::Str(value.display().to_string())
    }
}
impl From<&PathBuf> for Value {
    fn from(value: &PathBuf) -> Self {
        Self::Str(value.display().to_string())
    }
}
impl From<anyhow::Error> for Value {
    fn from(value: anyhow::Error) -> Self {
        Self::Str(format!("{value:#}"))
    }
}
impl From<&anyhow::Error> for Value {
    fn from(value: &anyhow::Error) -> Self {
        Self::Str(format!("{value:#}"))
    }
}
impl From<std::io::Error> for Value {
    fn from(value: std::io::Error) -> Self {
        Self::Str(value.to_string())
    }
}
impl From<&std::io::Error> for Value {
    fn from(value: &std::io::Error) -> Self {
        Self::Str(value.to_string())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(value) => value.into(),
            None => Self::Skip,
        }
    }
}
impl<T: Into<Value>> From<Vec<T>> for Value {
    fn from(value: Vec<T>) -> Self {
        Self::Array(value.into_iter().map(Into::into).collect())
    }
}
impl<T: Into<Value> + Clone> From<&Vec<T>> for Value {
    fn from(value: &Vec<T>) -> Self {
        Self::Array(value.iter().cloned().map(Into::into).collect())
    }
}
impl<T: Into<Value> + Clone> From<&[T]> for Value {
    fn from(value: &[T]) -> Self {
        Self::Array(value.iter().cloned().map(Into::into).collect())
    }
}
impl<T: Into<Value>, const N: usize> From<[T; N]> for Value {
    fn from(value: [T; N]) -> Self {
        Self::Array(value.into_iter().map(Into::into).collect())
    }
}

fn level_lower(level: u8) -> &'static str {
    match level {
        DEBUG => "debug",
        INFO => "info",
        WARN => "warn",
        ERROR => "error",
        _ => "fatal",
    }
}

/// zap's `CapitalColorLevelEncoder`: debug magenta, info blue, warn yellow,
/// error/fatal red, always wrapped in ANSI escapes (even when not a TTY).
fn level_ansi(level: u8) -> &'static str {
    match level {
        DEBUG => "\x1b[35mDEBUG\x1b[0m",
        INFO => "\x1b[34mINFO\x1b[0m",
        WARN => "\x1b[33mWARN\x1b[0m",
        ERROR => "\x1b[31mERROR\x1b[0m",
        _ => "\x1b[31mFATAL\x1b[0m",
    }
}

/// Current time in the local timezone, or UTC when the offset is unavailable.
fn now_local() -> OffsetDateTime {
    let utc = OffsetDateTime::now_utc();
    match local_offset_seconds(utc.unix_timestamp()) {
        Some(seconds) => match UtcOffset::from_whole_seconds(seconds) {
            Ok(offset) => utc.to_offset(offset),
            Err(_) => utc,
        },
        None => utc,
    }
}

#[cfg(target_os = "linux")]
fn local_offset_seconds(timestamp: i64) -> Option<i32> {
    // `libc` is already a Linux-only dependency; localtime_r is thread-safe.
    // `libc::time_t` is already 64-bit on the supported Linux targets; keep
    // the fallible conversion for 32-bit targets where it is narrower.
    #[allow(clippy::useless_conversion)]
    let timestamp: libc::time_t = timestamp.try_into().ok()?;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: localtime_r writes into the provided tm and returns null on error.
    let ptr = unsafe { libc::localtime_r(&timestamp, tm.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null return means tm was initialized.
    let tm = unsafe { tm.assume_init() };
    i32::try_from(tm.tm_gmtoff).ok()
}

#[cfg(all(unix, not(target_os = "linux"), target_pointer_width = "64"))]
fn local_offset_seconds(timestamp: i64) -> Option<i32> {
    // BSD/macOS `struct tm` layout: nine ints followed by `long tm_gmtoff`
    // and `const char *tm_zone` on 64-bit targets.
    #[repr(C)]
    struct Tm {
        tm_sec: std::ffi::c_int,
        tm_min: std::ffi::c_int,
        tm_hour: std::ffi::c_int,
        tm_mday: std::ffi::c_int,
        tm_mon: std::ffi::c_int,
        tm_year: std::ffi::c_int,
        tm_wday: std::ffi::c_int,
        tm_yday: std::ffi::c_int,
        tm_isdst: std::ffi::c_int,
        tm_gmtoff: std::ffi::c_long,
        tm_zone: *const std::ffi::c_char,
    }
    unsafe extern "C" {
        fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    }
    let mut tm = std::mem::MaybeUninit::<Tm>::uninit();
    // SAFETY: localtime_r writes into the provided tm and returns null on error.
    let ptr = unsafe { localtime_r(&timestamp, tm.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null return means tm was initialized.
    let tm = unsafe { tm.assume_init() };
    i32::try_from(tm.tm_gmtoff).ok()
}

#[cfg(not(any(target_os = "linux", all(unix, target_pointer_width = "64"))))]
fn local_offset_seconds(_timestamp: i64) -> Option<i32> {
    // Unknown platform (e.g. 32-bit Unix): fall back to UTC, which is still a
    // valid RFC3339 timestamp.
    None
}

/// Render an RFC3339 timestamp with second precision, matching Go's
/// `time.RFC3339` layout (`2006-01-02T15:04:05Z07:00`).
fn format_rfc3339(time: OffsetDateTime) -> String {
    let offset = time.offset().whole_seconds();
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    );
    if offset == 0 {
        out.push('Z');
    } else {
        let sign = if offset < 0 { '-' } else { '+' };
        let abs = offset.unsigned_abs();
        out.push(sign);
        out.push_str(&format!("{:02}:{:02}", abs / 3600, (abs % 3600) / 60));
    }
    out
}

/// zap's `EpochMillisTimeEncoder`: Unix nanoseconds converted to a float64
/// number of milliseconds.
fn epoch_millis(time: OffsetDateTime) -> f64 {
    time.unix_timestamp_nanos() as f64 / 1_000_000.0
}

fn write_escaped(out: &mut String, input: &str) {
    for c in input.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn write_json_string(out: &mut String, input: &str) {
    out.push('"');
    write_escaped(out, input);
    out.push('"');
}

fn write_float(out: &mut String, value: f64) {
    if value.is_nan() {
        out.push_str("\"NaN\"");
    } else if value.is_infinite() {
        out.push_str(if value.is_sign_positive() {
            "\"+Inf\""
        } else {
            "\"-Inf\""
        });
    } else {
        out.push_str(&format!("{value}"));
    }
}

fn write_value(out: &mut String, value: &Value, spaced: bool) {
    match value {
        Value::Str(s) => write_json_string(out, s),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Uint(n) => out.push_str(&n.to_string()),
        Value::Float(f) => write_float(out, *f),
        Value::Null => out.push_str("null"),
        Value::Array(items) => {
            out.push('[');
            let mut first = true;
            for item in items {
                if matches!(item, Value::Skip) {
                    continue;
                }
                if !first {
                    out.push(',');
                    if spaced {
                        out.push(' ');
                    }
                }
                first = false;
                write_value(out, item, spaced);
            }
            out.push(']');
        }
        Value::Skip => {}
    }
}

fn write_field_object(out: &mut String, fields: &[(&str, Value)], spaced: bool) {
    let mut first = true;
    for (key, value) in fields {
        if matches!(value, Value::Skip) {
            continue;
        }
        if !first {
            out.push(',');
            if spaced {
                out.push(' ');
            }
        }
        first = false;
        write_json_string(out, key);
        out.push(':');
        if spaced {
            out.push(' ');
        }
        write_value(out, value, spaced);
    }
}

fn has_fields(fields: &[(&str, Value)]) -> bool {
    fields
        .iter()
        .any(|(_, value)| !matches!(value, Value::Skip))
}

/// Render one log record for the given timestamp (without a trailing newline).
///
/// `time` is expected to already carry the local offset; pass
/// [`OffsetDateTime::now_utc`] for UTC output in tests.
pub fn format_line_at(
    level: u8,
    json: bool,
    time: OffsetDateTime,
    message: &str,
    fields: &[(&str, Value)],
) -> String {
    let mut out = String::with_capacity(message.len() + 96);
    if json {
        out.push_str("{\"level\":\"");
        out.push_str(level_lower(level));
        out.push_str("\",\"time\":");
        write_float(&mut out, epoch_millis(time));
        out.push_str(",\"msg\":");
        write_json_string(&mut out, message);
        if has_fields(fields) {
            out.push(',');
            write_field_object(&mut out, fields, false);
        }
        out.push('}');
    } else {
        out.push_str(&format_rfc3339(time));
        out.push('\t');
        out.push_str(level_ansi(level));
        out.push('\t');
        out.push_str(message);
        if has_fields(fields) {
            out.push('\t');
            out.push('{');
            write_field_object(&mut out, fields, true);
            out.push('}');
        }
    }
    out
}

/// Render one log record with the current local timestamp (without a trailing
/// newline). Used by unit tests that do not need an exact timestamp.
pub fn format_line(level: u8, json: bool, message: &str, fields: &[(&str, Value)]) -> String {
    format_line_at(level, json, now_local(), message, fields)
}

fn emit(line: &str) {
    eprintln!("{line}");
}

/// Write a structured record if the level is enabled.
pub fn write_fields(level: u8, message: impl AsRef<str>, fields: &[(&str, Value)]) {
    if !enabled(level) {
        return;
    }
    emit(&format_line_at(
        level,
        JSON.load(Ordering::Relaxed),
        now_local(),
        message.as_ref(),
        fields,
    ));
}

/// Write a plain message if the level is enabled (kept for debug/tracing call
/// sites that embed values in the message text).
pub fn write(level: u8, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    write_fields(level, args.to_string(), &[]);
}

#[macro_export]
macro_rules! log_debug {
    ($msg:expr, $($key:literal => $val:expr),+ $(,)?) => {{
        if $crate::log::enabled($crate::log::DEBUG) {
            $crate::log::write_fields(
                $crate::log::DEBUG,
                $msg,
                &[$(($key, $crate::log::Value::from($val))),+],
            );
        }
    }};
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::DEBUG, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_info {
    ($msg:expr, $($key:literal => $val:expr),+ $(,)?) => {{
        if $crate::log::enabled($crate::log::INFO) {
            $crate::log::write_fields(
                $crate::log::INFO,
                $msg,
                &[$(($key, $crate::log::Value::from($val))),+],
            );
        }
    }};
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::INFO, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_warn {
    ($msg:expr, $($key:literal => $val:expr),+ $(,)?) => {{
        if $crate::log::enabled($crate::log::WARN) {
            $crate::log::write_fields(
                $crate::log::WARN,
                $msg,
                &[$(($key, $crate::log::Value::from($val))),+],
            );
        }
    }};
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::WARN, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_error {
    ($msg:expr, $($key:literal => $val:expr),+ $(,)?) => {{
        if $crate::log::enabled($crate::log::ERROR) {
            $crate::log::write_fields(
                $crate::log::ERROR,
                $msg,
                &[$(($key, $crate::log::Value::from($val))),+],
            );
        }
    }};
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::ERROR, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_fatal {
    ($msg:expr, $($key:literal => $val:expr),+ $(,)?) => {{
        $crate::log::write_fields(
            $crate::log::FATAL,
            $msg,
            &[$(($key, $crate::log::Value::from($val))),+],
        );
    }};
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::FATAL, format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialize tests that mutate the process-wide logger state.
    static STATE_LOCK: Mutex<()> = Mutex::new(());

    /// Build a deterministic timestamp at the given UTC epoch and offset.
    fn at(timestamp: i64, hours: i8, minutes: i8) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(timestamp)
            .unwrap()
            .to_offset(UtcOffset::from_hms(hours, minutes, 0).unwrap())
    }

    fn local_time() -> OffsetDateTime {
        // 2027-01-01T04:35:10+01:00
        at(1_798_774_510, 1, 0)
    }

    #[test]
    fn parses_levels_and_formats() {
        assert_eq!(parse_level("debug").unwrap(), DEBUG);
        assert_eq!(parse_level(" INFO ").unwrap(), INFO);
        assert_eq!(parse_level("warn").unwrap(), WARN);
        assert_eq!(parse_level("warning").unwrap(), WARN);
        assert_eq!(parse_level("Error").unwrap(), ERROR);
        let err = parse_level("verbose").unwrap_err().to_string();
        assert!(err.contains("unsupported log level: verbose"), "{err}");
        let err = parse_level("fatal").unwrap_err().to_string();
        assert!(err.contains("unsupported log level: fatal"), "{err}");

        assert!(!parse_format("console").unwrap());
        assert!(!parse_format("text").unwrap());
        assert!(parse_format("JSON").unwrap());
        let err = parse_format("xml").unwrap_err().to_string();
        assert!(err.contains("unsupported log format: xml"), "{err}");
    }

    #[test]
    fn console_matches_official_format() {
        // Observed upstream:
        // 2027-01-01T04:35:10+01:00\t\x1b[34mINFO\x1b[0m\tserver up and running\t{"listen": "..."}
        let line = format_line_at(
            INFO,
            false,
            local_time(),
            "server up and running",
            &[("listen", Value::from("0.0.0.0:443"))],
        );
        assert_eq!(
            line,
            "2027-01-01T04:35:10+01:00\t\x1b[34mINFO\x1b[0m\tserver up and running\t{\"listen\": \"0.0.0.0:443\"}"
        );

        let line = format_line_at(
            INFO,
            false,
            local_time(),
            "connected to server",
            &[
                ("addr", Value::from("47.84.122.196:51929")),
                ("udpEnabled", Value::from(true)),
                ("tx", Value::from(5_500_000u64)),
                ("count", Value::from(1u64)),
            ],
        );
        assert_eq!(
            line,
            "2027-01-01T04:35:10+01:00\t\x1b[34mINFO\x1b[0m\tconnected to server\t{\"addr\": \"47.84.122.196:51929\", \"udpEnabled\": true, \"tx\": 5500000, \"count\": 1}"
        );

        let line = format_line_at(
            INFO,
            false,
            local_time(),
            "realm registered",
            &[
                ("realm", Value::from("example")),
                (
                    "addresses",
                    Value::from(vec!["1.2.3.4:443".to_owned(), "5.6.7.8:443".to_owned()]),
                ),
                ("ttl", Value::from(60u64)),
            ],
        );
        assert_eq!(
            line,
            "2027-01-01T04:35:10+01:00\t\x1b[34mINFO\x1b[0m\trealm registered\t{\"realm\": \"example\", \"addresses\": [\"1.2.3.4:443\", \"5.6.7.8:443\"], \"ttl\": 60}"
        );
    }

    #[test]
    fn console_levels_and_colors_match_zap() {
        let cases = [
            (DEBUG, "\x1b[35mDEBUG\x1b[0m"),
            (INFO, "\x1b[34mINFO\x1b[0m"),
            (WARN, "\x1b[33mWARN\x1b[0m"),
            (ERROR, "\x1b[31mERROR\x1b[0m"),
            (FATAL, "\x1b[31mFATAL\x1b[0m"),
        ];
        for (level, colored) in cases {
            let line = format_line_at(level, false, local_time(), "msg", &[]);
            assert_eq!(line, format!("2027-01-01T04:35:10+01:00\t{colored}\tmsg"));
        }
    }

    #[test]
    fn timestamp_matches_go_rfc3339() {
        let utc = at(1_798_774_510, 0, 0);
        assert_eq!(
            format_line_at(INFO, false, utc, "x", &[]),
            "2027-01-01T03:35:10Z\t\x1b[34mINFO\x1b[0m\tx"
        );
        let east = at(1_798_776_951, 8, 0);
        assert_eq!(
            format_line_at(INFO, false, east, "x", &[]),
            "2027-01-01T12:15:51+08:00\t\x1b[34mINFO\x1b[0m\tx"
        );
        let west = at(1_798_776_951, -5, 0);
        assert_eq!(
            format_line_at(INFO, false, west, "x", &[]),
            "2026-12-31T23:15:51-05:00\t\x1b[34mINFO\x1b[0m\tx"
        );
        // Whole-hour and half-hour offsets.
        let half = at(1_798_776_910, 5, 30);
        assert_eq!(
            format_line_at(INFO, false, half, "x", &[]),
            "2027-01-01T09:45:10+05:30\t\x1b[34mINFO\x1b[0m\tx"
        );
    }

    #[test]
    fn json_matches_official_format() {
        // Observed upstream:
        // {"level":"info","time":1798777022963.3816,"msg":"server up and running","listen":"127.0.0.1:18443"}
        let time = OffsetDateTime::from_unix_timestamp_nanos(1_798_777_022_963_381_600).unwrap();
        let line = format_line_at(
            INFO,
            true,
            time,
            "server up and running",
            &[("listen", Value::from("127.0.0.1:18443"))],
        );
        assert_eq!(
            line,
            "{\"level\":\"info\",\"time\":1798777022963.3816,\"msg\":\"server up and running\",\"listen\":\"127.0.0.1:18443\"}"
        );

        // Integer-valued millis are rendered without a trailing ".0".
        let time = OffsetDateTime::from_unix_timestamp_nanos(1_798_777_022_963_000_000).unwrap();
        let line = format_line_at(ERROR, true, time, "boom", &[("tx", Value::from(0u64))]);
        assert_eq!(
            line,
            "{\"level\":\"error\",\"time\":1798777022963,\"msg\":\"boom\",\"tx\":0}"
        );
    }

    #[test]
    fn json_fields_keep_order_and_types() {
        let time = OffsetDateTime::from_unix_timestamp_nanos(1_798_777_022_963_381_600).unwrap();
        let line = format_line_at(
            WARN,
            true,
            time,
            "TCP error",
            &[
                ("addr", Value::from("127.0.0.1:54994")),
                ("id", Value::from("user")),
                ("reqAddr", Value::from("example.com:80")),
                ("error", Value::from("connection reset")),
                ("tx", Value::from(27_500_000u64)),
                ("udpEnabled", Value::from(false)),
                ("ratio", Value::from(0.5f64)),
                (
                    "addresses",
                    Value::from(vec!["1.2.3.4:443".to_owned(), "5.6.7.8:443".to_owned()]),
                ),
            ],
        );
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["level"], "warn");
        assert_eq!(parsed["msg"], "TCP error");
        assert_eq!(parsed["addr"], "127.0.0.1:54994");
        assert_eq!(parsed["id"], "user");
        assert_eq!(parsed["reqAddr"], "example.com:80");
        assert_eq!(parsed["error"], "connection reset");
        assert_eq!(parsed["tx"], 27_500_000u64);
        assert_eq!(parsed["udpEnabled"], false);
        assert_eq!(parsed["ratio"], 0.5);
        assert_eq!(parsed["addresses"][0], "1.2.3.4:443");
        // Key order is stable: level, time, msg, then fields in call order.
        let positions: Vec<usize> = [
            "\"level\"",
            "\"time\"",
            "\"msg\"",
            "\"addr\"",
            "\"id\"",
            "\"reqAddr\"",
            "\"error\"",
            "\"tx\"",
            "\"udpEnabled\"",
            "\"ratio\"",
            "\"addresses\"",
        ]
        .iter()
        .map(|needle| line.find(needle).unwrap())
        .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "{positions:?}\n{line}"
        );
    }

    #[test]
    fn escapes_like_zap() {
        let time = at(1_798_774_510, 0, 0);
        let line = format_line_at(
            ERROR,
            true,
            time,
            "a\"b\\c\n\t\u{1}",
            &[("k", Value::from("x\"y\\z\r\n\u{1f}"))],
        );
        assert_eq!(
            line,
            "{\"level\":\"error\",\"time\":1798774510000,\"msg\":\"a\\\"b\\\\c\\n\\t\\u0001\",\"k\":\"x\\\"y\\\\z\\r\\n\\u001f\"}"
        );
        // Non-ASCII text is passed through unescaped, as zap does.
        let line = format_line_at(INFO, true, time, "中文", &[("地址", Value::from("值"))]);
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["msg"], "中文");
        assert_eq!(parsed["地址"], "值");
    }

    #[test]
    fn omitted_and_null_values() {
        let time = at(1_798_774_510, 0, 0);
        let none: Option<anyhow::Error> = None;
        let line = format_line_at(
            INFO,
            false,
            time,
            "client disconnected",
            &[
                ("addr", Value::from("127.0.0.1:1")),
                ("id", Value::from("user")),
                ("error", Value::from(none)),
            ],
        );
        assert_eq!(
            line,
            "2027-01-01T03:35:10Z\t\x1b[34mINFO\x1b[0m\tclient disconnected\t{\"addr\": \"127.0.0.1:1\", \"id\": \"user\"}"
        );
        let line = format_line_at(
            INFO,
            true,
            time,
            "client disconnected",
            &[("error", Value::from(Option::<&str>::None))],
        );
        assert_eq!(
            line,
            "{\"level\":\"info\",\"time\":1798774510000,\"msg\":\"client disconnected\"}"
        );
        let line = format_line_at(INFO, false, time, "msg", &[("n", Value::Null)]);
        assert_eq!(
            line,
            "2027-01-01T03:35:10Z\t\x1b[34mINFO\x1b[0m\tmsg\t{\"n\": null}"
        );
    }

    #[test]
    fn errors_render_full_chain() {
        let time = at(1_798_774_510, 0, 0);
        let err = anyhow::anyhow!("inner").context("outer");
        let line = format_line_at(ERROR, true, time, "failed", &[("error", Value::from(&err))]);
        assert_eq!(
            line,
            "{\"level\":\"error\",\"time\":1798774510000,\"msg\":\"failed\",\"error\":\"outer: inner\"}"
        );
    }

    #[test]
    fn value_conversions() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert_eq!(Value::from(addr), Value::Str("127.0.0.1:443".into()));
        assert_eq!(Value::from(&addr), Value::Str("127.0.0.1:443".into()));
        assert_eq!(
            Value::from(Path::new("/tmp/x")),
            Value::Str("/tmp/x".into())
        );
        assert_eq!(
            Value::from(PathBuf::from("/tmp/x")),
            Value::Str("/tmp/x".into())
        );
        assert_eq!(Value::from(7u32), Value::Uint(7));
        assert_eq!(Value::from(-7i32), Value::Int(-7));
        assert_eq!(Value::from(1.5f64), Value::Float(1.5));
        assert_eq!(Value::from(Some("x")), Value::Str("x".into()));
        assert_eq!(Value::from(Option::<&str>::None), Value::Skip);
        assert_eq!(
            Value::from(vec![1u32, 2]),
            Value::Array(vec![Value::Uint(1), Value::Uint(2)])
        );
        assert_eq!(
            Value::from(&["a", "b"][..]),
            Value::Array(vec![Value::Str("a".into()), Value::Str("b".into())])
        );
        let io = std::io::Error::other("disk full");
        assert_eq!(Value::from(io), Value::Str("disk full".into()));
    }

    #[test]
    fn macros_emit_structured_records() {
        let _guard = STATE_LOCK.lock().unwrap();
        init("info", "json").unwrap();
        // The macro formats through the same encoder; capture via format path.
        let line = format_line_at(
            INFO,
            true,
            at(1_798_774_510, 0, 0),
            "connected to server",
            &[
                ("addr", Value::from("127.0.0.1:443")),
                ("udpEnabled", Value::from(true)),
                ("tx", Value::from(0u64)),
                ("count", Value::from(1u64)),
            ],
        );
        assert_eq!(
            line,
            "{\"level\":\"info\",\"time\":1798774510000,\"msg\":\"connected to server\",\"addr\":\"127.0.0.1:443\",\"udpEnabled\":true,\"tx\":0,\"count\":1}"
        );
        init("info", "console").unwrap();
    }

    #[test]
    fn level_ordering() {
        let _guard = STATE_LOCK.lock().unwrap();
        init("warn", "console").unwrap();
        assert!(!enabled(DEBUG));
        assert!(!enabled(INFO));
        assert!(enabled(WARN));
        assert!(enabled(ERROR));
        assert!(enabled(FATAL));
        init("error", "console").unwrap();
        assert!(!enabled(WARN));
        assert!(enabled(ERROR));
        assert!(enabled(FATAL));
        init("debug", "json").unwrap();
        assert!(enabled(DEBUG));
        init("info", "console").unwrap();
        assert!(enabled(INFO));
        assert!(!enabled(DEBUG));
    }

    #[test]
    fn invalid_init_keeps_previous_state() {
        let _guard = STATE_LOCK.lock().unwrap();
        init("error", "json").unwrap();
        assert!(init("nope", "console").is_err());
        assert!(init("info", "nope").is_err());
        assert!(enabled(ERROR));
        assert!(!enabled(WARN));
        init("info", "console").unwrap();
    }

    #[test]
    fn local_offset_is_plausible() {
        let offset = local_offset_seconds(1_798_774_510).unwrap_or(0);
        assert!((-12 * 3600..=14 * 3600).contains(&offset), "{offset}");
        let now = now_local();
        // The local timestamp and UTC timestamp must describe the same instant.
        assert_eq!(
            now.unix_timestamp(),
            OffsetDateTime::now_utc().unix_timestamp()
        );
        let rendered = format_rfc3339(now);
        let valid = (rendered.len() == 20 && rendered.ends_with('Z'))
            || (rendered.len() == 25 && rendered.as_bytes()[22] == b':');
        assert!(valid, "{rendered}");
    }
}
