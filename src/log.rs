//! Minimal stderr logger supporting `--log-level` and `--log-format`.
//!
//! Hysteria-R does not depend on a logging framework; this module gives the
//! CLI's upstream-compatible flags a concrete effect while keeping output on
//! stderr and preserving the plain text format by default.

use std::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};

pub const DEBUG: u8 = 0;
pub const INFO: u8 = 1;
pub const WARN: u8 = 2;
pub const ERROR: u8 = 3;

static LEVEL: AtomicU8 = AtomicU8::new(INFO);
static JSON: AtomicBool = AtomicBool::new(false);

/// Parse a `--log-level` value into its numeric severity.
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

/// Render one log record in the configured format (without a trailing newline).
pub fn format_line(level: u8, json: bool, message: &str) -> String {
    let name = match level {
        DEBUG => "debug",
        INFO => "info",
        WARN => "warn",
        _ => "error",
    };
    if json {
        format!("{{\"level\":\"{}\",\"msg\":\"{}\"}}", name, escape(message))
    } else {
        format!("{name}: {message}")
    }
}

pub fn write(level: u8, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let message = args.to_string();
    eprintln!(
        "{}",
        format_line(level, JSON.load(Ordering::Relaxed), &message)
    );
}

fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for c in input.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::DEBUG, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::INFO, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::WARN, format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::ERROR, format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialize tests that mutate the process-wide logger state.
    static STATE_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn parses_levels_and_formats() {
        assert_eq!(parse_level("debug").unwrap(), DEBUG);
        assert_eq!(parse_level(" INFO ").unwrap(), INFO);
        assert_eq!(parse_level("warn").unwrap(), WARN);
        assert_eq!(parse_level("warning").unwrap(), WARN);
        assert_eq!(parse_level("Error").unwrap(), ERROR);
        let err = parse_level("verbose").unwrap_err().to_string();
        assert!(err.contains("unsupported log level: verbose"), "{err}");

        assert!(!parse_format("console").unwrap());
        assert!(!parse_format("text").unwrap());
        assert!(parse_format("JSON").unwrap());
        let err = parse_format("xml").unwrap_err().to_string();
        assert!(err.contains("unsupported log format: xml"), "{err}");
    }

    #[test]
    fn renders_console_and_json_lines() {
        assert_eq!(format_line(WARN, false, "hello"), "warn: hello");
        assert_eq!(format_line(ERROR, false, "boom"), "error: boom");
        assert_eq!(
            format_line(WARN, true, "a\"b\\c\n\t"),
            "{\"level\":\"warn\",\"msg\":\"a\\\"b\\\\c\\n\\t\"}"
        );
        // The JSON form is valid JSON for arbitrary messages.
        let line = format_line(INFO, true, "value: \"x\"\r\n\u{1}");
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["level"], "info");
        assert_eq!(parsed["msg"], "value: \"x\"\r\n\u{1}");
    }

    #[test]
    fn escapes_json() {
        assert_eq!(escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }

    #[test]
    fn level_ordering() {
        let _guard = STATE_LOCK.lock().unwrap();
        init("warn", "console").unwrap();
        assert!(!enabled(DEBUG));
        assert!(!enabled(INFO));
        assert!(enabled(WARN));
        assert!(enabled(ERROR));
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
}
