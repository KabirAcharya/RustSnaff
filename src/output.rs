//! Streaming event encoders for CLI and embedding applications.

use crate::{
    config::{Config, LogType},
    error::{Error, Result},
    rules::Triage,
    scanner::ScanEvent,
    security::SecurityRead,
};
use chrono::{Datelike, Timelike};
use std::{
    fmt::{self, Write as FmtWrite},
    fs::{File, OpenOptions},
    io::{self, Write},
};

#[inline]
const fn triage_str(triage: Triage) -> &'static str {
    match triage {
        Triage::Black => "Black",
        Triage::Red => "Red",
        Triage::Yellow => "Yellow",
        Triage::Green => "Green",
        Triage::Gray => "Gray",
    }
}

/// Encodes one event as a single line, without its final newline.
pub fn encode_event(
    event: &ScanEvent,
    log_type: LogType,
    tsv: bool,
    separator: char,
) -> Result<String> {
    if log_type == LogType::Json {
        return serde_json::to_string(event).map_err(|e| Error::Config(e.to_string()));
    }
    let mut out = String::with_capacity(256);
    encode_text_event_into(event, tsv, separator, &mut out);
    Ok(out)
}

/// Streaming `fmt::Write` adapter that escapes untrusted characters directly
/// into `out` without allocating intermediate field strings.
struct EscapingWriter<'a> {
    out: &'a mut String,
    separator: char,
    escape_backslashes: bool,
}

impl fmt::Write for EscapingWriter<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        escape_field_into(s, self.separator, self.escape_backslashes, self.out);
        Ok(())
    }
}

struct FieldEmitter<'a> {
    out: &'a mut String,
    tsv: bool,
    delimiter: char,
    first: bool,
}

impl<'a> FieldEmitter<'a> {
    #[inline]
    fn new(out: &'a mut String, tsv: bool, delimiter: char) -> Self {
        Self {
            out,
            tsv,
            delimiter,
            first: true,
        }
    }

    #[inline]
    fn sep(&mut self) {
        if self.first {
            self.first = false;
        } else if self.tsv {
            self.out.push(self.delimiter);
        } else {
            self.out.push_str(" | ");
        }
    }

    /// Push a static ASCII field known not to contain control chars, backslashes,
    /// or non-space delimiters.
    #[inline]
    fn push_trusted(&mut self, value: &str) {
        self.sep();
        if self.delimiter != ' ' && self.delimiter != '\t' && value.contains(self.delimiter) {
            escape_field_into(value, self.delimiter, self.tsv, self.out);
        } else {
            self.out.push_str(value);
        }
    }

    #[inline]
    fn push_str(&mut self, value: &str) {
        self.sep();
        escape_field_into(value, self.delimiter, self.tsv, self.out);
    }

    #[inline]
    fn push_display(&mut self, value: &impl fmt::Display) {
        self.sep();
        let mut writer = EscapingWriter {
            out: self.out,
            separator: self.delimiter,
            escape_backslashes: self.tsv,
        };
        let _ = write!(writer, "{value}");
    }

    #[inline]
    fn push_u64(&mut self, value: u64) {
        self.sep();
        if self.delimiter.is_ascii_digit() {
            let mut writer = EscapingWriter {
                out: self.out,
                separator: self.delimiter,
                escape_backslashes: self.tsv,
            };
            let _ = write!(writer, "{value}");
            return;
        }
        write_u64_ascii(value, self.out);
    }

    #[inline]
    fn push_kv_u64(&mut self, key: &str, value: u64) {
        self.sep();
        if matches!(self.delimiter, ' ' | '\t' | '|' | ',' | ';') {
            self.out.push_str(key);
            self.out.push('=');
            write_u64_ascii(value, self.out);
        } else {
            let mut writer = EscapingWriter {
                out: self.out,
                separator: self.delimiter,
                escape_backslashes: self.tsv,
            };
            let _ = write!(writer, "{key}={value}");
        }
    }
}

fn encode_text_event_into(event: &ScanEvent, tsv: bool, separator: char, out: &mut String) {
    let delimiter = if tsv && separator == ' ' {
        '\t'
    } else {
        separator
    };
    let mut f = FieldEmitter::new(out, tsv, delimiter);
    match event {
        ScanEvent::Finding(finding) => {
            f.push_trusted("File");
            f.push_trusted(triage_str(finding.rule.triage));
            f.push_str(&finding.rule.rule_name);
            f.push_trusted(if finding.readable { "R" } else { "-" });
            f.push_str(&finding.rule.matched_pattern);
            f.push_u64(finding.size);
            if let Some(t) = finding.modified {
                let dt = chrono::DateTime::<chrono::Utc>::from(t);
                if matches!(delimiter, ' ' | '\t' | '|' | ',' | ';') {
                    f.sep();
                    write_rfc3339_utc(dt, f.out);
                } else {
                    f.push_display(&dt.to_rfc3339());
                }
            } else {
                f.sep();
            }
            f.push_display(&finding.path);
            f.push_str(&finding.rule.context);
            if let Some(physical) = &finding.physical_path {
                f.push_display(physical);
            } else {
                f.sep();
            }
            if let Some(copied) = &finding.copied_to {
                f.push_display(&copied.display());
            } else {
                f.sep();
            }
        }
        ScanEvent::Share(s) => {
            f.push_trusted("Share");
            f.push_trusted(triage_str(s.triage));
            f.push_display(&s.path);
            f.push_trusted(if s.listable { "listable" } else { "denied" });
            f.push_str(&s.remark);
        }
        ScanEvent::ShareRecord(s) => {
            f.push_trusted("ShareRecord");
            f.push_display(&format_args!(r"\\{}\{}", s.host, s.share));
            f.push_trusted(if s.listable { "listable" } else { "denied" });
            f.push_str(s.remark.as_deref().unwrap_or_default());
            match &s.security {
                SecurityRead::Read(security) => {
                    f.push_str(security.owner.as_deref().unwrap_or_default());
                    f.push_kv_u64("aces", security.aces.len() as u64);
                }
                SecurityRead::Missing { reason } => f.push_str(reason),
            }
        }
        ScanEvent::Directory(d) => {
            f.push_trusted("Directory");
            f.push_trusted(triage_str(d.rule.triage));
            f.push_str(&d.rule.rule_name);
            f.push_display(&d.path);
        }
        ScanEvent::Error(e) => {
            f.push_trusted("Error");
            f.push_str(&e.operation);
            if let Some(path) = &e.path {
                f.push_display(path);
            } else {
                f.sep();
            }
            f.push_str(&e.message);
        }
        ScanEvent::Progress(s) | ScanEvent::Finished(s) => {
            f.push_trusted(if matches!(event, ScanEvent::Finished(_)) {
                "Finished"
            } else {
                "Progress"
            });
            f.push_kv_u64("hosts", s.hosts);
            f.push_kv_u64("shares", s.shares);
            f.push_kv_u64("directories", s.directories);
            f.push_kv_u64("files", s.files);
            f.push_kv_u64("findings", s.findings);
            f.push_kv_u64("errors", s.errors);
            f.push_kv_u64("skipped", s.skipped);
            f.push_kv_u64("bytes_read", s.bytes_read);
            f.push_kv_u64("elapsed_ms", s.elapsed_ms);
            f.sep();
            let mut writer = EscapingWriter {
                out: f.out,
                separator: f.delimiter,
                escape_backslashes: f.tsv,
            };
            let _ = write!(writer, "cancelled={}", s.cancelled);
        }
    }
}

/// Formats a `u64` directly into `out` as ASCII digits without `std::fmt`.
#[inline]
fn write_u64_ascii(mut value: u64, out: &mut String) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    // SAFETY: all bytes written are ASCII digits '0'..='9'.
    out.push_str(unsafe { std::str::from_utf8_unchecked(&buf[pos..]) });
}

/// Formats a UTC `DateTime` in RFC 3339 `SecondsFormat::AutoSi` (+00:00)
/// directly into `out` without `std::fmt` overhead or intermediate allocations.
#[inline]
fn write_rfc3339_utc(dt: chrono::DateTime<chrono::Utc>, out: &mut String) {
    let year = dt.year();
    if !(0..=9999).contains(&year) {
        out.push_str(&dt.to_rfc3339());
        return;
    }
    let y = year as u32;
    let m = dt.month();
    let d = dt.day();
    let hh = dt.hour();
    let mm = dt.minute();
    let ss = dt.second();
    let mut buf = [0u8; 35];
    buf[0] = b'0' + (y / 1000) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    buf[5] = b'0' + (m / 10) as u8;
    buf[6] = b'0' + (m % 10) as u8;
    buf[7] = b'-';
    buf[8] = b'0' + (d / 10) as u8;
    buf[9] = b'0' + (d % 10) as u8;
    buf[10] = b'T';
    buf[11] = b'0' + (hh / 10) as u8;
    buf[12] = b'0' + (hh % 10) as u8;
    buf[13] = b':';
    buf[14] = b'0' + (mm / 10) as u8;
    buf[15] = b'0' + (mm % 10) as u8;
    buf[16] = b':';
    buf[17] = b'0' + (ss / 10) as u8;
    buf[18] = b'0' + (ss % 10) as u8;
    let mut pos = 19;
    let nanos = dt.nanosecond();
    if nanos != 0 {
        buf[pos] = b'.';
        pos += 1;
        let (digits, mut val) = if nanos.is_multiple_of(1_000_000) {
            (3, nanos / 1_000_000)
        } else if nanos.is_multiple_of(1_000) {
            (6, nanos / 1_000)
        } else {
            (9, nanos)
        };
        for offset in (0..digits).rev() {
            buf[pos + offset] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        pos += digits;
    }
    buf[pos..pos + 6].copy_from_slice(b"+00:00");
    pos += 6;
    // SAFETY: all written bytes are ASCII digits or punctuation.
    out.push_str(unsafe { std::str::from_utf8_unchecked(&buf[..pos]) });
}

/// Escape delimiters, terminal controls, and embedded line breaks. A path or
/// content match cannot manufacture additional records or terminal commands.
#[inline]
fn escape_field_into(value: &str, separator: char, escape_backslashes: bool, result: &mut String) {
    // Fast ASCII bulk path: copy clean runs via memcpy instead of char-by-char pushing.
    if value.is_ascii() && separator.is_ascii() {
        let sep_byte = if separator != ' ' {
            separator as u8
        } else {
            0xFF
        };
        let bytes = value.as_bytes();
        let mut start = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let needs_escape =
                b < 0x20 || b == 0x7f || (escape_backslashes && b == b'\\') || b == sep_byte;
            if needs_escape {
                if start < i {
                    result.push_str(&value[start..i]);
                }
                match b {
                    b'\\' => result.push_str("\\\\"),
                    b'\t' => result.push_str("\\t"),
                    b'\r' => result.push_str("\\r"),
                    b'\n' => result.push_str("\\n"),
                    other => result.extend((other as char).escape_unicode()),
                }
                start = i + 1;
            }
        }
        if start < bytes.len() {
            result.push_str(&value[start..]);
        }
        return;
    }

    let mut start = 0;
    for (i, c) in value.char_indices() {
        let replacement = match c {
            '\\' if escape_backslashes => Some("\\\\"),
            '\t' => Some("\\t"),
            '\r' => Some("\\r"),
            '\n' => Some("\\n"),
            c if c.is_control() || (c == separator && separator != ' ') => {
                if start < i {
                    result.push_str(&value[start..i]);
                }
                result.extend(c.escape_unicode());
                start = i + c.len_utf8();
                continue;
            }
            _ => None,
        };
        if let Some(rep) = replacement {
            if start < i {
                result.push_str(&value[start..i]);
            }
            result.push_str(rep);
            start = i + c.len_utf8();
        }
    }
    if start < value.len() {
        result.push_str(&value[start..]);
    }
}

/// A synchronous line writer suitable for `run`'s event callback. Writes are
/// flushed immediately; errors are returned to the caller, never swallowed.
pub struct EventWriter {
    file: Option<File>,
    console: bool,
    log_type: LogType,
    tsv: bool,
    separator: char,
    data_only: bool,
    buffer: Vec<u8>,
}

impl EventWriter {
    pub fn new(config: &Config) -> Result<Self> {
        config.validate()?;
        let file = if config.log_to_file {
            let path = config
                .log_file_path
                .as_ref()
                .ok_or_else(|| Error::Config("LogFilePath is required".into()))?;
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            Some(options.open(path)?)
        } else {
            None
        };
        Ok(Self {
            file,
            console: config.log_to_console,
            log_type: config.log_type,
            tsv: config.log_tsv,
            separator: char::from_u32(config.separator).unwrap_or('\t'),
            data_only: config.log_level_string.eq_ignore_ascii_case("data"),
            buffer: Vec::with_capacity(512),
        })
    }

    pub fn write_event(&mut self, event: &ScanEvent) -> Result<()> {
        if self.data_only && matches!(event, ScanEvent::Progress(_) | ScanEvent::Finished(_)) {
            return Ok(());
        }
        self.buffer.clear();
        if self.log_type == LogType::Json {
            serde_json::to_writer(&mut self.buffer, event)
                .map_err(|e| Error::Config(e.to_string()))?;
            self.buffer.push(b'\n');
        } else {
            let mut text = String::from_utf8(std::mem::take(&mut self.buffer)).unwrap_or_default();
            encode_text_event_into(event, self.tsv, self.separator, &mut text);
            text.push('\n');
            self.buffer = text.into_bytes();
        }
        if let Some(file) = &mut self.file {
            file.write_all(&self.buffer)?;
            file.flush()?;
        }
        if self.console {
            let stdout = io::stdout();
            let mut lock = stdout.lock();
            lock.write_all(&self.buffer)?;
            lock.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        scanner::{ScanIssue, ShareRecord},
        security::Security,
    };

    #[test]
    fn share_records_are_one_line_of_text() {
        let record = |security| {
            ScanEvent::ShareRecord(ShareRecord {
                host: "files.example.test".into(),
                share: "public".into(),
                remark: Some("a\tb".into()),
                listable: true,
                security,
            })
        };
        let text = |event| encode_event(&event, LogType::Plain, true, '\t').unwrap();
        let start = "ShareRecord\t\\\\\\\\files.example.test\\\\public\tlistable\ta\\tb\t";
        let security = Security {
            owner: Some("S-1-5-18".into()),
            ..Security::default()
        };
        assert_eq!(
            text(record(SecurityRead::Read(security))),
            format!("{start}S-1-5-18\taces=0")
        );
        let reason = "denied".into();
        assert_eq!(
            text(record(SecurityRead::Missing { reason })),
            format!("{start}denied")
        );
    }

    #[test]
    fn json_events_are_single_parseable_lines() {
        let event = ScanEvent::Error(ScanIssue {
            path: None,
            operation: "read".into(),
            message: "line\nsecond\t\u{1b}[2J".into(),
        });
        let text = encode_event(&event, LogType::Json, false, ' ').unwrap();
        assert!(!text.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(parsed.is_object());
    }

    #[test]
    fn tsv_escapes_untrusted_control_characters() {
        let event = ScanEvent::Error(ScanIssue {
            path: None,
            operation: "read".into(),
            message: "x\ty\nz\u{1b}[31m".into(),
        });
        let text = encode_event(&event, LogType::Plain, true, ' ').unwrap();
        assert_eq!(text.split('\t').count(), 4);
        assert!(!text.contains('\n'));
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("x\\ty\\nz"));
    }

    #[test]
    fn file_output_flushes_each_event_and_appends_without_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("results.jsonl");
        let config = Config {
            log_to_file: true,
            log_file_path: Some(path.clone()),
            log_to_console: false,
            log_type: LogType::Json,
            ..Config::default()
        };
        let event = ScanEvent::Error(ScanIssue {
            path: None,
            operation: "read".into(),
            message: "denied".into(),
        });
        let mut writer = EventWriter::new(&config).unwrap();
        writer.write_event(&event).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
        drop(writer);
        let mut second = EventWriter::new(&config).unwrap();
        second.write_event(&event).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
