//! Plain-text diagnostic logger (`-log=`, `-loglevel=`, `-logsize=`) and
//! XSD-valid XML action logger (`-xmllog=`, `-xmlgroups`) conforming to
//! `docs/sshboss-session-1.0.xsd`.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sshboss_platform::terminal::utc_ymdhms;
use sshboss_types::FileEntry;

use crate::filemask::{format_permissions_9, mode_from_permissions_str};
use crate::script_params::{censored_for_log, mask_url_credentials_inline, redact_diagnostic_secrets};

/// The namespace of the XML action log this program writes, as declared by
/// `docs/sshboss-session-1.0.xsd`. It is SSHBoss's own identifier: the format's
/// shape follows the design this project descends from, but the namespace names
/// the writer, so a consumer can tell which program produced a log.
pub const SESSION_XML_NAMESPACE: &str = "urn:sshboss:session:1.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogRotationPolicy {
    pub max_files: u32,
    pub max_bytes: u64,
}

impl LogRotationPolicy {
    /// Parses `[COUNT*]SIZE[K|M|G]` (e.g. `5*10M`, `1024K`, `4096`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(
                "The value of '-logsize' is [<count>*]<size>, with a size in bytes and an optional K, M, G or T suffix."
                    .to_string(),
            );
        }
        let (count_part, size_part) = match trimmed.split_once('*') {
            Some((c, s)) => (Some(c.trim()), s.trim()),
            None => (None, trimmed),
        };
        let max_files = match count_part {
            Some(c) => {
                let n: u32 = c.parse().map_err(|_| {
                    "The value of '-logsize' is [<count>*]<size>, with the count from 1 through 100."
                        .to_string()
                })?;
                if !(1..=100).contains(&n) {
                    return Err(
                        "The value of '-logsize' is [<count>*]<size>, with the count from 1 through 100."
                            .to_string(),
                    );
                }
                n
            }
            None => 1,
        };
        if size_part.is_empty() {
            return Err(
                "The value of '-logsize' is [<count>*]<size>, with a size in bytes and an optional K, M, G or T suffix."
                    .to_string(),
            );
        }
        let digits = size_part
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return Err(
                "The value of '-logsize' is [<count>*]<size>, with a size in bytes and an optional K, M, G or T suffix."
                    .to_string(),
            );
        }
        let base: u64 = size_part[..digits].parse().map_err(|_| {
            "The value of '-logsize' is [<count>*]<size>, with a size in bytes and an optional K, M, G or T suffix."
                .to_string()
        })?;
        let suffix = &size_part[digits..];
        let shift = match suffix.to_ascii_uppercase().as_str() {
            "" | "B" => 0u32,
            "K" | "KB" => 10u32,
            "M" | "MB" => 20u32,
            "G" | "GB" => 30u32,
            "T" | "TB" => 40u32,
            _ => {
                return Err(
                    "The value of '-logsize' is [<count>*]<size>, with a size in bytes and an optional K, M, G or T suffix."
                        .to_string(),
                );
            }
        };
        let max_bytes = base.checked_shl(shift).filter(|&b| b > 0).ok_or_else(|| {
            "The value of '-logsize' is [<count>*]<size>, with a size in bytes and an optional K, M, G or T suffix."
                .to_string()
        })?;
        Ok(Self {
            max_files,
            max_bytes,
        })
    }
}

pub fn format_utc_iso_millis(epoch_secs: i64, millis: u32) -> String {
    let (y, m, d, hh, mm, ss) = utc_ymdhms(epoch_secs.max(0));
    format!(
        "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{:03}Z",
        millis % 1000
    )
}

fn now_utc_iso() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format_utc_iso_millis(dur.as_secs() as i64, dur.subsec_millis())
}

/// Escapes text for an XML 1.0 attribute value, preserving `\n`, `\r`, and `\t`
/// as character references so XML parsers do not collapse whitespace to `' '`.
pub fn xml_escape_attr(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes text for an XML 1.0 element body (`<message>...</message>`).
pub fn xml_escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' | '\t' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {}
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct XmlDiffRecord {
    pub action: String,
    pub is_directory: bool,
    pub filename: String,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
}

/// Censors a sentence about a failed log write before it reaches a user log.
///
/// The reason quotes whatever the failure quoted - a path, a session name, an io
/// error - and any of those can carry a credential the caller embedded, so it
/// goes through the same two passes as every other diagnostic the logger writes.
pub fn censor_log_reason(text: &str) -> String {
    censored_for_log(&redact_diagnostic_secrets(text))
}

/// Combined diagnostic text log and XSD-valid XML session action log.
pub struct SessionLogger {
    text_path: Option<PathBuf>,
    text_level: i32,
    text_log_sensitive: bool,
    rotation: Option<LogRotationPolicy>,

    xml_file: Option<File>,
    // Shared GUI writers append one complete operation under the same lock.
    // Never hold a blocking mutex over an asynchronous transfer.
    xml_shared: Option<(PathBuf, Arc<Mutex<()>>)>,
    xml_session_name: String,
    xml_header_written: bool,
    pending_group_line: Option<String>,
    xml_groups: bool,
    group_open: bool,
    xml_closed: bool,
    /// The first reason a log record could not be written, already censored.
    ///
    /// The logs are best-effort: an operation that succeeded must not fail
    /// because its record could not be written. But a record that silently
    /// vanished leaves a gap nobody can explain afterwards, so the reason is
    /// kept here for the caller to report. A mutex because `log_text` only has
    /// `&self` - it opens and appends per line, so it cannot hold an open file
    /// to borrow mutably.
    write_failure: Mutex<Option<String>>,
}

impl Default for SessionLogger {
    fn default() -> Self {
        Self {
            text_path: None,
            text_level: 0,
            text_log_sensitive: false,
            rotation: None,
            xml_file: None,
            xml_shared: None,
            xml_session_name: "nosession".to_string(),
            xml_header_written: false,
            pending_group_line: None,
            xml_groups: true,
            group_open: false,
            xml_closed: true,
            write_failure: Mutex::new(None),
        }
    }
}

impl SessionLogger {
    pub fn open(
        text_log_path: Option<&Path>,
        text_level: i32,
        text_log_sensitive: bool,
        rotation: Option<LogRotationPolicy>,
        xml_log_path: Option<&Path>,
        xml_groups: bool,
        initial_session_name: &str,
    ) -> Result<Self, String> {
        if let Some(tp) = text_log_path {
            if let Some(parent) = tp.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Cannot create log directory '{}': {e}", parent.display()))?;
            }
            // Touch/verify writability up front so bad `-log=` fails immediately
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(tp)
                .map_err(|e| format!("Cannot open log file '{}': {e}", tp.display()))?;
        }

        let mut xml_file = None;
        let mut xml_closed = true;
        // A permission that could not be set is not a reason to lose the log,
        // but it is a reason to say the log is not private to this user.
        let mut open_problem: Option<String> = None;
        if let Some(xp) = xml_log_path {
            if let Some(parent) = xp.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("Cannot create XML log directory '{}': {e}", parent.display())
                })?;
            }
            let f = File::create(xp)
                .map_err(|e| format!("Cannot open XML log file '{}': {e}", xp.display()))?;
            if let Err(e) = sshboss_platform::terminal::set_local_permissions(xp, 0o600) {
                open_problem = Some(format!(
                    "Cannot set the XML action log '{}' to private permissions: {e}",
                    xp.display()
                ));
            }
            xml_file = Some(f);
            xml_closed = false;
        }

        let xml_session_name = if initial_session_name.is_empty() || initial_session_name == "session" {
            "nosession".to_string()
        } else {
            initial_session_name.to_string()
        };

        let logger = Self {
            text_path: text_log_path.map(Path::to_path_buf),
            text_level,
            text_log_sensitive,
            rotation,
            xml_file,
            xml_shared: None,
            xml_session_name,
            xml_header_written: false,
            pending_group_line: None,
            xml_groups,
            group_open: false,
            xml_closed,
            write_failure: Mutex::new(None),
        };
        if let Some(problem) = open_problem {
            logger.record_write_failure(&problem);
        }
        logger.log_text(0, "SSHBoss session log started.");
        Ok(logger)
    }

    /// Opens an XSD-valid XML session log at `xp`, appending inside the root `<session>`
    /// element if an earlier GUI operation already created and closed the file.
    pub fn open_append_xml(xp: &Path, initial_session_name: &str) -> Result<Self, String> {
        if let Some(parent) = xp.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("Cannot create XML log directory '{}': {e}", parent.display())
            })?;
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(xp)
            .map_err(|e| format!("Cannot open XML log file '{}': {e}", xp.display()))?;
        // A mode that could not be set does not make the log unwritable, so it
        // must not fail the append. It does mean the log may stay readable by
        // another local account, which the caller has to be told about.
        let permissions = sshboss_platform::terminal::set_local_permissions(xp, 0o600)
            .err()
            .map(|e| {
                format!(
                    "Cannot set the XML action log '{}' to private permissions: {e}",
                    xp.display()
                )
            });
        let len = f.metadata().map_err(|e| format!("Cannot inspect XML log: {e}"))?.len();
        let mut header_already_present = false;
        if len > 0 {
            let tail_start = len.saturating_sub(64);
            f.seek(SeekFrom::Start(tail_start)).map_err(|e| format!("Cannot seek XML log: {e}"))?;
            let mut tail = Vec::new();
            f.read_to_end(&mut tail).map_err(|e| format!("Cannot read XML log: {e}"))?;
            let mut trimmed = tail.as_slice();
            while let Some((&last, rest)) = trimmed.split_last() {
                if matches!(last, b' ' | b'\t' | b'\r' | b'\n') { trimmed = rest; } else { break; }
            }
            let prefix = trimmed.strip_suffix(b"</session>")
                .ok_or_else(|| "Existing XML log is incomplete or has an unexpected ending; refusing to overwrite it.".to_string())?;
            let new_len = tail_start + prefix.len() as u64;
            f.set_len(new_len).map_err(|e| format!("Cannot append XML log: {e}"))?;
            f.seek(SeekFrom::End(0)).map_err(|e| format!("Cannot seek XML log: {e}"))?;
            f.write_all(b"\n").map_err(|e| format!("Cannot append XML log: {e}"))?;
            header_already_present = true;
        }
        let xml_session_name =
            if initial_session_name.is_empty() || initial_session_name == "session" {
                "nosession".to_string()
            } else {
                initial_session_name.to_string()
            };
        let logger = Self {
            text_path: None,
            text_level: 0,
            text_log_sensitive: false,
            rotation: None,
            xml_file: Some(f),
            xml_shared: None,
            xml_session_name,
            xml_header_written: header_already_present,
            pending_group_line: None,
            xml_groups: false,
            group_open: false,
            xml_closed: false,
            write_failure: Mutex::new(None),
        };
        if let Some(problem) = permissions {
            logger.record_write_failure(&problem);
        }
        Ok(logger)
    }

    /// GUI queue logger: append each complete record while holding the
    /// service lock, never holding a blocking mutex across await points.
    pub fn open_shared_xml(path: PathBuf, lock: Arc<Mutex<()>>) -> Self {
        let mut logger = Self::default();
        logger.xml_groups = false;
        logger.xml_shared = Some((path, lock));
        logger
    }

    fn xml_enabled(&self) -> bool {
        self.xml_file.is_some() || self.xml_shared.is_some()
    }

    /// Why a record was dropped, or `None` if every record was written.
    ///
    /// The sentence names the log it refers to and is censored, so it is safe to
    /// show: an io error quotes whatever the failure quoted, and a path or a
    /// session name can carry a credential.
    pub fn write_failure(&self) -> Option<String> {
        self.write_failure.lock().ok().and_then(|guard| guard.clone())
    }

    /// Keeps the first reason only. Later failures are consequences of it - a
    /// header that never landed makes every record after it unparseable - and a
    /// caller reporting the last one would name the symptom, not the cause.
    fn record_write_failure(&self, reason: &str) {
        let Ok(mut failure) = self.write_failure.lock() else { return };
        if failure.is_none() {
            *failure = Some(censor_log_reason(reason));
        }
    }

    pub fn set_session_name(&mut self, name: &str) {
        if !name.is_empty() && !self.xml_header_written {
            self.xml_session_name = name.to_string();
        }
        if self.pending_group_line.is_some() {
            self.ensure_xml_header();
        }
    }

    fn ensure_xml_header(&mut self) {
        if self.xml_file.is_none() || self.xml_header_written {
            return;
        }
        let safe_name = xml_escape_attr(&mask_url_credentials_inline(&self.xml_session_name));
        let start = now_utc_iso();
        let mut header = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <session xmlns=\"{SESSION_XML_NAMESPACE}\" name=\"{safe_name}\" start=\"{start}\">\n"
        );
        let group_line = self.pending_group_line.take();
        if let Some(pg) = &group_line {
            header.push_str(pg);
        }
        // Marking the header written before it is on disk meant a failed header
        // was never retried and every later record was appended to a file with no
        // <session> element, which no consumer can parse and no reader explains.
        let written = match self.xml_file {
            Some(ref mut f) => match f.write_all(header.as_bytes()) {
                Ok(()) => f.flush().map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            },
            None => Ok(()),
        };
        match written {
            Ok(()) => self.xml_header_written = true,
            Err(e) => {
                // Put the group line back: the header it belonged to is not on
                // disk, so the retry has to carry it.
                self.pending_group_line = group_line;
                self.record_write_failure(&format!("Cannot write the XML action log header: {e}"));
            }
        }
    }

    pub fn log_event(&self, message: &str) {
        self.log_text(0, message);
    }

    pub fn log_text(&self, min_level: i32, message: &str) {
        if self.text_level < min_level {
            return;
        }
        let Some(ref path) = self.text_path else {
            return;
        };
        let line_body = if self.text_log_sensitive {
            message.to_string()
        } else {
            censored_for_log(&redact_diagnostic_secrets(message))
        };
        let ts = now_utc_iso();
        if let Some(rot) = self.rotation {
            if let Err(reason) = rotate_if_needed(path, rot) {
                self.record_write_failure(&reason);
            }
        }
        let mut f = match OpenOptions::new().create(true).append(true).open(path) {
            Ok(file) => file,
            Err(e) => {
                self.record_write_failure(&format!(
                    "Cannot open the text log '{}': {e}",
                    path.display()
                ));
                return;
            }
        };
        let written = match writeln!(f, ". {ts} {line_body}") {
            Ok(()) => f.flush(),
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            self.record_write_failure(&format!(
                "Cannot write the text log '{}': {e}",
                path.display()
            ));
        }
        // 0o600 is what keeps another local account out of a log that quotes
        // paths, host names and error text; a refusal to set it is not fatal,
        // but it is not nothing either.
        if let Err(e) = sshboss_platform::terminal::set_local_permissions(path, 0o600) {
            self.record_write_failure(&format!(
                "Cannot set the text log '{}' to private permissions: {e}",
                path.display()
            ));
        }
    }

    pub fn begin_command_group(&mut self, raw_command_line: &str) {
        self.log_text(0, &format!("> {}", censored_for_log(raw_command_line)));
        if self.xml_file.is_none() || !self.xml_groups {
            return;
        }
        self.end_command_group();
        let safe_cmd = xml_escape_attr(&censored_for_log(raw_command_line));
        let start = now_utc_iso();
        let line = format!("  <group name=\"{safe_cmd}\" start=\"{start}\">\n");
        self.group_open = true;
        if self.xml_header_written {
            self.write_xml(&line);
        } else {
            self.pending_group_line = Some(line);
        }
    }

    pub fn record_group_failure(&mut self, message: &str) {
        self.log_text(-1, &format!("! {message}"));
        if self.xml_file.is_none() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<failure>\n");
        let mut any = false;
        // Redact the whole diagnostic before splitting it: a quoted secret
        // may span lines, including when its closing quote is missing.
        let safe_message = redact_diagnostic_secrets(message);
        for line in safe_message.lines().map(str::trim).filter(|l| !l.is_empty()) {
            any = true;
            buf.push_str(&format!(
                "{indent}  <message>{}</message>\n",
                xml_escape_text(line)
            ));
        }
        if !any {
            buf.push_str(&format!("{indent}  <message>Command failed.</message>\n"));
        }
        buf.push_str(&format!("{indent}</failure>\n"));
        self.write_xml(&buf);
    }

    pub fn end_command_group(&mut self) {
        if self.group_open {
            self.write_xml("  </group>\n");
            self.group_open = false;
        }
    }

    fn op_indent(&self) -> &'static str {
        if self.group_open { "    " } else { "  " }
    }

    fn write_xml(&mut self, chunk: &str) {
        // The shared path and lock are cloned out first: recording a failure
        // borrows this logger mutably, which a live borrow of `xml_shared`
        // would exclude.
        if let Some((path, lock)) = self.xml_shared.clone() {
            let Ok(_guard) = lock.lock() else {
                self.record_write_failure(
                    "Cannot take the XML action log lock, so a record was dropped",
                );
                return;
            };
            match Self::open_append_xml(&path, "gui") {
                Ok(mut logger) => {
                    logger.write_xml(chunk);
                    // Finished here rather than at the drop below: the closing tag
                    // is a write like any other, and a failure at Drop would land
                    // in a field nobody reads again.
                    logger.finish();
                    if let Some(reason) = logger.write_failure() {
                        self.record_write_failure(&reason);
                    }
                }
                Err(e) => self.record_write_failure(&e),
            }
            return;
        }
        if self.xml_file.is_none() {
            return;
        }
        self.ensure_xml_header();
        let written = match self.xml_file {
            Some(ref mut f) => match f.write_all(chunk.as_bytes()) {
                Ok(()) => f.flush().map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            },
            None => Ok(()),
        };
        if let Err(e) = written {
            self.record_write_failure(&format!("Cannot write the XML action log: {e}"));
        }
    }

    fn push_param(buf: &mut String, indent: &str, name: &str, value: &str) {
        if value.is_empty() {
            buf.push_str(&format!("{indent}  <{name} />\n"));
        } else {
            buf.push_str(&format!(
                "{indent}  <{name} value=\"{}\" />\n",
                xml_escape_attr(value)
            ));
        }
    }

    fn push_result(buf: &mut String, indent: &str, result: Result<(), &str>) {
        match result {
            Ok(()) => buf.push_str(&format!("{indent}  <result success=\"true\" />\n")),
            Err(err) => {
                buf.push_str(&format!("{indent}  <result success=\"false\">\n"));
                let mut any = false;
                let safe_error = redact_diagnostic_secrets(err);
                for line in safe_error.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    any = true;
                    buf.push_str(&format!(
                        "{indent}    <message>{}</message>\n",
                        xml_escape_text(line)
                    ));
                }
                if !any {
                    buf.push_str(&format!("{indent}    <message>Operation failed.</message>\n"));
                }
                buf.push_str(&format!("{indent}  </result>\n"));
            }
        }
    }

    fn push_file_element(buf: &mut String, indent: &str, entry: &FileEntry, include_name: bool) {
        buf.push_str(&format!("{indent}<file>\n"));
        if include_name {
            Self::push_param(buf, indent, "filename", &entry.name);
        }
        let type_ch = if entry.is_symlink {
            "L"
        } else if entry.is_dir {
            "D"
        } else {
            "-"
        };
        Self::push_param(buf, indent, "type", type_ch);
        if !entry.is_dir {
            Self::push_param(buf, indent, "size", &entry.size.to_string());
        }
        if entry.mtime > 0 {
            let mod_iso = format_utc_iso_millis(entry.mtime, 0);
            Self::push_param(buf, indent, "modification", &mod_iso);
        }
        let mode = mode_from_permissions_str(&entry.permissions);
        if mode != 0 {
            let perms = format_permissions_9(mode);
            Self::push_param(buf, indent, "permissions", &perms);
        } else if entry.permissions.len() == 9 {
            Self::push_param(buf, indent, "permissions", &entry.permissions);
        } else if entry.permissions.len() == 10 {
            Self::push_param(buf, indent, "permissions", &entry.permissions[1..]);
        }
        if let Some(owner) = entry.owner.as_deref().filter(|s| !s.is_empty()) {
            Self::push_param(buf, indent, "owner", owner);
        }
        if let Some(group) = entry.group.as_deref().filter(|s| !s.is_empty()) {
            Self::push_param(buf, indent, "group", group);
        }
        buf.push_str(&format!("{indent}</file>\n"));
    }

    pub fn record_transfer(
        &mut self,
        is_upload: bool,
        filename: &str,
        destination: &str,
        size: Option<u64>,
        result: Result<(), &str>,
    ) {
        let tag = if is_upload { "upload" } else { "download" };
        self.log_text(
            0,
            &format!("{tag} '{filename}' -> '{destination}' ({})", if result.is_ok() { "ok" } else { "failed" }),
        );
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<{tag}>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_param(&mut buf, indent, "destination", destination);
        if let Some(sz) = size {
            Self::push_param(&mut buf, indent, "size", &sz.to_string());
        }
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</{tag}>\n"));
        self.write_xml(&buf);
    }

    pub fn record_rm(&mut self, filename: &str, recursive: bool, result: Result<(), &str>) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let attr = if recursive { " recursive=\"true\"" } else { "" };
        let mut buf = format!("{indent}<rm{attr}>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</rm>\n"));
        self.write_xml(&buf);
    }

    pub fn record_mkdir(&mut self, filename: &str, result: Result<(), &str>) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<mkdir>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</mkdir>\n"));
        self.write_xml(&buf);
    }

    pub fn record_mv_or_cp(
        &mut self,
        is_copy: bool,
        filename: &str,
        destination: &str,
        result: Result<(), &str>,
    ) {
        if !self.xml_enabled() {
            return;
        }
        let tag = if is_copy { "cp" } else { "mv" };
        let indent = self.op_indent();
        let mut buf = format!("{indent}<{tag}>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_param(&mut buf, indent, "destination", destination);
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</{tag}>\n"));
        self.write_xml(&buf);
    }

    pub fn record_chmod(
        &mut self,
        filename: &str,
        mode: u32,
        recursive: bool,
        result: Result<(), &str>,
    ) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let attr = if recursive { " recursive=\"true\"" } else { "" };
        let mut buf = format!("{indent}<chmod{attr}>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_param(&mut buf, indent, "permissions", &format_permissions_9(mode));
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</chmod>\n"));
        self.write_xml(&buf);
    }

    pub fn record_touch(&mut self, filename: &str, mtime: i64, result: Result<(), &str>) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<touch>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_param(&mut buf, indent, "modification", &format_utc_iso_millis(mtime, 0));
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</touch>\n"));
        self.write_xml(&buf);
    }

    pub fn record_call(
        &mut self,
        command: &str,
        destination: &str,
        output: &str,
        error_output: &str,
        exit_code: i32,
        result: Result<(), &str>,
    ) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<call>\n");
        Self::push_param(&mut buf, indent, "command", &censored_for_log(command));
        Self::push_param(&mut buf, indent, "destination", destination);
        if !output.is_empty() {
            Self::push_param(&mut buf, indent, "output", output);
        }
        if !error_output.is_empty() {
            Self::push_param(&mut buf, indent, "erroroutput", error_output);
        }
        Self::push_param(&mut buf, indent, "exitcode", &exit_code.to_string());
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</call>\n"));
        self.write_xml(&buf);
    }

    pub fn record_ls(
        &mut self,
        destination: &str,
        entries: Option<&[FileEntry]>,
        result: Result<(), &str>,
    ) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<ls>\n");
        Self::push_param(&mut buf, indent, "destination", destination);
        if let Some(list) = entries {
            buf.push_str(&format!("{indent}  <files>\n"));
            let file_indent = format!("{indent}    ");
            for entry in list {
                Self::push_file_element(&mut buf, &file_indent, entry, true);
            }
            buf.push_str(&format!("{indent}  </files>\n"));
        }
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</ls>\n"));
        self.write_xml(&buf);
    }

    pub fn record_stat(
        &mut self,
        filename: &str,
        entry: Option<&FileEntry>,
        result: Result<(), &str>,
    ) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<stat>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        if let Some(e) = entry {
            let file_indent = format!("{indent}  ");
            Self::push_file_element(&mut buf, &file_indent, e, false);
        }
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</stat>\n"));
        self.write_xml(&buf);
    }

    pub fn record_checksum(
        &mut self,
        filename: &str,
        algorithm: &str,
        hex_digest: Option<&str>,
        result: Result<(), &str>,
    ) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<checksum>\n");
        Self::push_param(&mut buf, indent, "filename", filename);
        Self::push_param(&mut buf, indent, "algorithm", algorithm);
        if let Some(hex) = hex_digest {
            Self::push_param(&mut buf, indent, "checksum", hex);
        }
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</checksum>\n"));
        self.write_xml(&buf);
    }

    pub fn record_cwd(&mut self, cwd: &str, result: Result<(), &str>) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<cwd>\n");
        Self::push_param(&mut buf, indent, "cwd", cwd);
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</cwd>\n"));
        self.write_xml(&buf);
    }

    pub fn record_difference(&mut self, diff: &XmlDiffRecord, result: Result<(), &str>) {
        if !self.xml_enabled() {
            return;
        }
        let indent = self.op_indent();
        let mut buf = format!("{indent}<difference>\n");
        Self::push_param(&mut buf, indent, "action", &diff.action);
        Self::push_param(
            &mut buf,
            indent,
            "type",
            if diff.is_directory { "D" } else { "-" },
        );
        Self::push_param(&mut buf, indent, "filename", &diff.filename);
        if let Some(sz) = diff.size {
            Self::push_param(&mut buf, indent, "size", &sz.to_string());
        }
        if let Some(mt) = diff.mtime.filter(|&m| m > 0) {
            Self::push_param(&mut buf, indent, "modification", &format_utc_iso_millis(mt, 0));
        }
        Self::push_result(&mut buf, indent, result);
        buf.push_str(&format!("{indent}</difference>\n"));
        self.write_xml(&buf);
    }

    pub fn finish(&mut self) {
        if !self.xml_closed {
            self.end_command_group();
            self.write_xml("</session>\n");
            self.xml_closed = true;
        }
    }
}

impl Drop for SessionLogger {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Rotates `path` once it reaches the policy's size, keeping `max_files`
/// generations, and says why it did not if it did not: a rotation that fails
/// leaves the log growing past the size the user asked for, which is a fact the
/// caller has to report rather than absorb.
fn rotate_if_needed(path: &Path, policy: LogRotationPolicy) -> Result<(), String> {
    let Ok(meta) = std::fs::metadata(path) else {
        // No log yet, so nothing has reached the size limit.
        return Ok(());
    };
    if meta.len() < policy.max_bytes {
        return Ok(());
    }
    let base = path.display().to_string();
    if policy.max_files == 0 {
        return std::fs::remove_file(path).map_err(|e| {
            format!("Cannot remove the text log '{base}' that reached its size limit: {e}")
        });
    }
    let oldest = PathBuf::from(format!("{base}.{}", policy.max_files));
    // The oldest generation is about to be replaced, so an absent one is normal.
    if let Err(e) = std::fs::remove_file(&oldest) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(format!(
                "Cannot remove the oldest text log '{}': {e}",
                oldest.display()
            ));
        }
    }
    for idx in (1..policy.max_files).rev() {
        let from = PathBuf::from(format!("{base}.{idx}"));
        let to = PathBuf::from(format!("{base}.{}", idx + 1));
        if from.exists() {
            std::fs::rename(&from, &to).map_err(|e| {
                format!(
                    "Cannot rotate the text log '{}' to '{}': {e}",
                    from.display(),
                    to.display()
                )
            })?;
        }
    }
    let first = PathBuf::from(format!("{base}.1"));
    std::fs::rename(path, &first).map_err(|e| {
        format!("Cannot rotate the text log '{base}' that reached its size limit: {e}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_that_cannot_be_written_reports_why_instead_of_vanishing() {
        // A parent that is a regular file is the portable way to fail a write:
        // creating the directory the log lives in cannot succeed, so the record
        // is dropped. What matters is that dropping it is not silent.
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let mut logger = SessionLogger::open_shared_xml(
            blocker.join("actions.xml"),
            Arc::new(Mutex::new(())),
        );
        assert_eq!(logger.write_failure(), None);
        logger.record_mkdir("/somewhere", Ok(()));
        let reason = logger
            .write_failure()
            .expect("a dropped record has to be reported");
        assert!(reason.contains("Cannot create XML log directory"), "{reason}");
        // The first reason is the cause; the next record's failure is a symptom.
        logger.record_rm("/somewhere", false, Ok(()));
        assert_eq!(logger.write_failure(), Some(reason.clone()));
    }

    #[test]
    fn a_size_limit_that_cannot_be_enforced_is_reported_instead_of_absorbed() {
        let tmp = tempfile::tempdir().unwrap();
        let text_path = tmp.path().join("session.log");
        // The oldest generation is a directory: removing it with `remove_file`
        // fails on both hosts and for any user, so the rotation cannot happen
        // without depending on a privilege the runner may or may not have.
        std::fs::create_dir(tmp.path().join("session.log.2")).unwrap();
        std::fs::write(&text_path, b"a line that is already over the limit").unwrap();
        let policy = LogRotationPolicy { max_files: 2, max_bytes: 1 };
        let logger = SessionLogger::open(Some(&text_path), 0, false, Some(policy), None, false, "nosession").unwrap();
        logger.log_event("next line");
        let reason = logger
            .write_failure()
            .expect("an unenforced size limit has to be reported");
        assert!(reason.contains("Cannot remove the oldest text log"), "{reason}");
        assert!(reason.contains("session.log.2"), "{reason}");
        // The line is still appended: a size limit is not a reason to lose the
        // diagnostic the user asked for.
        assert!(std::fs::read_to_string(&text_path).unwrap().contains("next line"));
    }

    #[test]
    fn rotation_still_keeps_the_generations_it_is_asked_to_keep() {
        let tmp = tempfile::tempdir().unwrap();
        let text_path = tmp.path().join("session.log");
        let policy = LogRotationPolicy { max_files: 2, max_bytes: 1 };
        let logger = SessionLogger::open(Some(&text_path), 0, false, Some(policy), None, false, "nosession").unwrap();
        logger.log_event("second line");
        logger.log_event("third line");
        assert!(tmp.path().join("session.log.1").exists(), "the newest generation is kept");
        assert!(tmp.path().join("session.log.2").exists(), "the older generation is kept");
        assert_eq!(logger.write_failure(), None, "a rotation that worked is not a failure");
    }

    #[test]
    fn a_reported_reason_is_censored_before_it_reaches_the_user_log() {
        // The reason quotes the failure, and a failure quotes a path, a session
        // name or an URL - any of which can carry a credential.
        let switch = censor_log_reason("Cannot open XML log file '-password=hunter2': denied");
        assert!(!switch.contains("hunter2"), "{switch}");
        assert!(switch.contains("-password=***"), "{switch}");
        let url = censor_log_reason("Cannot append sftp://user:secret@host/actions.xml");
        assert!(!url.contains("secret"), "{url}");
    }

    #[test]
    fn multiline_quoted_diagnostic_secrets_are_redacted_before_xml_line_splitting() {
        let tmp = tempfile::tempdir().unwrap();
        let text_path = tmp.path().join("session.log");
        let xml_path = tmp.path().join("session.xml");
        let message = "Failure -password=\"first-secret\nsecond-secret\" remaining detail\nnext detail";
        let unterminated = "Failure -passphrase=\"third-secret\nfourth-secret";
        {
            let mut logger = SessionLogger::open(Some(&text_path), 0, false, None, Some(&xml_path), true, "nosession").unwrap();
            logger.begin_command_group("test");
            logger.record_group_failure(message);
            logger.record_transfer(false, "file", "dest", None, Err(message));
            logger.record_group_failure(unterminated);
            logger.record_transfer(false, "file", "dest", None, Err(unterminated));
        }
        for path in [&text_path, &xml_path] {
            let log = std::fs::read_to_string(path).unwrap();
            for secret in ["first-secret", "second-secret", "third-secret", "fourth-secret"] {
                assert!(!log.contains(secret), "{log}");
            }
            assert!(log.contains("-password=***"), "{log}");
        }
        let xml = std::fs::read_to_string(xml_path).unwrap();
        assert_eq!(xml.matches("-password=*** remaining detail").count(), 2);
        assert_eq!(xml.matches("next detail").count(), 2);
        assert_eq!(xml.matches("-passphrase=***").count(), 2);
    }

    #[test]
    fn text_and_xml_failures_redact_recognized_secret_switches() {
        let tmp = tempfile::tempdir().unwrap();
        let text_path = tmp.path().join("session.log");
        let xml_path = tmp.path().join("session.xml");
        let message = "connection failed (-password=\"two word secret\") ProxyPassword=proxy-secret S3SessionToken=token-secret";
        {
            let mut logger = SessionLogger::open(Some(&text_path), 0, false, None, Some(&xml_path), true, "nosession").unwrap();
            logger.begin_command_group("test");
            logger.record_group_failure(message);
            logger.record_transfer(false, "file", "dest", None, Err(message));
        }
        for path in [&text_path, &xml_path] {
            let log = std::fs::read_to_string(path).unwrap();
            for secret in ["two word secret", "proxy-secret", "token-secret"] { assert!(!log.contains(secret), "{log}"); }
            assert!(log.contains("ProxyPassword=***"), "{log}");
        }
        let xml = std::fs::read_to_string(xml_path).unwrap();
        assert_eq!(xml.matches("ProxyPassword=***").count(), 2);
        assert!(xml.contains("<failure>"));
        assert!(xml.contains("<result success=\"false\">"));
    }

    #[test]
    fn text_and_xml_logs_redact_multiple_urls_in_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let text_path = tmp.path().join("session.log");
        let xml_path = tmp.path().join("session.xml");
        let message = "failed sftp://a:first-secret@one and ftp://b:second-secret@two/path";
        {
            let mut logger = SessionLogger::open(Some(&text_path), 0, false, None, Some(&xml_path), true, "nosession").unwrap();
            logger.begin_command_group("open sftp://a:first-secret@one ftp://b:second-secret@two");
            logger.record_group_failure(message);
            logger.record_transfer(false, "file", "dest", None, Err(message));
        }
        for path in [&text_path, &xml_path] {
            let log = std::fs::read_to_string(path).unwrap();
            assert!(!log.contains("first-secret"), "{log}");
            assert!(!log.contains("second-secret"), "{log}");
            assert!(log.contains("a:***@one"), "{log}");
            assert!(log.contains("b:***@two"), "{log}");
        }
        let xml = std::fs::read_to_string(xml_path).unwrap();
        assert!(xml.contains("<failure>"));
        assert!(xml.contains("<result success=\"false\">"));
    }

    #[test]
    fn xml_log_writes_valid_root_groups_and_escapes_multiline_output() {
        let tmp = std::env::temp_dir().join(format!(
            "sshboss_xmllog_test_{}.xml",
            std::process::id()
        ));
        {
            let mut logger = SessionLogger::open(
                None,
                0,
                false,
                None,
                Some(&tmp),
                true,
                "sftp://alice:secret@example.com/",
            )
            .unwrap();
            logger.begin_command_group("call echo hi");
            logger.record_call("echo hi", "/", "line1\nline2", "", 0, Ok(()));
            logger.end_command_group();
        }
        let xml = std::fs::read_to_string(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(xml.contains("alice:***@example.com"));
        assert!(xml.contains("line1&#10;line2"));
        assert!(xml.ends_with("</session>\n"));
    }

    #[test]
    fn xml_log_shared_writers_preserve_concurrent_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.xml");
        let lock = Arc::new(Mutex::new(()));
        let mut threads = Vec::new();
        for writer in 0..4 {
            let path = path.clone();
            let lock = Arc::clone(&lock);
            threads.push(std::thread::spawn(move || {
                let mut logger = SessionLogger::open_shared_xml(path, lock);
                for index in 0..25 {
                    logger.record_mkdir(&format!("/{writer}-{index}"), Ok(()));
                }
            }));
        }
        for thread in threads { thread.join().unwrap(); }
        let xml = std::fs::read_to_string(path).unwrap();
        let parsed = roxmltree::Document::parse(&xml).unwrap();
        let values: std::collections::HashSet<_> = parsed.descendants()
            .filter(|n| n.has_tag_name((SESSION_XML_NAMESPACE, "filename")))
            .filter_map(|n| n.attribute("value")).collect();
        assert_eq!(values.len(), 100, "{xml}");
        for writer in 0..4 { for index in 0..25 {
            assert!(values.contains(format!("/{writer}-{index}").as_str()));
        }}
    }

    #[test]
    fn xml_log_rejects_incomplete_existing_file_without_truncating_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("incomplete.xml");
        let original = b"<session><upload>partial";
        std::fs::write(&path, original).unwrap();
        assert!(SessionLogger::open_append_xml(&path, "gui").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn xml_log_filters_invalid_xml_characters_in_names_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unicode.xml");
        {
            let mut logger = SessionLogger::open_append_xml(&path, "gui").unwrap();
            logger.record_mkdir("/a\u{fffe}b\u{ffff}c\u{1}d 🚀", Err("bad\u{fffe} error"));
        }
        let xml = std::fs::read_to_string(path).unwrap();
        let parsed = roxmltree::Document::parse(&xml).unwrap();
        let filename = parsed.descendants().find(|n| n.has_tag_name((SESSION_XML_NAMESPACE, "filename"))).unwrap();
        assert_eq!(filename.attribute("value"), Some("/abcd 🚀"));
        let message = parsed.descendants().find(|n| n.has_tag_name((SESSION_XML_NAMESPACE, "message"))).unwrap();
        assert_eq!(message.text(), Some("bad error"));
    }

    #[test]
    fn xml_log_open_append_preserves_valid_xml_when_multibyte_utf8_straddles_tail_boundary() {
        let tmp = std::env::temp_dir().join(format!(
            "sshboss_xmllog_utf8_boundary_{}.xml",
            std::process::id()
        ));
        // Construct a valid XML session log whose `len - 64` offset lands inside a 4-byte UTF-8 sequence (`🚀`).
        // 47 ASCII bytes + " -->\n" (5) + "</session>\n" (11) = 63 bytes -> 1 trailing continuation byte of `🚀` in tail!
        let body_pad = "a".repeat(47);
        let initial = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<session xmlns=\"urn:sshboss:session:1.0\" name=\"s\" start=\"2026-01-01T00:00:00.000Z\">\n<!-- 🚀{body_pad} -->\n</session>\n"
        );
        let tail_start = initial.len() - 64;
        assert!(
            !initial.is_char_boundary(tail_start),
            "tail_start must split the 4-byte UTF-8 character"
        );
        std::fs::write(&tmp, initial.as_bytes()).unwrap();

        {
            let mut logger = SessionLogger::open_append_xml(&tmp, "gui").unwrap();
            logger.record_mkdir("/new-folder", Ok(()));
        }

        let appended = std::fs::read_to_string(&tmp).expect("must remain valid UTF-8");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(
            appended.matches("</session>").count(),
            1,
            "closing tag must appear once without leftover '<' fragments: {appended}"
        );
        assert!(!appended.contains("-->\n<\n"), "must not leave partial '<' before appended entry: {appended}");
        assert!(appended.contains("🚀"));
        assert!(appended.contains("/new-folder"));
        assert!(appended.ends_with("</session>\n"));
    }
}
