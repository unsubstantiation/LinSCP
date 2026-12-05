//! Full `sessions.ini` codec and persistent `SessionStore`, byte-compatible
//! with `source/linux/SessionStore.cpp`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use zeroize::Zeroizing;

const VAULT_STORE_PREFIX: &str = "SSHBOSS-SESSION-VAULT-1$";
const VAULT_STORE_CONTEXT: &str = "SSHBoss session store v1\n";

use serde::{Deserialize, Serialize};
use sshboss_crypto::{decrypt_password, encrypt_password, is_encrypted_password, SessionMasterKey};
use sshboss_platform::{write_private_file_atomic, SecretVault};
use sshboss_types::{ProtocolScheme, SessionConfig, StoredSessionSummary, TunnelConfig};

/// Escapes `\\`, `\n`, `\r`, and `\t` identically to `EscapeValue` in `SessionStore.cpp`.
pub fn escape_ini_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Unescapes `\\`, `\n`, `\r`, and `\t` identically to `UnescapeValue` in `SessionStore.cpp`.
pub fn unescape_ini_value(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSite {
    pub name: String,
    pub protocol: ProtocolScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    /// Preserved raw `sshboss1$` ciphertext when `sessions.key` was unavailable or
    /// mismatched, preventing unrelated edits from wiping another site's secret.
    pub password_raw: Option<String>,
    pub password_error: Option<String>,
    /// Passphrase for the encrypted OpenSSH private key, stored encrypted
    /// under the same `sessions.key` data key as the password.
    pub key_passphrase: Option<String>,
    /// Preserved raw `sshboss1$` ciphertext when `sessions.key` was unavailable or
    /// mismatched, preventing unrelated edits from wiping the key password.
    pub key_passphrase_raw: Option<String>,
    pub key_passphrase_error: Option<String>,
    pub private_key: Option<String>,
    pub hostkey: Option<String>,
    pub remote_directory: String,
    pub local_directory: String,
    pub preset: String,
    pub last_used: Option<u64>,

    // Proxy fields
    pub proxy_method: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub proxy_username: String,
    pub proxy_password: Option<String>,
    pub proxy_password_raw: Option<String>,
    pub proxy_command: String,
    pub proxy_exclude: String,
    pub proxy_dns: String,
    pub proxy_localhost: bool,
    pub proxy_error: Option<String>,

    // SSH jump / tunnel fields
    pub tunnel: TunnelConfig,
    pub tunnel_password_raw: Option<String>,
    pub tunnel_passphrase: Option<String>,
    pub tunnel_passphrase_raw: Option<String>,
    pub tunnel_error: Option<String>,

    /// First invalid stored raw setting encountered while parsing `sessions.ini`.
    pub setting_error: Option<String>,

    // Preserved protocol-specific & future INI keys (`s3_*`, `ftp_*`, `tls_*`, etc.)
    pub extra_fields: BTreeMap<String, String>,
}

impl StoredSite {
    pub fn new(name: impl Into<String>, protocol: ProtocolScheme, host: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            username: String::new(),
            password: None,
            password_raw: None,
            password_error: None,
            key_passphrase: None,
            key_passphrase_raw: None,
            key_passphrase_error: None,
            private_key: None,
            hostkey: None,
            remote_directory: String::new(),
            local_directory: String::new(),
            preset: String::new(),
            last_used: None,
            proxy_method: String::new(),
            proxy_host: String::new(),
            proxy_port: 0,
            proxy_username: String::new(),
            proxy_password: None,
            proxy_password_raw: None,
            proxy_command: String::new(),
            proxy_exclude: String::new(),
            proxy_dns: String::new(),
            proxy_localhost: false,
            proxy_error: None,
            tunnel: TunnelConfig::default(),
            tunnel_password_raw: None,
            tunnel_passphrase: None,
            tunnel_passphrase_raw: None,
            tunnel_error: None,
            setting_error: None,
            extra_fields: BTreeMap::new(),
        }
    }

    pub fn from_session_config(cfg: &SessionConfig) -> Self {
        let mut site = Self::new(&cfg.name, cfg.protocol, &cfg.host);
        site.port = if cfg.port == 0 {
            cfg.protocol.default_port()
        } else {
            cfg.port
        };
        site.username.clone_from(&cfg.username);
        site.password.clone_from(&cfg.password);
        site.private_key.clone_from(&cfg.keyfile);
        site.hostkey = if cfg.hostkey.is_empty() {
            None
        } else {
            Some(cfg.hostkey.clone())
        };
        site.remote_directory.clone_from(&cfg.initial_dir);
        site.local_directory.clone_from(&cfg.local_dir);
        if let Some(tunnel) = &cfg.tunnel {
            site.tunnel = tunnel.clone();
        }
        site
    }

    pub fn to_session_config(&self) -> SessionConfig {
        SessionConfig {
            name: self.name.clone(),
            protocol: self.protocol,
            host: self.host.clone(),
            port: if self.port == 0 {
                self.protocol.default_port()
            } else {
                self.port
            },
            username: self.username.clone(),
            password: self.password.clone(),
            keyfile: self.private_key.clone(),
            hostkey: self.hostkey.clone().unwrap_or_default(),
            initial_dir: self.remote_directory.clone(),
            local_dir: self.local_directory.clone(),
            tunnel: if self.tunnel.enabled || !self.tunnel.host.is_empty() {
                Some(self.tunnel.clone())
            } else {
                None
            },
        }
    }

    pub fn folder_and_leaf(&self) -> (&str, &str) {
        match self.name.rsplit_once('/') {
            Some((folder, leaf)) if !folder.is_empty() && !leaf.is_empty() => (folder, leaf),
            _ => ("", self.name.as_str()),
        }
    }

    pub fn summary(&self) -> StoredSessionSummary {
        let (folder, leaf) = self.folder_and_leaf();
        StoredSessionSummary {
            name: self.name.clone(),
            folder: folder.to_string(),
            leaf_name: leaf.to_string(),
            protocol: self.protocol,
            host: self.host.clone(),
            port: if self.port == 0 {
                self.protocol.default_port()
            } else {
                self.port
            },
            username: self.username.clone(),
            has_password: self.password.as_deref().is_some_and(|p| !p.is_empty())
                || self.password_raw.is_some(),
            has_key_passphrase: self.key_passphrase.as_deref().is_some_and(|p| !p.is_empty())
                || self.key_passphrase_raw.is_some(),
            has_unreadable_secret: self.password_raw.is_some()
                || self.key_passphrase_raw.is_some()
                || self.proxy_password_raw.is_some()
                || self.tunnel_password_raw.is_some()
                || self.tunnel_passphrase_raw.is_some(),
            initial_dir: self.remote_directory.clone(),
            local_dir: self.local_directory.clone(),
        }
    }

    pub fn needs_encryption_key(&self) -> bool {
        // Any secret written into sessions.ini - including a tunnel passphrase
        // left in the form after the tunnel box was unticked - needs the data key.
        self.password.as_deref().is_some_and(|s| !s.is_empty())
            || self.key_passphrase.as_deref().is_some_and(|s| !s.is_empty())
            || self.proxy_password.as_deref().is_some_and(|s| !s.is_empty())
            || self.tunnel.password.as_deref().is_some_and(|s| !s.is_empty())
            || self.tunnel_passphrase.as_deref().is_some_and(|s| !s.is_empty())
    }
}

fn decode_secret_field(
    raw_value: &str,
    master_key: Option<&SessionMasterKey>,
) -> (Option<String>, Option<String>, Option<String>) {
    if raw_value.is_empty() {
        return (None, None, None);
    }
    if is_encrypted_password(raw_value) {
        let Some(key) = master_key else {
            return (
                None,
                Some(raw_value.to_string()),
                Some("Missing sessions.key needed to decrypt saved password".to_string()),
            );
        };
        match decrypt_password(raw_value, key) {
            Ok(plain) => (Some(plain), None, None),
            Err(err) => (None, Some(raw_value.to_string()), Some(err.to_string())),
        }
    } else {
        (Some(raw_value.to_string()), None, None)
    }
}

fn encode_secret_field(
    plaintext: Option<&str>,
    preserved_raw: Option<&str>,
    master_key: Option<&SessionMasterKey>,
) -> Result<Option<String>, String> {
    if let Some(plain) = plaintext.filter(|s| !s.is_empty()) {
        let key = master_key
            .ok_or_else(|| "Master key is required to encrypt saved passwords".to_string())?;
        let encrypted = encrypt_password(plain, key).map_err(|e| e.to_string())?;
        return Ok(Some(encrypted));
    }
    if let Some(raw) = preserved_raw.filter(|s| !s.is_empty()) {
        return Ok(Some(raw.to_string()));
    }
    Ok(None)
}

fn parse_strict_toggle_ini(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "no" | "false" => Some(false),
        "1" | "2" | "on" | "yes" | "true" | "auto" | "automatic" => Some(true),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct SessionStore {
    sites: Vec<StoredSite>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sites(&self) -> &[StoredSite] {
        &self.sites
    }

    pub fn parse_ini(
        ini_text: &str,
        master_key: Option<&SessionMasterKey>,
    ) -> Result<Self, String> {
        let mut store = Self::new();
        let mut current_name: Option<String> = None;
        let mut current_fields: Vec<(String, String)> = Vec::new();

        let flush_section = |name_opt: Option<String>,
                             fields: &mut Vec<(String, String)>,
                             out: &mut Vec<StoredSite>| {
            let Some(section_name) = name_opt.filter(|s| !s.trim().is_empty()) else {
                fields.clear();
                return;
            };
            let mut map = BTreeMap::new();
            for (k, v) in fields.drain(..) {
                map.insert(k, v);
            }
            let protocol = map
                .remove("protocol")
                .and_then(|p| ProtocolScheme::parse(&p))
                .unwrap_or(ProtocolScheme::Sftp);
            let host = map.remove("host").unwrap_or_default();
            let mut site = StoredSite::new(section_name, protocol, host);
            site.port = map
                .remove("port")
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or_else(|| protocol.default_port());
            site.username = map.remove("username").unwrap_or_default();

            if let Some(pw) = map.remove("password") {
                let (plain, raw, err) = decode_secret_field(&pw, master_key);
                site.password = plain;
                site.password_raw = raw;
                site.password_error = err;
            }
            if let Some(kp) = map.remove("key_passphrase") {
                let (plain, raw, err) = decode_secret_field(&kp, master_key);
                site.key_passphrase = plain;
                site.key_passphrase_raw = raw;
                site.key_passphrase_error = err;
            }
            site.private_key = map.remove("private_key").filter(|s| !s.is_empty());
            site.hostkey = map.remove("hostkey").filter(|s| !s.is_empty());
            site.remote_directory = map.remove("remote_directory").unwrap_or_default();
            site.local_directory = map.remove("local_directory").unwrap_or_default();
            site.preset = map.remove("preset").unwrap_or_default();
            site.last_used = map
                .remove("last_used")
                .and_then(|v| v.parse::<u64>().ok());

            site.proxy_method = map.remove("proxy_method").unwrap_or_default();
            if !site.proxy_method.trim().is_empty() {
                let pm = site.proxy_method.trim().to_ascii_lowercase();
                if !matches!(
                    pm.as_str(),
                    "none"
                        | "socks4"
                        | "socks5"
                        | "socks"
                        | "http"
                        | "telnet"
                        | "cmd"
                        | "local"
                        | "command"
                        | "0"
                        | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                ) {
                    site.proxy_error = Some(format!(
                        "Unknown stored proxy_method '{}'.",
                        site.proxy_method
                    ));
                }
            }
            site.proxy_host = map.remove("proxy_host").unwrap_or_default();
            if let Some(pp) = map.remove("proxy_port") {
                if !pp.trim().is_empty() {
                    match pp.trim().parse::<u16>() {
                        Ok(p) if p > 0 => site.proxy_port = p,
                        _ if site.proxy_error.is_none() => {
                            site.proxy_error =
                                Some(format!("Invalid stored proxy_port '{pp}'."));
                        }
                        _ => {}
                    }
                }
            }
            site.proxy_username = map.remove("proxy_username").unwrap_or_default();
            if let Some(ppw) = map.remove("proxy_password") {
                let (plain, raw, err) = decode_secret_field(&ppw, master_key);
                site.proxy_password = plain;
                site.proxy_password_raw = raw;
                if let Some(e) = err {
                    if site.proxy_error.is_none()
                        && !site.proxy_method.trim().is_empty()
                        && !site.proxy_method.trim().eq_ignore_ascii_case("none")
                        && site.proxy_method.trim() != "0"
                    {
                        site.proxy_error =
                            Some(format!("The stored proxy password cannot be used: {e}"));
                    }
                }
            }
            site.proxy_command = map.remove("proxy_command").unwrap_or_default();
            site.proxy_exclude = map.remove("proxy_exclude").unwrap_or_default();
            site.proxy_dns = map.remove("proxy_dns").unwrap_or_default();
            if !site.proxy_dns.trim().is_empty() {
                let pd = site.proxy_dns.trim().to_ascii_lowercase();
                if !matches!(
                    pd.as_str(),
                    "0" | "1" | "2" | "off" | "no" | "false" | "auto" | "automatic" | "on" | "yes" | "true"
                ) && site.proxy_error.is_none()
                {
                    site.proxy_error = Some(format!(
                        "Invalid stored setting 'proxy_dns' value '{}'.",
                        site.proxy_dns
                    ));
                }
            }
            if let Some(pl) = map.remove("proxy_localhost") {
                if !pl.trim().is_empty() {
                    match parse_strict_toggle_ini(&pl) {
                        Some(v) => site.proxy_localhost = v,
                        None if site.proxy_error.is_none() => {
                            site.proxy_error = Some(format!(
                                "Invalid stored setting 'proxy_localhost' value '{pl}'."
                            ));
                        }
                        None => {}
                    }
                }
            }

            if let Some(tv) = map.remove("tunnel") {
                if !tv.trim().is_empty() {
                    match parse_strict_toggle_ini(&tv) {
                        Some(v) => site.tunnel.enabled = v,
                        None => {
                            site.setting_error = Some(format!(
                                "Invalid stored setting 'tunnel' value '{tv}' (expected 0 or 1)."
                            ));
                        }
                    }
                }
            }
            site.tunnel.host = map.remove("tunnel_host").unwrap_or_default();
            if let Some(tp) = map.remove("tunnel_port") {
                if !tp.trim().is_empty() {
                    match tp.trim().parse::<u16>() {
                        Ok(p) if p > 0 => site.tunnel.port = p,
                        _ if site.setting_error.is_none() => {
                            site.setting_error = Some(format!(
                                "Invalid stored setting 'tunnel_port' value '{tp}'."
                            ));
                        }
                        _ => {}
                    }
                }
            }
            site.tunnel.username = map.remove("tunnel_username").unwrap_or_default();
            if let Some(tpw) = map.remove("tunnel_password") {
                let (plain, raw, err) = decode_secret_field(&tpw, master_key);
                site.tunnel.password = plain;
                site.tunnel_password_raw = raw;
                if let Some(e) = err {
                    site.tunnel_error =
                        Some(format!("The stored tunnel password cannot be used: {e}"));
                }
            }
            site.tunnel.keyfile = map.remove("tunnel_private_key").filter(|s| !s.is_empty());
            if let Some(tpass) = map.remove("tunnel_passphrase") {
                let (plain, raw, err) = decode_secret_field(&tpass, master_key);
                site.tunnel_passphrase = plain;
                site.tunnel_passphrase_raw = raw;
                if let Some(e) = err {
                    if site.tunnel_error.is_none() {
                        site.tunnel_error =
                            Some(format!("The stored tunnel passphrase cannot be used: {e}"));
                    }
                }
            }
            site.tunnel.hostkey = map.remove("tunnel_hostkey").unwrap_or_default();
            if let Some(tlp) = map.remove("tunnel_local_port") {
                if !tlp.trim().is_empty() {
                    match tlp.trim().parse::<u16>() {
                        Ok(p) => site.tunnel.local_port = p,
                        Err(_) if site.setting_error.is_none() => {
                            site.setting_error = Some(format!(
                                "Invalid stored setting 'tunnel_local_port' value '{tlp}'."
                            ));
                        }
                        Err(_) => {}
                    }
                }
            }

            // Older GUI releases wrote descriptive FTPS choices (and an
            // empty default) rather than the engine's numeric representation.
            if let Some(mode) = map.get("ftps").cloned() {
                match mode.trim().to_ascii_lowercase().as_str() {
                    "" => { map.remove("ftps"); }
                    "implicit" => { map.insert("ftps".into(), "1".into()); }
                    "explicit" => { map.insert("ftps".into(), "3".into()); }
                    _ => {}
                }
            }
            site.extra_fields = map;
            if let Some(existing) = out.iter_mut().find(|s| s.name == site.name) {
                *existing = site;
            } else {
                out.push(site);
            }
        };

        for raw_line in ini_text.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                if trimmed[1..trimmed.len() - 1].trim().is_empty() {
                    return Err("Empty session section name".to_string());
                }
                flush_section(current_name.take(), &mut current_fields, &mut store.sites);
                current_name = Some(unescape_ini_value(&trimmed[1..trimmed.len() - 1]));
                continue;
            }
            if trimmed.starts_with('[') {
                return Err(format!("Malformed session section header: {trimmed}"));
            }
            if current_name.is_none() || !line.contains('=') {
                return Err(format!("Malformed session store line: {trimmed}"));
            }
            if let Some((key, value)) = line.split_once('=') {
                let clean_key = key.trim().to_ascii_lowercase();
                let value_check = value.trim();
                if clean_key.is_empty() { return Err("Empty session setting name".to_string()); }
                if clean_key == "protocol" && ProtocolScheme::parse(value_check).is_none() {
                    return Err(format!("Invalid stored protocol '{value_check}'"));
                }
                if clean_key == "port" && !value_check.parse::<u16>().is_ok_and(|port| port > 0) {
                    return Err(format!("Invalid stored port '{value_check}'"));
                }
                // Value strips leading spaces before unescaping, matching SessionStore.cpp
                let raw_val = value.trim_start_matches([' ', '\t']);
                current_fields.push((clean_key, unescape_ini_value(raw_val)));
            }
        }
        flush_section(current_name, &mut current_fields, &mut store.sites);
        Ok(store)
    }

    pub fn serialize_ini(&self, master_key: Option<&SessionMasterKey>) -> Result<String, String> {
        let mut out = String::from("# SSHBoss saved sessions\n\n");
        for site in &self.sites {
            out.push('[');
            out.push_str(&escape_ini_value(&site.name));
            out.push_str("]\n");
            out.push_str(&format!("protocol={}\n", site.protocol.as_str()));
            if !site.host.is_empty() {
                out.push_str(&format!("host={}\n", escape_ini_value(&site.host)));
            }
            if site.port != 0 {
                out.push_str(&format!("port={}\n", site.port));
            }
            if !site.username.is_empty() {
                out.push_str(&format!("username={}\n", escape_ini_value(&site.username)));
            }
            if let Some(enc_pw) = encode_secret_field(
                site.password.as_deref(),
                site.password_raw.as_deref(),
                master_key,
            )? {
                out.push_str(&format!("password={}\n", escape_ini_value(&enc_pw)));
            }
            if let Some(enc_kp) = encode_secret_field(
                site.key_passphrase.as_deref(),
                site.key_passphrase_raw.as_deref(),
                master_key,
            )? {
                out.push_str(&format!("key_passphrase={}\n", escape_ini_value(&enc_kp)));
            }
            if let Some(pk) = site.private_key.as_deref().filter(|s| !s.is_empty()) {
                out.push_str(&format!("private_key={}\n", escape_ini_value(pk)));
            }
            if let Some(hk) = site.hostkey.as_deref().filter(|s| !s.is_empty()) {
                out.push_str(&format!("hostkey={}\n", escape_ini_value(hk)));
            }
            if !site.remote_directory.is_empty() {
                out.push_str(&format!(
                    "remote_directory={}\n",
                    escape_ini_value(&site.remote_directory)
                ));
            }
            if !site.local_directory.is_empty() {
                out.push_str(&format!(
                    "local_directory={}\n",
                    escape_ini_value(&site.local_directory)
                ));
            }
            if !site.preset.is_empty() {
                out.push_str(&format!("preset={}\n", escape_ini_value(&site.preset)));
            }
            if let Some(ts) = site.last_used {
                out.push_str(&format!("last_used={ts}\n"));
            }

            if !site.proxy_method.is_empty() {
                out.push_str(&format!(
                    "proxy_method={}\n",
                    escape_ini_value(&site.proxy_method)
                ));
            }
            if !site.proxy_host.is_empty() {
                out.push_str(&format!(
                    "proxy_host={}\n",
                    escape_ini_value(&site.proxy_host)
                ));
            }
            if site.proxy_port != 0 {
                out.push_str(&format!("proxy_port={}\n", site.proxy_port));
            }
            if !site.proxy_username.is_empty() {
                out.push_str(&format!(
                    "proxy_username={}\n",
                    escape_ini_value(&site.proxy_username)
                ));
            }
            if let Some(enc_ppw) = encode_secret_field(
                site.proxy_password.as_deref(),
                site.proxy_password_raw.as_deref(),
                master_key,
            )? {
                out.push_str(&format!(
                    "proxy_password={}\n",
                    escape_ini_value(&enc_ppw)
                ));
            }
            if !site.proxy_command.is_empty() {
                out.push_str(&format!(
                    "proxy_command={}\n",
                    escape_ini_value(&site.proxy_command)
                ));
            }
            if !site.proxy_exclude.is_empty() {
                out.push_str(&format!(
                    "proxy_exclude={}\n",
                    escape_ini_value(&site.proxy_exclude)
                ));
            }
            if !site.proxy_dns.is_empty() {
                out.push_str(&format!(
                    "proxy_dns={}\n",
                    escape_ini_value(&site.proxy_dns)
                ));
            }
            if site.proxy_localhost {
                out.push_str("proxy_localhost=1\n");
            }

            if site.tunnel.enabled {
                out.push_str("tunnel=1\n");
                if !site.tunnel.host.is_empty() {
                    out.push_str(&format!(
                        "tunnel_host={}\n",
                        escape_ini_value(&site.tunnel.host)
                    ));
                }
                if site.tunnel.port != 0 {
                    out.push_str(&format!("tunnel_port={}\n", site.tunnel.port));
                }
                if !site.tunnel.username.is_empty() {
                    out.push_str(&format!(
                        "tunnel_username={}\n",
                        escape_ini_value(&site.tunnel.username)
                    ));
                }
                if let Some(enc_tpw) = encode_secret_field(
                    site.tunnel.password.as_deref(),
                    site.tunnel_password_raw.as_deref(),
                    master_key,
                )? {
                    out.push_str(&format!(
                        "tunnel_password={}\n",
                        escape_ini_value(&enc_tpw)
                    ));
                }
                if let Some(tpk) = site.tunnel.keyfile.as_deref().filter(|s| !s.is_empty()) {
                    out.push_str(&format!("tunnel_private_key={}\n", escape_ini_value(tpk)));
                }
                if let Some(enc_tpass) = encode_secret_field(
                    site.tunnel_passphrase.as_deref(),
                    site.tunnel_passphrase_raw.as_deref(),
                    master_key,
                )? {
                    out.push_str(&format!(
                        "tunnel_passphrase={}\n",
                        escape_ini_value(&enc_tpass)
                    ));
                }
                if !site.tunnel.hostkey.is_empty() {
                    out.push_str(&format!(
                        "tunnel_hostkey={}\n",
                        escape_ini_value(&site.tunnel.hostkey)
                    ));
                }
                if site.tunnel.local_port != 0 {
                    out.push_str(&format!("tunnel_local_port={}\n", site.tunnel.local_port));
                }
            }

            for (extra_k, extra_v) in &site.extra_fields {
                out.push_str(&format!("{extra_k}={}\n", escape_ini_value(extra_v)));
            }
            out.push('\n');
        }
        Ok(out)
    }

    /// Read the on-disk store as INI, decrypting a password-vault envelope.
    /// Never interpret a locked or corrupt encrypted store as an empty store.
    pub fn read_ini_text(config_dir: &Path, vault: &dyn SecretVault) -> Result<Option<Zeroizing<String>>, String> {
        match vault.read_session_ini(config_dir).map_err(|e| e.to_string())? {
            sshboss_platform::SessionIniRead::Unhandled => {},
            sshboss_platform::SessionIniRead::Missing => return Ok(None),
            sshboss_platform::SessionIniRead::Plaintext(value) => return Ok(Some(value)),
        }
        let path = config_dir.join("sessions.ini");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => Zeroizing::new(text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("Cannot read {}: {err}", path.display())),
        };
        if let Some(encoded) = text.strip_prefix(VAULT_STORE_PREFIX) {
            let encrypted = BASE64.decode(encoded.trim()).map_err(|_| "Encrypted session store has invalid encoding.".to_string())?;
            let plain = vault.open_session_store(&encrypted).map_err(|e| e.to_string())?;
            let decoded = std::str::from_utf8(&plain).map_err(|_| "Encrypted session store is not UTF-8.".to_string())?;
            let ini = decoded.strip_prefix(VAULT_STORE_CONTEXT).ok_or_else(|| "Invalid encrypted session store context.".to_string())?;
            return Ok(Some(Zeroizing::new(ini.to_owned())));
        }
        if vault.protects_session_store() && vault.load_master_key(config_dir).map_err(|e| e.to_string())?.is_none() {
            return Err("Unlock the local vault to read saved sessions.".to_string());
        }
        Ok(Some(text))
    }

    /// Atomically write INI inside the password vault, or use the legacy codec
    /// for hosts whose vault explicitly does not support encrypted metadata.
    pub fn write_ini_text(config_dir: &Path, vault: &dyn SecretVault, text: &str) -> Result<(), String> {
        if vault.write_session_ini(config_dir, text).map_err(|e| e.to_string())? { return Ok(()); }
        let path = config_dir.join("sessions.ini");
        if vault.protects_session_store() {
            let mut payload = Zeroizing::new(String::from(VAULT_STORE_CONTEXT));
            payload.push_str(text);
            let encrypted = vault.seal_session_store(payload.as_bytes()).map_err(|e| e.to_string())?;
            let envelope = format!("{VAULT_STORE_PREFIX}{}\n", BASE64.encode(encrypted));
            write_private_file_atomic(&path, envelope.as_bytes()).map_err(|e| e.to_string())
        } else {
            match std::fs::read_to_string(&path) {
                Ok(existing) if existing.starts_with(VAULT_STORE_PREFIX) => return Err("Refusing to overwrite an encrypted session vault without unlocking it.".into()),
                Ok(_) => {},
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(format!("Cannot read {}: {error}", path.display())),
            }
            write_private_file_atomic(&path, text.as_bytes()).map_err(|e| e.to_string())
        }
    }

    /// Migrate an existing legacy store only after unlock, preserving its exact
    /// content. Validate before atomic replacement; leave corrupt input intact.
    pub fn protect_existing(config_dir: &Path, vault: &dyn SecretVault) -> Result<(), String> {
        if !vault.protects_session_store() { return Ok(()); }
        match vault.read_session_ini(config_dir).map_err(|e| e.to_string())? {
            sshboss_platform::SessionIniRead::Unhandled => {},
            sshboss_platform::SessionIniRead::Missing => return Ok(()),
            sshboss_platform::SessionIniRead::Plaintext(ini) => {
                let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
                    .ok_or_else(|| "Unlock the local vault before reading sessions.".to_string())?;
                let key = SessionMasterKey::from_array(*master);
                Self::parse_ini(&ini, Some(&key))?;
                return Ok(());
            }
        }
        let path = config_dir.join("sessions.ini");
        let original = match std::fs::read_to_string(&path) {
            Ok(text) => Zeroizing::new(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("Cannot read {}: {error}", path.display())),
        };
        let ini = Self::read_ini_text(config_dir, vault)?.ok_or_else(|| "Session store disappeared during migration.".to_string())?;
        let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
            .ok_or_else(|| "Unlock the local vault before migrating sessions.".to_string())?;
        let key = SessionMasterKey::from_array(*master);
        Self::parse_ini(&ini, Some(&key))?;
        if !original.starts_with(VAULT_STORE_PREFIX) { Self::write_ini_text(config_dir, vault, &ini)?; }
        Ok(())
    }

    pub fn load_from_dir(config_dir: &Path, vault: &dyn SecretVault) -> Result<Self, String> {
        let text = match Self::read_ini_text(config_dir, vault)? { Some(text) => text, None => return Ok(Self::new()) };
        let master = vault.load_master_key(config_dir).ok().flatten().map(|z| SessionMasterKey::from_array(*z));
        Self::parse_ini(&text, master.as_ref())
    }

    /// Commit sessions and new material together. Unsupported backends fail
    /// without writing either; callers must not retry piecemeal on an error.
    pub fn save_with_materials(&self, config_dir: &Path, vault: &dyn SecretVault, materials: &[sshboss_platform::VaultMaterialImport<'_>]) -> Result<(), String> {
        self.save_with_materials_and_protected(config_dir, vault, materials, &[])
    }

    pub fn save_with_materials_and_protected(&self, config_dir: &Path, vault: &dyn SecretVault, materials: &[sshboss_platform::VaultMaterialImport<'_>], protected: &[sshboss_platform::VaultProtectedChange<'_>]) -> Result<(), String> {
        let master = vault.load_or_create_master_key(config_dir).map_err(|e| e.to_string())?;
        let key = SessionMasterKey::from_array(*master);
        let rendered = Zeroizing::new(self.serialize_ini(Some(&key))?);
        if vault.write_session_ini_with_materials(config_dir, &rendered, materials, protected).map_err(|e| e.to_string())? {
            Ok(())
        } else {
            Err("Vault does not support atomic session material updates".into())
        }
    }

    pub fn save_to_dir(&self, config_dir: &Path, vault: &dyn SecretVault) -> Result<(), String> {
        let needs_key = self.sites.iter().any(StoredSite::needs_encryption_key);
        let master = if needs_key {
            let z = vault.load_or_create_master_key(config_dir).map_err(|e| e.to_string())?;
            Some(SessionMasterKey::from_array(*z))
        } else {
            vault.load_master_key(config_dir).map_err(|e| e.to_string())?.map(|z| SessionMasterKey::from_array(*z))
        };
        let rendered = Zeroizing::new(self.serialize_ini(master.as_ref())?);
        Self::write_ini_text(config_dir, vault, &rendered)
    }

    pub fn find(&self, name: &str) -> Option<&StoredSite> {
        self.sites
            .iter()
            .find(|s| s.name == name)
            .or_else(|| self.sites.iter().find(|s| s.name.eq_ignore_ascii_case(name)))
    }

    pub fn upsert(&mut self, mut site: StoredSite) {
        if let Some(existing) = self.sites.iter_mut().find(|s| s.name == site.name) {
            // Preserve unreadable raw secrets when caller leaves password unset
            if site.password.is_none() && site.password_raw.is_none() {
                site.password_raw = existing.password_raw.take();
                site.password_error = existing.password_error.take();
            }
            if site.key_passphrase.is_none() && site.key_passphrase_raw.is_none() {
                site.key_passphrase_raw = existing.key_passphrase_raw.take();
                site.key_passphrase_error = existing.key_passphrase_error.take();
            }
            let proxy_disabled = site.proxy_method.trim().is_empty()
                || site.proxy_method.trim().eq_ignore_ascii_case("none")
                || site.proxy_method.trim() == "0";
            if !proxy_disabled && site.proxy_password.is_none() && site.proxy_password_raw.is_none()
            {
                site.proxy_password_raw = existing.proxy_password_raw.take();
            }
            if site.tunnel.enabled {
                if site.tunnel.password.is_none() && site.tunnel_password_raw.is_none() {
                    site.tunnel_password_raw = existing.tunnel_password_raw.take();
                }
                if site.tunnel_passphrase.is_none() && site.tunnel_passphrase_raw.is_none() {
                    site.tunnel_passphrase_raw = existing.tunnel_passphrase_raw.take();
                }
            }
            *existing = site;
        } else {
            self.sites.push(site);
        }
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.sites.len();
        self.sites.retain(|s| s.name != name);
        self.sites.len() != before
    }

    pub fn rename(&mut self, old_name: &str, new_name: &str) -> bool {
        if new_name.trim().is_empty() || self.sites.iter().any(|s| s.name == new_name) {
            return false;
        }
        if let Some(site) = self.sites.iter_mut().find(|s| s.name == old_name) {
            site.name = new_name.to_string();
            return true;
        }
        false
    }

    pub fn folders(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for site in &self.sites {
            let (folder, _) = site.folder_and_leaf();
            if !folder.is_empty() {
                let mut cur = String::new();
                for seg in folder.split('/').filter(|s| !s.is_empty()) {
                    if !cur.is_empty() {
                        cur.push('/');
                    }
                    cur.push_str(seg);
                    set.insert(cur.clone());
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn remove_folder(&mut self, folder: &str) -> usize {
        if folder.is_empty() {
            return 0;
        }
        let prefix = format!("{folder}/");
        let before = self.sites.len();
        self.sites.retain(|s| !s.name.starts_with(&prefix));
        before - self.sites.len()
    }

    pub fn rename_folder(&mut self, old_folder: &str, new_folder: &str) -> usize {
        let valid_folder = |f: &str| {
            !f.is_empty()
                && !f.starts_with('/')
                && !f.ends_with('/')
                && !f.chars().any(char::is_control)
                && f.split('/')
                    .all(|seg| !seg.trim().is_empty() && seg != "." && seg != "..")
        };
        if !valid_folder(old_folder) || !valid_folder(new_folder) || old_folder == new_folder {
            return 0;
        }
        let old_prefix = format!("{old_folder}/");
        let new_prefix = format!("{new_folder}/");
        if new_folder.starts_with(&old_prefix) {
            return 0;
        }
        let has_collision = self.sites.iter().any(|s| {
            if let Some(rest) = s.name.strip_prefix(&old_prefix) {
                let target = format!("{new_prefix}{rest}");
                self.sites
                    .iter()
                    .any(|other| !other.name.starts_with(&old_prefix) && other.name == target)
            } else {
                false
            }
        });
        if has_collision {
            return 0;
        }
        let mut count = 0usize;
        for site in &mut self.sites {
            if let Some(rest) = site.name.strip_prefix(&old_prefix) {
                site.name = format!("{new_prefix}{rest}");
                count += 1;
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn malformed_store_is_not_treated_as_empty_and_old_ftps_modes_migrate() {
        assert!(super::SessionStore::parse_ini("[broken\nhost=example\n", None).is_err());
        assert!(super::SessionStore::parse_ini("[site]\nport=abc\n", None).is_err());
        assert!(super::SessionStore::parse_ini("[site]\nprotocol=unknown\n", None).is_err());
        let store = super::SessionStore::parse_ini("[site]\nprotocol=ftp\nhost=example\nftps=explicit\n", None).unwrap();
        assert_eq!(store.find("site").unwrap().extra_fields.get("ftps").map(String::as_str), Some("3"));
    }

    use super::*;

    #[test]
    fn ini_escaping_and_unreadable_secret_preservation_match_cpp_store() {
        let key_a = SessionMasterKey::from_array([0x11; 32]);
        let key_b = SessionMasterKey::from_array([0x22; 32]);

        let mut store = SessionStore::new();
        let mut prod = StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.5");
        prod.username = "deploy".to_string();
        prod.password = Some("s3cr3t\twith\ttabs".to_string());
        prod.remote_directory = "/srv\twith\ttab\nand\nline".to_string();
        store.upsert(prod);

        let ini_text = store.serialize_ini(Some(&key_a)).unwrap();
        assert!(ini_text.contains("remote_directory=/srv\\twith\\ttab\\nand\\nline\n"));

        // Load under a DIFFERENT master key (`key_b`): `prod/app` keeps `password_raw`
        let mut loaded_wrong_key = SessionStore::parse_ini(&ini_text, Some(&key_b)).unwrap();
        let site_wrong = loaded_wrong_key.find("prod/app").unwrap();
        assert!(site_wrong.password.is_none());
        assert!(site_wrong.password_raw.is_some());
        assert_eq!(site_wrong.remote_directory, "/srv\twith\ttab\nand\nline");

        // Add an unrelated site and re-save under `key_b`: `prod/app`'s original
        // ciphertext MUST survive intact and still decrypt under `key_a`!
        let staging = StoredSite::new("staging/web", ProtocolScheme::Webdavs, "example.org");
        loaded_wrong_key.upsert(staging);
        let resaved_ini = loaded_wrong_key.serialize_ini(Some(&key_b)).unwrap();

        let recovered = SessionStore::parse_ini(&resaved_ini, Some(&key_a)).unwrap();
        assert_eq!(
            recovered.find("prod/app").unwrap().password.as_deref(),
            Some("s3cr3t\twith\ttabs")
        );
        assert_eq!(recovered.folders(), vec!["prod", "staging"]);
    }

    #[test]
    fn key_passphrase_round_trip_and_unreadable_secret_preservation() {
        let key_a = SessionMasterKey::from_array([0x33; 32]);
        let key_b = SessionMasterKey::from_array([0x44; 32]);

        let mut store = SessionStore::new();
        let mut prod = StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.5");
        prod.username = "deploy".to_string();
        prod.password = Some("user-secret".to_string());
        prod.key_passphrase = Some("key-secret".to_string());
        store.upsert(prod);

        let ini_text = store.serialize_ini(Some(&key_a)).unwrap();
        assert!(ini_text.contains("key_passphrase="), "{ini_text}");
        assert!(!ini_text.contains("key-secret"), "key password must be encrypted at rest");
        assert!(!ini_text.contains("user-secret"), "password must be encrypted at rest");

        // Round trip under the right key: both secrets come back.
        let loaded = SessionStore::parse_ini(&ini_text, Some(&key_a)).unwrap();
        let site = loaded.find("prod/app").unwrap();
        assert_eq!(site.password.as_deref(), Some("user-secret"));
        assert_eq!(site.key_passphrase.as_deref(), Some("key-secret"));
        assert!(site.key_passphrase_raw.is_none());
        assert!(site.needs_encryption_key());
        assert!(site.summary().has_key_passphrase);
        assert!(site.summary().has_password);
        assert!(!site.summary().has_unreadable_secret);

        // Under a different key the ciphertext is preserved verbatim through
        // unrelated edits and still decrypts under the right key afterwards.
        let mut loaded_wrong_key = SessionStore::parse_ini(&ini_text, Some(&key_b)).unwrap();
        let site_wrong = loaded_wrong_key.find("prod/app").unwrap();
        assert!(site_wrong.key_passphrase.is_none());
        assert!(site_wrong.key_passphrase_raw.is_some());
        assert!(site_wrong.password_raw.is_some());
        assert!(site_wrong.summary().has_unreadable_secret);

        let staging = StoredSite::new("staging/web", ProtocolScheme::Sftp, "example.org");
        loaded_wrong_key.upsert(staging);
        let resaved_ini = loaded_wrong_key.serialize_ini(Some(&key_b)).unwrap();
        assert!(resaved_ini.contains("key_passphrase=sshboss1$"));

        let recovered = SessionStore::parse_ini(&resaved_ini, Some(&key_a)).unwrap();
        let site = recovered.find("prod/app").unwrap();
        assert_eq!(site.key_passphrase.as_deref(), Some("key-secret"));
        assert_eq!(site.password.as_deref(), Some("user-secret"));

        // An unrelated re-save that leaves the key password unset keeps the
        // unreadable ciphertext instead of wiping it.
        let recovered_wrong = SessionStore::parse_ini(&resaved_ini, Some(&key_b)).unwrap();
        let mut rebuilt = StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.5");
        rebuilt.username = "deploy".to_string();
        let mut combined = recovered_wrong;
        combined.upsert(rebuilt);
        let combined_ini = combined.serialize_ini(Some(&key_b)).unwrap();
        let final_load = SessionStore::parse_ini(&combined_ini, Some(&key_a)).unwrap();
        assert_eq!(
            final_load.find("prod/app").unwrap().key_passphrase.as_deref(),
            Some("key-secret")
        );
    }

    #[test]
    fn session_and_nested_folder_rename_preserve_secrets_and_reject_collisions() {
        let mut store = SessionStore::new();
        let mut s1 = StoredSite::new("Prod/Web/node1", ProtocolScheme::Sftp, "10.0.0.1");
        s1.password = Some("pw1".to_string());
        store.upsert(s1);
        store.upsert(StoredSite::new("Prod/Web/node2", ProtocolScheme::Sftp, "10.0.0.2"));
        store.upsert(StoredSite::new("Prod/Api/node1", ProtocolScheme::Sftp, "10.0.0.3"));

        // Collision (`Prod/Api/node1` already exists) is refused cleanly.
        assert_eq!(store.rename_folder("Prod/Web", "Prod/Api"), 0);
        // Self-descendant move (`Prod` -> `Prod/Sub`) is refused cleanly.
        assert_eq!(store.rename_folder("Prod", "Prod/Sub"), 0);

        // Nested folder rename (`Prod/Web` -> `Prod/Edge`) updates matching sites and preserves secrets.
        assert_eq!(store.rename_folder("Prod/Web", "Prod/Edge"), 2);
        assert!(store.find("Prod/Web/node1").is_none());
        assert_eq!(
            store.find("Prod/Edge/node1").unwrap().password.as_deref(),
            Some("pw1")
        );
        assert!(store.find("Prod/Edge/node2").is_some());

        // Single-site rename rejects existing destination and renames cleanly otherwise.
        assert!(!store.rename("Prod/Edge/node1", "Prod/Api/node1"));
        assert!(store.rename("Prod/Edge/node1", "Prod/Edge/primary"));
        assert_eq!(
            store.find("Prod/Edge/primary").unwrap().password.as_deref(),
            Some("pw1")
        );
    }
}
