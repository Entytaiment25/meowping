use crate::colors::{Rgb, Role};
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

pub struct Config {
    pub minimal: Option<bool>,
    pub no_asn: Option<bool>,
    pub rdns: Option<bool>,
    pub timestamp: Option<bool>,
    pub log_file: Option<PathBuf>,
    pub update_check: Option<bool>,
    pub dns_server: Option<SocketAddr>,
    pub classic_payload: Option<bool>,
    pub http_headers: Vec<String>,
    pub colors: Vec<(Role, Rgb)>,
}

#[derive(PartialEq)]
enum Section {
    Settings,
    Headers,
    Colors,
}

impl Config {
    pub fn default_path() -> PathBuf {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("meowping.conf")
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read config file '{}': {}", path.display(), e))?;

        let mut config = Self {
            minimal: None,
            no_asn: None,
            rdns: None,
            timestamp: None,
            log_file: None,
            update_check: None,
            dns_server: None,
            classic_payload: None,
            http_headers: Vec::new(),
            colors: Vec::new(),
        };
        let mut section = Section::Headers;

        for (i, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.eq_ignore_ascii_case("[settings]") {
                section = Section::Settings;
                continue;
            }
            if line.eq_ignore_ascii_case("[headers]") {
                section = Section::Headers;
                continue;
            }

            if line.eq_ignore_ascii_case("[colors]") {
                section = Section::Colors;
                continue;
            }

            match section {
                Section::Colors => config.apply_color(line, i + 1)?,
                Section::Settings => config.apply_setting(line, i + 1)?,
                Section::Headers => {
                    if !line.contains(':') {
                        return Err(format!(
                            "Config line {}: expected 'Header-Name: value', got: {}",
                            i + 1,
                            line
                        ));
                    }
                    config.http_headers.push(line.to_string());
                }
            }
        }

        Ok(config)
    }

    /// Applies one `key = value` line of the `[settings]` section.
    fn apply_setting(&mut self, line: &str, number: usize) -> Result<(), String> {
        let (key, value) = split_key_value(line, number)?;
        match key {
            "minimal" => self.minimal = Some(parse_bool(value, number)?),
            "no_asn" => self.no_asn = Some(parse_bool(value, number)?),
            "rdns" => self.rdns = Some(parse_bool(value, number)?),
            "timestamp" => self.timestamp = Some(parse_bool(value, number)?),
            "log_file" => self.log_file = Some(PathBuf::from(value)),
            "update_check" => self.update_check = Some(parse_bool(value, number)?),
            "classic_payload" => self.classic_payload = Some(parse_bool(value, number)?),
            "dns_server" => self.dns_server = Some(parse_dns_server(value, number)?),
            unknown => return Err(format!("Config line {number}: unknown setting '{unknown}'")),
        }
        Ok(())
    }

    fn apply_color(&mut self, line: &str, number: usize) -> Result<(), String> {
        let (key, value) = split_key_value(line, number)?;
        let role = Role::from_name(key)
            .ok_or_else(|| format!("Config line {number}: unknown color role '{key}'"))?;
        let rgb = Rgb::from_hex(value).ok_or_else(|| {
            format!("Config line {number}: expected a hex color like #ff5555, got '{value}'")
        })?;
        self.colors.push((role, rgb));
        Ok(())
    }
}

fn split_key_value(line: &str, number: usize) -> Result<(&str, &str), String> {
    line.split_once('=')
        .map(|(key, value)| (key.trim(), value.trim()))
        .ok_or_else(|| format!("Config line {number}: expected 'key = value', got: {line}"))
}

fn parse_bool(s: &str, line: usize) -> Result<bool, String> {
    match s {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!("Config line {line}: expected true/false, got: {s}")),
    }
}

fn parse_dns_server(s: &str, line: usize) -> Result<SocketAddr, String> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    (s, 53u16)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .ok_or_else(|| format!("Config line {line}: invalid dns_server '{s}'"))
}
