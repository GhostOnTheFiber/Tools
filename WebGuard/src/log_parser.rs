//! Log Parser Module for WebGuard
//!
//! Parses various web server log formats into a unified structure for analysis.
//! Supports:
//! - nginx combined/custom formats
//! - Apache combined/common/error formats
//! - Suricata EVE JSON and fast.log
//! - Syslog / auth.log
//! - Linux audit daemon logs
//! - Generic JSON logs
//! - Auto-detection

use chrono::{DateTime, Utc, NaiveDateTime};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use lazy_static::lazy_static;

use crate::runtime_config::LogFormat;

/// Parsed log entry - unified structure for all log formats
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedLogEntry {
    /// Source IP address
    pub remote_addr: String,
    /// Remote user (if authenticated)
    pub remote_user: Option<String>,
    /// Timestamp of the request
    pub timestamp: DateTime<Utc>,
    /// HTTP method (GET, POST, etc.)
    pub method: String,
    /// Request URI/path
    pub uri: String,
    /// Query string (if any)
    pub query_string: Option<String>,
    /// HTTP protocol version
    pub protocol: String,
    /// HTTP status code
    pub status: u16,
    /// Response body size in bytes
    pub body_bytes: u64,
    /// Referer header
    pub referer: Option<String>,
    /// User-Agent header
    pub user_agent: Option<String>,
    /// Request body (if available in logs)
    pub request_body: Option<String>,
    /// Full request line for analysis
    pub request_line: String,
    /// Additional fields from JSON logs
    pub extra_fields: HashMap<String, String>,
    /// Raw log line
    pub raw_line: String,
}

impl ParsedLogEntry {
    /// Get the full request string for semantic analysis
    pub fn to_analysis_string(&self) -> String {
        let mut parts = vec![
            format!("{} {}", self.method, self.uri),
        ];

        if let Some(ref qs) = self.query_string {
            if !qs.is_empty() {
                parts.push(format!("?{}", qs));
            }
        }

        if let Some(ref ua) = self.user_agent {
            parts.push(format!(" UA:{}", ua));
        }

        if let Some(ref body) = self.request_body {
            parts.push(format!(" BODY:{}", body));
        }

        parts.join("")
    }
}

lazy_static! {
    // nginx combined: '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"'
    static ref NGINX_COMBINED_RE: Regex = Regex::new(
        r#"^(\S+) - (\S+) \[([^\]]+)\] "([^"]*)" (\d+) (\d+) "([^"]*)" "([^"]*)""#
    ).unwrap();

    // Apache combined: same as nginx combined
    static ref APACHE_COMBINED_RE: Regex = Regex::new(
        r#"^(\S+) - (\S+) \[([^\]]+)\] "([^"]*)" (\d+) (\d+) "([^"]*)" "([^"]*)""#
    ).unwrap();

    // Apache common: '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent'
    static ref APACHE_COMMON_RE: Regex = Regex::new(
        r#"^(\S+) - (\S+) \[([^\]]+)\] "([^"]*)" (\d+) (\d+)"#
    ).unwrap();

    // Request line parser: "METHOD /path?query HTTP/1.1"
    // Query string can contain spaces (URL-encoded or raw)
    static ref REQUEST_LINE_RE: Regex = Regex::new(
        r#"^(\w+)\s+([^\s?]+)(?:\?(.+?))?\s+(HTTP/\S+)?$"#
    ).unwrap();

    // Apache error log format:
    // [Tue Jan 18 06:25:04.405297 2022] [mpm_prefork:notice] [pid 29158] AH00163: Apache/...
    // [Wed Jan 19 07:19:11.845498 2022] [proxy_http:error] [pid 29159] [client 172.17.130.196:46108] ...
    static ref APACHE_ERROR_RE: Regex = Regex::new(
        r#"^\[([^\]]+)\] \[(\w+):(\w+)\] \[pid \d+\](?: \[client ([^\]]+)\])? (.+)$"#
    ).unwrap();

    // Suricata fast.log format:
    // 01/14/2022-22:51:27.981596  [**] [1:2013504:6] ET POLICY ... [**] [Classification: ...] [Priority: 3] {TCP} 172.17.130.37:51380 -> 91.189.95.85:80
    static ref SURICATA_FAST_RE: Regex = Regex::new(
        r#"^(\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[([^\]]+)\]\s+(.+?)\s+\[\*\*\]\s+\[Classification:\s+(.+?)\]\s+\[Priority:\s+(\d+)\]\s+\{(\w+)\}\s+(\S+)\s+->\s+(\S+)$"#
    ).unwrap();

    // Syslog format:
    // Jan 18 06:31:56 webserver systemd[1]: Starting Daily apt upgrade...
    static ref SYSLOG_RE: Regex = Regex::new(
        r#"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.+)$"#
    ).unwrap();

    // Linux audit log format:
    // type=USER_ACCT msg=audit(1642205341.337:357): pid=4733 uid=0 ...
    static ref LINUX_AUDIT_RE: Regex = Regex::new(
        r#"^type=(\S+)\s+msg=audit\((\d+\.\d+):(\d+)\):\s+(.+)$"#
    ).unwrap();

    // Key=value extractor for audit log message bodies
    static ref AUDIT_KV_RE: Regex = Regex::new(
        r#"(\w+)=(?:"([^"]*)"|'([^']*)'|(\S+))"#
    ).unwrap();
}

/// Log parser with format detection and parsing
pub struct LogParser {
    format: LogFormat,
    custom_regex: Option<Regex>,
}

impl LogParser {
    /// Create a new log parser with specified format
    pub fn new(format: LogFormat) -> Self {
        Self {
            format,
            custom_regex: None,
        }
    }

    /// Create a parser with a custom regex pattern
    pub fn with_custom_regex(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            format: LogFormat::NginxCustom,
            custom_regex: Some(Regex::new(pattern)?),
        })
    }

    /// Parse a single log line
    pub fn parse_line(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let line = line.trim();
        if line.is_empty() {
            return Err(ParseError::EmptyLine);
        }

        match self.format {
            LogFormat::NginxCombined => self.parse_nginx_combined(line),
            LogFormat::NginxCustom => {
                if let Some(ref re) = self.custom_regex {
                    self.parse_with_regex(line, re)
                } else {
                    self.parse_nginx_combined(line)
                }
            }
            LogFormat::ApacheCombined => self.parse_apache_combined(line),
            LogFormat::ApacheCommon => self.parse_apache_common(line),
            LogFormat::ApacheError => self.parse_apache_error(line),
            LogFormat::SuricataEve => self.parse_suricata_eve(line),
            LogFormat::SuricataFast => self.parse_suricata_fast(line),
            LogFormat::Syslog => self.parse_syslog(line),
            LogFormat::LinuxAudit => self.parse_linux_audit(line),
            LogFormat::Json => self.parse_json(line),
            LogFormat::Auto => self.parse_auto(line),
        }
    }

    /// Parse multiple lines, returning successful parses and skipping errors
    pub fn parse_lines<'a>(&self, lines: impl Iterator<Item = &'a str>) -> Vec<ParsedLogEntry> {
        lines
            .filter_map(|line| self.parse_line(line).ok())
            .collect()
    }

    /// Parse nginx combined format
    fn parse_nginx_combined(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let caps = NGINX_COMBINED_RE.captures(line)
            .ok_or(ParseError::FormatMismatch)?;

        let remote_addr = caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
        let remote_user = caps.get(2).map(|m| {
            let u = m.as_str();
            if u == "-" { None } else { Some(u.to_string()) }
        }).flatten();
        let time_str = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let request_line = caps.get(4).map(|m| m.as_str().to_string()).unwrap_or_default();
        let status: u16 = caps.get(5).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
        let body_bytes: u64 = caps.get(6).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
        let referer = caps.get(7).map(|m| {
            let r = m.as_str();
            if r == "-" { None } else { Some(r.to_string()) }
        }).flatten();
        let user_agent = caps.get(8).map(|m| {
            let ua = m.as_str();
            if ua == "-" { None } else { Some(ua.to_string()) }
        }).flatten();

        let timestamp = self.parse_nginx_timestamp(time_str)?;
        let (method, uri, query_string, protocol) = self.parse_request_line(&request_line)?;

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user,
            timestamp,
            method,
            uri,
            query_string,
            protocol,
            status,
            body_bytes,
            referer,
            user_agent,
            request_body: None,
            request_line,
            extra_fields: HashMap::new(),
            raw_line: line.to_string(),
        })
    }

    /// Parse Apache combined format (same as nginx combined)
    fn parse_apache_combined(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        self.parse_nginx_combined(line)
    }

    /// Parse Apache common format
    fn parse_apache_common(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let caps = APACHE_COMMON_RE.captures(line)
            .ok_or(ParseError::FormatMismatch)?;

        let remote_addr = caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
        let remote_user = caps.get(2).map(|m| {
            let u = m.as_str();
            if u == "-" { None } else { Some(u.to_string()) }
        }).flatten();
        let time_str = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let request_line = caps.get(4).map(|m| m.as_str().to_string()).unwrap_or_default();
        let status: u16 = caps.get(5).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
        let body_bytes: u64 = caps.get(6).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);

        let timestamp = self.parse_nginx_timestamp(time_str)?;
        let (method, uri, query_string, protocol) = self.parse_request_line(&request_line)?;

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user,
            timestamp,
            method,
            uri,
            query_string,
            protocol,
            status,
            body_bytes,
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields: HashMap::new(),
            raw_line: line.to_string(),
        })
    }

    /// Parse Apache error log format
    fn parse_apache_error(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let caps = APACHE_ERROR_RE.captures(line)
            .ok_or(ParseError::FormatMismatch)?;

        let time_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let module = caps.get(2).map(|m| m.as_str()).unwrap_or("unknown");
        let level = caps.get(3).map(|m| m.as_str()).unwrap_or("error");
        let client_raw = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let message = caps.get(5).map(|m| m.as_str()).unwrap_or("");

        // Extract client IP (strip port if present)
        let remote_addr = if client_raw.is_empty() {
            "local".to_string()
        } else {
            // "172.17.130.196:46108" -> "172.17.130.196"
            client_raw.rsplit_once(':')
                .map(|(ip, _)| ip.to_string())
                .unwrap_or_else(|| client_raw.to_string())
        };

        // Parse Apache error timestamp: "Tue Jan 18 06:25:04.405297 2022"
        let timestamp = self.parse_apache_error_timestamp(time_str)?;

        let mut extra_fields = HashMap::new();
        extra_fields.insert("module".to_string(), module.to_string());
        extra_fields.insert("level".to_string(), level.to_string());

        let request_line = format!("ERROR {}", message);

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user: None,
            timestamp,
            method: "ERROR".to_string(),
            uri: message.to_string(),
            query_string: None,
            protocol: String::new(),
            status: 0,
            body_bytes: 0,
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields,
            raw_line: line.to_string(),
        })
    }

    /// Parse Suricata EVE JSON format (http and alert events)
    fn parse_suricata_eve(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let json: serde_json::Value = serde_json::from_str(line)
            .map_err(|_| ParseError::InvalidJson)?;

        let obj = json.as_object().ok_or(ParseError::InvalidJson)?;

        let event_type = obj.get("event_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // Only process http and alert events; skip stats, flow, dns, tls, etc.
        match event_type {
            "http" => self.parse_suricata_eve_http(obj, line),
            "alert" => self.parse_suricata_eve_alert(obj, line),
            _ => Err(ParseError::SkippedEvent),
        }
    }

    fn parse_suricata_eve_http(&self, obj: &serde_json::Map<String, serde_json::Value>, raw: &str) -> Result<ParsedLogEntry, ParseError> {
        let src_ip = obj.get("src_ip")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        let timestamp = self.extract_json_timestamp(obj)?;

        let http = obj.get("http").and_then(|v| v.as_object());

        let method = http.and_then(|h| h.get("http_method"))
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_string();

        let url = http.and_then(|h| h.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("/")
            .to_string();

        let status: u16 = http.and_then(|h| h.get("status"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u16)
            .unwrap_or(0);

        let user_agent = http.and_then(|h| h.get("http_user_agent"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let hostname = http.and_then(|h| h.get("hostname"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let length: u64 = http.and_then(|h| h.get("length"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        // Split URL into path and query
        let (uri, query_string) = if let Some(idx) = url.find('?') {
            (url[..idx].to_string(), Some(url[idx+1..].to_string()))
        } else {
            (url.clone(), None)
        };

        let request_line = format!("{} {}", method, url);

        let mut extra_fields = HashMap::new();
        extra_fields.insert("event_type".to_string(), "http".to_string());
        if !hostname.is_empty() {
            extra_fields.insert("hostname".to_string(), hostname.to_string());
        }

        Ok(ParsedLogEntry {
            remote_addr: src_ip,
            remote_user: None,
            timestamp,
            method,
            uri,
            query_string,
            protocol: http.and_then(|h| h.get("protocol"))
                .and_then(|v| v.as_str())
                .unwrap_or("HTTP/1.1")
                .to_string(),
            status,
            body_bytes: length,
            referer: None,
            user_agent,
            request_body: None,
            request_line,
            extra_fields,
            raw_line: raw.to_string(),
        })
    }

    fn parse_suricata_eve_alert(&self, obj: &serde_json::Map<String, serde_json::Value>, raw: &str) -> Result<ParsedLogEntry, ParseError> {
        let src_ip = obj.get("src_ip")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        let timestamp = self.extract_json_timestamp(obj)?;

        let alert = obj.get("alert").and_then(|v| v.as_object());

        let signature = alert.and_then(|a| a.get("signature"))
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown alert")
            .to_string();

        let severity: u16 = alert.and_then(|a| a.get("severity"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u16)
            .unwrap_or(0);

        let category = alert.and_then(|a| a.get("category"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        let sid = alert.and_then(|a| a.get("signature_id"))
            .and_then(|v| v.as_u64())
            .map(|v| v.to_string())
            .unwrap_or_default();

        let request_line = format!("ALERT {}", signature);

        let mut extra_fields = HashMap::new();
        extra_fields.insert("event_type".to_string(), "alert".to_string());
        extra_fields.insert("severity".to_string(), severity.to_string());
        extra_fields.insert("category".to_string(), category);
        if !sid.is_empty() {
            extra_fields.insert("signature_id".to_string(), sid);
        }

        // Also extract HTTP info if present on alert events
        if let Some(http) = obj.get("http").and_then(|v| v.as_object()) {
            if let Some(url) = http.get("url").and_then(|v| v.as_str()) {
                extra_fields.insert("url".to_string(), url.to_string());
            }
            if let Some(ua) = http.get("http_user_agent").and_then(|v| v.as_str()) {
                extra_fields.insert("http_user_agent".to_string(), ua.to_string());
            }
        }

        Ok(ParsedLogEntry {
            remote_addr: src_ip,
            remote_user: None,
            timestamp,
            method: "ALERT".to_string(),
            uri: signature,
            query_string: None,
            protocol: String::new(),
            status: severity,
            body_bytes: 0,
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields,
            raw_line: raw.to_string(),
        })
    }

    /// Parse Suricata fast.log alert format
    fn parse_suricata_fast(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let caps = SURICATA_FAST_RE.captures(line)
            .ok_or(ParseError::FormatMismatch)?;

        let time_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let sid = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let signature = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let classification = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let priority = caps.get(5).map(|m| m.as_str()).unwrap_or("0");
        let proto = caps.get(6).map(|m| m.as_str()).unwrap_or("");
        let src = caps.get(7).map(|m| m.as_str()).unwrap_or("");
        let _dst = caps.get(8).map(|m| m.as_str()).unwrap_or("");

        // Parse timestamp: "01/14/2022-22:51:27.981596"
        let timestamp = self.parse_suricata_fast_timestamp(time_str)?;

        // Strip port from source IP: "172.17.130.37:51380" -> "172.17.130.37"
        let remote_addr = src.rsplit_once(':')
            .map(|(ip, _)| ip.to_string())
            .unwrap_or_else(|| src.to_string());

        let request_line = format!("ALERT {}", signature);

        let mut extra_fields = HashMap::new();
        extra_fields.insert("sid".to_string(), sid.to_string());
        extra_fields.insert("classification".to_string(), classification.to_string());
        extra_fields.insert("priority".to_string(), priority.to_string());
        extra_fields.insert("protocol".to_string(), proto.to_string());

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user: None,
            timestamp,
            method: "ALERT".to_string(),
            uri: signature.to_string(),
            query_string: None,
            protocol: proto.to_string(),
            status: priority.parse().unwrap_or(0),
            body_bytes: 0,
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields,
            raw_line: line.to_string(),
        })
    }

    /// Parse standard syslog format (also handles auth.log)
    fn parse_syslog(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let caps = SYSLOG_RE.captures(line)
            .ok_or(ParseError::FormatMismatch)?;

        let time_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let hostname = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let service = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let pid = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let message = caps.get(5).map(|m| m.as_str()).unwrap_or("");

        // Parse syslog timestamp (no year — assume 2022 based on dataset context)
        let timestamp = self.parse_syslog_timestamp(time_str)?;

        let service_str = if pid.is_empty() {
            service.to_string()
        } else {
            format!("{}[{}]", service, pid)
        };

        let request_line = format!("SYSLOG {}", message);

        let mut extra_fields = HashMap::new();
        extra_fields.insert("hostname".to_string(), hostname.to_string());
        extra_fields.insert("service".to_string(), service_str);

        Ok(ParsedLogEntry {
            remote_addr: hostname.to_string(),
            remote_user: None,
            timestamp,
            method: "SYSLOG".to_string(),
            uri: message.to_string(),
            query_string: None,
            protocol: String::new(),
            status: 0,
            body_bytes: 0,
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields,
            raw_line: line.to_string(),
        })
    }

    /// Parse Linux audit daemon log format
    fn parse_linux_audit(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let caps = LINUX_AUDIT_RE.captures(line)
            .ok_or(ParseError::FormatMismatch)?;

        let audit_type = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let ts_str = caps.get(2).map(|m| m.as_str()).unwrap_or("0.0");
        let _seq = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let message = caps.get(4).map(|m| m.as_str()).unwrap_or("");

        // Parse unix timestamp with fractional seconds
        let timestamp = if let Some(dot_pos) = ts_str.find('.') {
            let secs: i64 = ts_str[..dot_pos].parse().unwrap_or(0);
            let nanos_str = &ts_str[dot_pos+1..];
            let nanos: u32 = nanos_str.parse::<u32>().unwrap_or(0)
                * 10u32.pow(9u32.saturating_sub(nanos_str.len() as u32));
            DateTime::from_timestamp(secs, nanos).unwrap_or_else(Utc::now)
        } else {
            let secs: i64 = ts_str.parse().unwrap_or(0);
            DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
        };

        // Parse key=value pairs from message body
        let mut extra_fields = HashMap::new();
        extra_fields.insert("audit_type".to_string(), audit_type.to_string());

        let mut remote_addr = "local".to_string();

        for cap in AUDIT_KV_RE.captures_iter(message) {
            let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let value = cap.get(2)
                .or_else(|| cap.get(3))
                .or_else(|| cap.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");

            match key {
                "addr" if value != "?" => {
                    remote_addr = value.to_string();
                }
                "acct" | "exe" | "terminal" | "res" | "op" => {
                    extra_fields.insert(key.to_string(), value.to_string());
                }
                _ => {}
            }
        }

        let request_line = format!("{} {}", audit_type, message);

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user: None,
            timestamp,
            method: audit_type.to_string(),
            uri: message.to_string(),
            query_string: None,
            protocol: String::new(),
            status: 0,
            body_bytes: 0,
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields,
            raw_line: line.to_string(),
        })
    }

    /// Parse JSON format log line
    fn parse_json(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let json: serde_json::Value = serde_json::from_str(line)
            .map_err(|_| ParseError::InvalidJson)?;

        let obj = json.as_object().ok_or(ParseError::InvalidJson)?;

        // Try common field names
        let remote_addr = self.extract_json_string(obj, &["remote_addr", "client_ip", "ip", "source_ip"])
            .unwrap_or_else(|| "unknown".to_string());

        let method = self.extract_json_string(obj, &["method", "request_method", "http_method"])
            .unwrap_or_else(|| "GET".to_string());

        let uri = self.extract_json_string(obj, &["uri", "path", "request_uri", "url"])
            .unwrap_or_else(|| "/".to_string());

        let query_string = self.extract_json_string(obj, &["query", "query_string", "args"]);

        let status: u16 = obj.get("status")
            .or_else(|| obj.get("status_code"))
            .or_else(|| obj.get("http_status"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u16)
            .unwrap_or(0);

        let body_bytes: u64 = obj.get("body_bytes_sent")
            .or_else(|| obj.get("bytes"))
            .or_else(|| obj.get("response_size"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let user_agent = self.extract_json_string(obj, &["user_agent", "http_user_agent", "ua"]);
        let referer = self.extract_json_string(obj, &["referer", "http_referer", "referrer"]);
        let request_body = self.extract_json_string(obj, &["body", "request_body", "post_data"]);

        let timestamp = self.extract_json_timestamp(obj)?;

        let request_line = format!("{} {}{}", method, uri,
            query_string.as_ref().map(|q| format!("?{}", q)).unwrap_or_default());

        // Collect extra fields
        let mut extra_fields = HashMap::new();
        for (key, value) in obj {
            if let Some(s) = value.as_str() {
                extra_fields.insert(key.clone(), s.to_string());
            }
        }

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user: self.extract_json_string(obj, &["remote_user", "user"]),
            timestamp,
            method,
            uri,
            query_string,
            protocol: "HTTP/1.1".to_string(),
            status,
            body_bytes,
            referer,
            user_agent,
            request_body,
            request_line,
            extra_fields,
            raw_line: line.to_string(),
        })
    }

    /// Auto-detect format and parse
    fn parse_auto(&self, line: &str) -> Result<ParsedLogEntry, ParseError> {
        let trimmed = line.trim_start();

        // JSON with event_type field -> try Suricata EVE first
        if trimmed.starts_with('{') {
            if trimmed.contains("\"event_type\"") {
                match self.parse_suricata_eve(line) {
                    Ok(entry) => return Ok(entry),
                    Err(ParseError::SkippedEvent) => return Err(ParseError::SkippedEvent),
                    _ => {}
                }
            }
            if let Ok(entry) = self.parse_json(line) {
                return Ok(entry);
            }
        }

        // Lines starting with "type=" -> Linux audit
        if trimmed.starts_with("type=") {
            if let Ok(entry) = self.parse_linux_audit(line) {
                return Ok(entry);
            }
        }

        // Lines starting with "[" + day-of-week -> Apache error
        if trimmed.starts_with('[') {
            // Check for Apache error format: [Day Mon DD HH:MM:SS...
            let after_bracket = &trimmed[1..];
            if after_bracket.starts_with("Mon ") || after_bracket.starts_with("Tue ")
                || after_bracket.starts_with("Wed ") || after_bracket.starts_with("Thu ")
                || after_bracket.starts_with("Fri ") || after_bracket.starts_with("Sat ")
                || after_bracket.starts_with("Sun ") {
                if let Ok(entry) = self.parse_apache_error(line) {
                    return Ok(entry);
                }
            }
        }

        // Lines starting with DD/DD/DDDD- -> Suricata fast
        if trimmed.len() > 10 {
            let bytes = trimmed.as_bytes();
            if bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit() && bytes[2] == b'/'
                && bytes[3].is_ascii_digit() && bytes[4].is_ascii_digit() && bytes[5] == b'/'
                && bytes[10] == b'-' {
                if let Ok(entry) = self.parse_suricata_fast(line) {
                    return Ok(entry);
                }
            }
        }

        // Try nginx/apache combined
        if let Ok(entry) = self.parse_nginx_combined(line) {
            return Ok(entry);
        }

        // Try apache common
        if let Ok(entry) = self.parse_apache_common(line) {
            return Ok(entry);
        }

        // Syslog: lines matching "Mon DD HH:MM:SS" pattern
        if trimmed.len() > 15 {
            let bytes = trimmed.as_bytes();
            if bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_alphabetic()
                && bytes[2].is_ascii_alphabetic() && bytes[3] == b' ' {
                if let Ok(entry) = self.parse_syslog(line) {
                    return Ok(entry);
                }
            }
        }

        Err(ParseError::FormatMismatch)
    }

    /// Parse with custom regex
    fn parse_with_regex(&self, line: &str, regex: &Regex) -> Result<ParsedLogEntry, ParseError> {
        let caps = regex.captures(line).ok_or(ParseError::FormatMismatch)?;

        // Try to extract named groups, fall back to positional
        let remote_addr = caps.name("remote_addr")
            .or_else(|| caps.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();

        let request_line = caps.name("request")
            .or_else(|| caps.get(4))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();

        let (method, uri, query_string, protocol) = self.parse_request_line(&request_line)?;

        Ok(ParsedLogEntry {
            remote_addr,
            remote_user: None,
            timestamp: Utc::now(), // Would need timestamp parsing
            method,
            uri,
            query_string,
            protocol,
            status: caps.name("status").or_else(|| caps.get(5))
                .and_then(|m| m.as_str().parse().ok()).unwrap_or(0),
            body_bytes: caps.name("bytes").or_else(|| caps.get(6))
                .and_then(|m| m.as_str().parse().ok()).unwrap_or(0),
            referer: None,
            user_agent: None,
            request_body: None,
            request_line,
            extra_fields: HashMap::new(),
            raw_line: line.to_string(),
        })
    }

    /// Parse nginx timestamp format: "10/Oct/2023:13:55:36 +0000"
    fn parse_nginx_timestamp(&self, time_str: &str) -> Result<DateTime<Utc>, ParseError> {
        let formats = [
            "%d/%b/%Y:%H:%M:%S %z",
            "%d/%b/%Y:%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S",
        ];

        for fmt in &formats {
            if let Ok(dt) = DateTime::parse_from_str(time_str, fmt) {
                return Ok(dt.with_timezone(&Utc));
            }
            if let Ok(ndt) = NaiveDateTime::parse_from_str(time_str, fmt) {
                return Ok(DateTime::from_naive_utc_and_offset(ndt, Utc));
            }
        }

        // Fall back to current time if parsing fails
        Ok(Utc::now())
    }

    /// Parse Apache error log timestamp: "Tue Jan 18 06:25:04.405297 2022"
    fn parse_apache_error_timestamp(&self, time_str: &str) -> Result<DateTime<Utc>, ParseError> {
        // Try with microseconds: "Tue Jan 18 06:25:04.405297 2022"
        if let Ok(ndt) = NaiveDateTime::parse_from_str(time_str, "%a %b %d %H:%M:%S%.f %Y") {
            return Ok(DateTime::from_naive_utc_and_offset(ndt, Utc));
        }
        // Without microseconds
        if let Ok(ndt) = NaiveDateTime::parse_from_str(time_str, "%a %b %d %H:%M:%S %Y") {
            return Ok(DateTime::from_naive_utc_and_offset(ndt, Utc));
        }
        Ok(Utc::now())
    }

    /// Parse Suricata fast.log timestamp: "01/14/2022-22:51:27.981596"
    fn parse_suricata_fast_timestamp(&self, time_str: &str) -> Result<DateTime<Utc>, ParseError> {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(time_str, "%m/%d/%Y-%H:%M:%S%.f") {
            return Ok(DateTime::from_naive_utc_and_offset(ndt, Utc));
        }
        if let Ok(ndt) = NaiveDateTime::parse_from_str(time_str, "%m/%d/%Y-%H:%M:%S") {
            return Ok(DateTime::from_naive_utc_and_offset(ndt, Utc));
        }
        Ok(Utc::now())
    }

    /// Parse syslog timestamp: "Jan 18 06:31:56" (no year — assume 2022 for dataset)
    fn parse_syslog_timestamp(&self, time_str: &str) -> Result<DateTime<Utc>, ParseError> {
        // Syslog timestamps lack year. Use 2022 as the dataset context year.
        if let Ok(parsed) = NaiveDateTime::parse_from_str(
            &format!("2022 {}", time_str), "2022 %b %d %H:%M:%S"
        ) {
            return Ok(DateTime::from_naive_utc_and_offset(parsed, Utc));
        }
        // Try with padded day: "Jan  5 06:31:56"
        if let Ok(parsed) = NaiveDateTime::parse_from_str(
            &format!("2022 {}", time_str), "2022 %b %e %H:%M:%S"
        ) {
            return Ok(DateTime::from_naive_utc_and_offset(parsed, Utc));
        }
        Ok(Utc::now())
    }

    /// Parse request line: "GET /path?query HTTP/1.1"
    fn parse_request_line(&self, request_line: &str) -> Result<(String, String, Option<String>, String), ParseError> {
        if let Some(caps) = REQUEST_LINE_RE.captures(request_line) {
            let method = caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_else(|| "GET".to_string());
            let uri = caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_else(|| "/".to_string());
            let query_string = caps.get(3).map(|m| m.as_str().to_string()).filter(|s| !s.is_empty());
            let protocol = caps.get(4).map(|m| m.as_str().to_string()).unwrap_or_else(|| "HTTP/1.1".to_string());
            Ok((method, uri, query_string, protocol))
        } else {
            // Fallback for malformed request lines
            Ok(("GET".to_string(), request_line.to_string(), None, "HTTP/1.1".to_string()))
        }
    }

    /// Extract string from JSON with multiple possible field names
    fn extract_json_string(&self, obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
        for key in keys {
            if let Some(value) = obj.get(*key) {
                if let Some(s) = value.as_str() {
                    return Some(s.to_string());
                }
            }
        }
        None
    }

    /// Extract timestamp from JSON
    fn extract_json_timestamp(&self, obj: &serde_json::Map<String, serde_json::Value>) -> Result<DateTime<Utc>, ParseError> {
        let timestamp_keys = ["timestamp", "time", "@timestamp", "datetime", "date"];

        for key in &timestamp_keys {
            if let Some(value) = obj.get(*key) {
                // Try string format
                if let Some(s) = value.as_str() {
                    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
                        return Ok(dt.with_timezone(&Utc));
                    }
                    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%z") {
                        return Ok(dt.with_timezone(&Utc));
                    }
                    // Suricata-style: "2022-01-14T11:41:15.894424+0000"
                    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z") {
                        return Ok(dt.with_timezone(&Utc));
                    }
                }
                // Try unix timestamp
                if let Some(ts) = value.as_i64() {
                    if let Some(dt) = DateTime::from_timestamp(ts, 0) {
                        return Ok(dt);
                    }
                }
                if let Some(ts) = value.as_f64() {
                    if let Some(dt) = DateTime::from_timestamp(ts as i64, ((ts.fract()) * 1_000_000_000.0) as u32) {
                        return Ok(dt);
                    }
                }
            }
        }

        Ok(Utc::now())
    }
}

/// Parse error types
#[derive(Debug)]
pub enum ParseError {
    EmptyLine,
    FormatMismatch,
    InvalidJson,
    InvalidTimestamp,
    /// Intentionally skipped event (e.g., Suricata stats/flow/dns)
    SkippedEvent,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::EmptyLine => write!(f, "Empty line"),
            ParseError::FormatMismatch => write!(f, "Log format mismatch"),
            ParseError::InvalidJson => write!(f, "Invalid JSON"),
            ParseError::InvalidTimestamp => write!(f, "Invalid timestamp"),
            ParseError::SkippedEvent => write!(f, "Skipped event type"),
        }
    }
}

impl std::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nginx_combined() {
        let parser = LogParser::new(LogFormat::NginxCombined);
        let line = r#"192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /api/users?id=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0""#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "192.168.1.1");
        assert_eq!(entry.method, "GET");
        assert_eq!(entry.uri, "/api/users");
        assert_eq!(entry.query_string, Some("id=1".to_string()));
        assert_eq!(entry.status, 200);
    }

    #[test]
    fn test_parse_suspicious_request() {
        let parser = LogParser::new(LogFormat::NginxCombined);
        let line = r#"10.0.0.1 - - [10/Oct/2023:13:55:36 +0000] "GET /search?q=' OR 1=1-- HTTP/1.1" 200 500 "-" "sqlmap/1.0""#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.query_string, Some("q=' OR 1=1--".to_string()));
        assert!(entry.user_agent.as_ref().unwrap().contains("sqlmap"));
    }

    #[test]
    fn test_parse_json() {
        let parser = LogParser::new(LogFormat::Json);
        let line = r#"{"remote_addr": "192.168.1.1", "method": "POST", "uri": "/login", "status": 401, "user_agent": "curl/7.0"}"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "192.168.1.1");
        assert_eq!(entry.method, "POST");
        assert_eq!(entry.uri, "/login");
        assert_eq!(entry.status, 401);
    }

    #[test]
    fn test_auto_detect() {
        let parser = LogParser::new(LogFormat::Auto);

        // Should detect nginx format
        let nginx_line = r#"192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0""#;
        assert!(parser.parse_line(nginx_line).is_ok());

        // Should detect JSON format
        let json_line = r#"{"remote_addr": "192.168.1.1", "method": "GET", "uri": "/"}"#;
        assert!(parser.parse_line(json_line).is_ok());
    }

    #[test]
    fn test_analysis_string() {
        let parser = LogParser::new(LogFormat::NginxCombined);
        let line = r#"192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /api?id=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0""#;

        let entry = parser.parse_line(line).unwrap();
        let analysis_str = entry.to_analysis_string();

        assert!(analysis_str.contains("GET /api"));
        assert!(analysis_str.contains("?id=1"));
        assert!(analysis_str.contains("Mozilla"));
    }

    // ===== New format tests =====

    #[test]
    fn test_parse_apache_error_with_client() {
        let parser = LogParser::new(LogFormat::ApacheError);
        let line = r#"[Wed Jan 19 07:19:11.845498 2022] [proxy_http:error] [pid 29159] [client 172.17.130.196:46108] AH01114: HTTP: failed to make connection to backend: 127.0.0.1"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "172.17.130.196");
        assert_eq!(entry.method, "ERROR");
        assert!(entry.uri.contains("AH01114"));
        assert_eq!(entry.extra_fields.get("module").unwrap(), "proxy_http");
        assert_eq!(entry.extra_fields.get("level").unwrap(), "error");
    }

    #[test]
    fn test_parse_apache_error_without_client() {
        let parser = LogParser::new(LogFormat::ApacheError);
        let line = r#"[Tue Jan 18 06:25:04.405297 2022] [mpm_prefork:notice] [pid 29158] AH00163: Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1 configured -- resuming normal operations"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "local");
        assert_eq!(entry.method, "ERROR");
        assert!(entry.uri.contains("AH00163"));
        assert_eq!(entry.extra_fields.get("module").unwrap(), "mpm_prefork");
        assert_eq!(entry.extra_fields.get("level").unwrap(), "notice");
    }

    #[test]
    fn test_parse_suricata_eve_http() {
        let parser = LogParser::new(LogFormat::SuricataEve);
        let line = r#"{"timestamp":"2022-01-14T11:41:15.894424+0000","event_type":"http","src_ip":"10.35.33.116","src_port":45922,"dest_ip":"172.17.130.37","dest_port":80,"proto":"TCP","tx_id":0,"http":{"hostname":"mail.price.fox.org","url":"/","http_user_agent":"Mozilla/5.0","http_method":"GET","protocol":"HTTP/1.1","status":302,"length":211}}"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "10.35.33.116");
        assert_eq!(entry.method, "GET");
        assert_eq!(entry.uri, "/");
        assert_eq!(entry.status, 302);
        assert!(entry.user_agent.as_ref().unwrap().contains("Mozilla"));
    }

    #[test]
    fn test_parse_suricata_eve_alert() {
        let parser = LogParser::new(LogFormat::SuricataEve);
        let line = r#"{"timestamp":"2022-01-14T22:51:27.981596+0000","event_type":"alert","src_ip":"172.17.130.37","alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY GNU/Linux APT User-Agent","category":"Not Suspicious Traffic","severity":3}}"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "172.17.130.37");
        assert_eq!(entry.method, "ALERT");
        assert!(entry.uri.contains("ET POLICY"));
        assert_eq!(entry.extra_fields.get("severity").unwrap(), "3");
        assert_eq!(entry.extra_fields.get("category").unwrap(), "Not Suspicious Traffic");
    }

    #[test]
    fn test_parse_suricata_eve_skip_stats() {
        let parser = LogParser::new(LogFormat::SuricataEve);
        let line = r#"{"timestamp":"2022-01-14T11:20:40.972249+0000","event_type":"stats","stats":{"uptime":27}}"#;

        match parser.parse_line(line) {
            Err(ParseError::SkippedEvent) => {} // expected
            other => panic!("Expected SkippedEvent, got {:?}", other.map(|e| e.method)),
        }
    }

    #[test]
    fn test_parse_suricata_fast() {
        let parser = LogParser::new(LogFormat::SuricataFast);
        let line = r#"01/14/2022-22:51:27.981596  [**] [1:2013504:6] ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management [**] [Classification: Not Suspicious Traffic] [Priority: 3] {TCP} 172.17.130.37:51380 -> 91.189.95.85:80"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "172.17.130.37");
        assert_eq!(entry.method, "ALERT");
        assert!(entry.uri.contains("ET POLICY"));
        assert_eq!(entry.extra_fields.get("classification").unwrap(), "Not Suspicious Traffic");
        assert_eq!(entry.extra_fields.get("priority").unwrap(), "3");
    }

    #[test]
    fn test_parse_syslog() {
        let parser = LogParser::new(LogFormat::Syslog);
        let line = "Jan 18 06:31:56 webserver systemd[1]: Starting Daily apt upgrade and clean activities...";

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "webserver");
        assert_eq!(entry.method, "SYSLOG");
        assert!(entry.uri.contains("Starting Daily apt"));
        assert_eq!(entry.extra_fields.get("hostname").unwrap(), "webserver");
        assert_eq!(entry.extra_fields.get("service").unwrap(), "systemd[1]");
    }

    #[test]
    fn test_parse_syslog_auth() {
        let parser = LogParser::new(LogFormat::Syslog);
        let line = "Jan 15 00:09:01 webserver CRON[4733]: pam_unix(cron:session): session opened for user root by (uid=0)";

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.remote_addr, "webserver");
        assert_eq!(entry.method, "SYSLOG");
        assert!(entry.uri.contains("pam_unix"));
        assert!(entry.uri.contains("session opened"));
    }

    #[test]
    fn test_parse_linux_audit() {
        let parser = LogParser::new(LogFormat::LinuxAudit);
        let line = r#"type=USER_ACCT msg=audit(1642205341.337:357): pid=4733 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron res=success'"#;

        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.method, "USER_ACCT");
        assert_eq!(entry.remote_addr, "local"); // addr=? should not override
        assert!(entry.uri.contains("PAM:accounting"));
        assert_eq!(entry.extra_fields.get("audit_type").unwrap(), "USER_ACCT");
    }

    #[test]
    fn test_parse_linux_audit_timestamp() {
        let parser = LogParser::new(LogFormat::LinuxAudit);
        let line = r#"type=CRED_ACQ msg=audit(1642205341.337:358): pid=4733 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron res=success'"#;

        let entry = parser.parse_line(line).unwrap();
        // 1642205341 = 2022-01-15 00:09:01 UTC
        assert_eq!(entry.timestamp.format("%Y-%m-%d").to_string(), "2022-01-15");
    }

    #[test]
    fn test_auto_detect_apache_error() {
        let parser = LogParser::new(LogFormat::Auto);
        let line = r#"[Tue Jan 18 06:25:04.405297 2022] [mpm_prefork:notice] [pid 29158] AH00163: Apache configured"#;
        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.method, "ERROR");
    }

    #[test]
    fn test_auto_detect_suricata_fast() {
        let parser = LogParser::new(LogFormat::Auto);
        let line = r#"01/14/2022-22:51:27.981596  [**] [1:2013504:6] ET POLICY GNU/Linux APT [**] [Classification: Not Suspicious Traffic] [Priority: 3] {TCP} 172.17.130.37:51380 -> 91.189.95.85:80"#;
        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.method, "ALERT");
    }

    #[test]
    fn test_auto_detect_syslog() {
        let parser = LogParser::new(LogFormat::Auto);
        let line = "Jan 18 06:31:56 webserver systemd[1]: Starting Daily apt upgrade...";
        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.method, "SYSLOG");
    }

    #[test]
    fn test_auto_detect_linux_audit() {
        let parser = LogParser::new(LogFormat::Auto);
        let line = r#"type=USER_ACCT msg=audit(1642205341.337:357): pid=4733 uid=0"#;
        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.method, "USER_ACCT");
    }

    #[test]
    fn test_auto_detect_suricata_eve_http() {
        let parser = LogParser::new(LogFormat::Auto);
        let line = r#"{"timestamp":"2022-01-14T11:41:15.894424+0000","event_type":"http","src_ip":"10.35.33.116","http":{"url":"/","http_method":"GET","status":200}}"#;
        let entry = parser.parse_line(line).unwrap();
        assert_eq!(entry.method, "GET");
        assert_eq!(entry.remote_addr, "10.35.33.116");
    }

    #[test]
    fn test_auto_detect_suricata_eve_skip_stats() {
        let parser = LogParser::new(LogFormat::Auto);
        let line = r#"{"timestamp":"2022-01-14T11:20:40.972249+0000","event_type":"stats","stats":{"uptime":27}}"#;
        match parser.parse_line(line) {
            Err(ParseError::SkippedEvent) => {} // expected
            other => panic!("Expected SkippedEvent, got {:?}", other.map(|e| e.method)),
        }
    }
}
