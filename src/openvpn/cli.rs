use anyhow::{Context, Result, bail};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionInfo {
    pub path: String,
    pub created: String,
    pub pid: Option<u32>,
    pub owner: String,
    pub config_name: String,
    pub device: String,
    pub status: String,
    pub connected_to: String,
    pub vpn_ip: Option<String>,
}

impl SessionInfo {
    pub fn is_connected(&self) -> bool {
        let s = self.status.to_lowercase();
        s.contains("connected") || s.contains("active") || s.contains("client active")
    }

    pub fn matches_profile(&self, profile_name: &str, profile_path: &std::path::Path) -> bool {
        let clean_s = if let Some(idx) = self.config_name.find('(') {
            self.config_name[..idx].trim()
        } else {
            self.config_name.trim()
        };

        if clean_s.is_empty() {
            return false;
        }

        // 1. Direct path equality
        if clean_s == profile_path.to_string_lossy() {
            return true;
        }

        // 2. Filename equality (e.g. "/path/to/aws-sam.ovpn" -> "aws-sam.ovpn")
        let s_filename = std::path::Path::new(clean_s)
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or(clean_s);

        if s_filename.eq_ignore_ascii_case(profile_name) {
            return true;
        }

        // 3. Stem equality without extension (e.g. "aws-sam" vs "aws-sam.ovpn")
        let stem_s = std::path::Path::new(clean_s)
            .file_stem()
            .and_then(|f| f.to_str())
            .unwrap_or(clean_s);
        let stem_p = std::path::Path::new(profile_name)
            .file_stem()
            .and_then(|f| f.to_str())
            .unwrap_or(profile_name);

        if stem_s.eq_ignore_ascii_case(stem_p) {
            return true;
        }

        // 4. Substring / ends_with check
        if clean_s.ends_with(profile_name) || profile_name.starts_with(clean_s) {
            return true;
        }

        false
    }

    /// Extract the remote host/IP from `connected_to` (e.g. `udp:16.78.87.242:1194` -> `16.78.87.242`).
    pub fn extract_remote_ip(&self) -> Option<String> {
        let raw = self.connected_to.trim();
        if raw.is_empty() {
            return None;
        }

        let rest = raw
            .strip_prefix("udp:")
            .or_else(|| raw.strip_prefix("tcp:"))
            .or_else(|| raw.strip_prefix("udp4:"))
            .or_else(|| raw.strip_prefix("tcp4:"))
            .or_else(|| raw.strip_prefix("udp6:"))
            .or_else(|| raw.strip_prefix("tcp6:"))
            .unwrap_or(raw);

        // Handle bracketed IPv6 like `[2001:db8::1]:1194`
        if let Some(after_open) = rest.strip_prefix('[') {
            if let Some((ip, _)) = after_open.split_once(']') {
                return Some(ip.to_string());
            }
        }

        // Handle `host:port` (only split if there's a single colon, avoiding raw IPv6)
        if rest.matches(':').count() == 1 {
            if let Some((host, _port)) = rest.split_once(':') {
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }

        Some(rest.to_string())
    }

    /// Format remote IP + optional proto/port for display (e.g. `16.78.87.242 (udp:1194)`).
    pub fn format_remote_display(&self) -> Option<String> {
        let raw = self.connected_to.trim();
        if raw.is_empty() {
            return None;
        }

        let (proto, rest) = if let Some(r) = raw.strip_prefix("udp:") {
            (Some("udp"), r)
        } else if let Some(r) = raw.strip_prefix("tcp:") {
            (Some("tcp"), r)
        } else if let Some(r) = raw.strip_prefix("udp4:") {
            (Some("udp"), r)
        } else if let Some(r) = raw.strip_prefix("tcp4:") {
            (Some("tcp"), r)
        } else if let Some(r) = raw.strip_prefix("udp6:") {
            (Some("udp"), r)
        } else if let Some(r) = raw.strip_prefix("tcp6:") {
            (Some("tcp"), r)
        } else {
            (None, raw)
        };

        let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
            if let Some((ip, after_close)) = after_open.split_once(']') {
                (ip, after_close.strip_prefix(':'))
            } else {
                (rest, None)
            }
        } else if rest.matches(':').count() == 1 {
            if let Some((h, p)) = rest.split_once(':') {
                (h, Some(p))
            } else {
                (rest, None)
            }
        } else {
            (rest, None)
        };

        match (proto, port) {
            (Some(pr), Some(pt)) if !pt.is_empty() => Some(format!("{} ({}:{})", host, pr, pt)),
            (Some(pr), _) => Some(format!("{} ({})", host, pr)),
            (None, Some(pt)) if !pt.is_empty() => Some(format!("{}:{}", host, pt)),
            (None, _) => Some(host.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthRequest {
    pub session_path: String,
    pub auth_req_id: String,
    pub auth_status: String,
    pub auth_url: Option<String>,
}

pub fn parse_sessions_list(output: &str) -> Vec<SessionInfo> {
    let mut sessions = Vec::new();
    let mut current_session: Option<SessionInfo> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("---") {
            if let Some(session) = current_session.take() {
                if !session.path.is_empty() || !session.config_name.is_empty() {
                    sessions.push(session);
                }
            }
            current_session = Some(SessionInfo::default());
            continue;
        }

        if let Some(ref mut session) = current_session {
            // Handle multi-column lines from openvpn3 output:
            // e.g. "Created: 2026-09-20 22:49:46                       PID: 1507962"
            if trimmed.contains("PID:") && trimmed.contains("Created:") {
                if let Some((c_part, pid_part)) = trimmed.split_once("PID:") {
                    let created_val = if let Some((_, v)) = c_part.split_once(':') {
                        v.trim()
                    } else {
                        c_part.trim()
                    };
                    session.created = created_val.to_string();
                    session.pid = pid_part.trim().parse::<u32>().ok();
                }
                continue;
            }

            // e.g. "Owner: dizba                                  Device: tun0"
            if trimmed.contains("Device:") && trimmed.contains("Owner:") {
                if let Some((o_part, dev_part)) = trimmed.split_once("Device:") {
                    let owner_val = if let Some((_, v)) = o_part.split_once(':') {
                        v.trim()
                    } else {
                        o_part.trim()
                    };
                    session.owner = owner_val.to_string();
                    session.device = dev_part.trim().to_string();
                }
                continue;
            }

            // Standard single key:value lines
            if let Some((key, val)) = trimmed.split_once(':') {
                let key = key.trim().to_lowercase();
                let mut val = val.trim().to_string();
                match key.as_str() {
                    "path" => session.path = val,
                    "created" => session.created = val,
                    "pid" => session.pid = val.parse::<u32>().ok(),
                    "owner" => session.owner = val,
                    "config name" => {
                        // Strip trailing parenthetical info like " (Config not available)"
                        if let Some(idx) = val.find('(') {
                            val = val[..idx].trim().to_string();
                        }
                        session.config_name = val;
                    }
                    "device" => session.device = val,
                    "status" => session.status = val,
                    "connected to" => session.connected_to = val,
                    _ => {}
                }
            }
        }
    }

    if let Some(session) = current_session {
        if !session.path.is_empty() || !session.config_name.is_empty() {
            sessions.push(session);
        }
    }

    sessions
}

pub fn parse_session_auth(output: &str) -> Vec<AuthRequest> {
    let mut requests = Vec::new();
    let mut current_req: Option<AuthRequest> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("---") {
            if let Some(req) = current_req.take() {
                if !req.auth_req_id.is_empty() || !req.session_path.is_empty() {
                    requests.push(req);
                }
            }
            current_req = Some(AuthRequest::default());
            continue;
        }

        if let Some(ref mut req) = current_req {
            if let Some((key, val)) = trimmed.split_once(':') {
                let key = key.trim().to_lowercase();
                let val = val.trim().to_string();
                match key.as_str() {
                    "path" | "session path" => req.session_path = val,
                    "auth request" => req.auth_req_id = val,
                    "auth status" => req.auth_status = val,
                    "auth url" => req.auth_url = Some(val),
                    _ => {}
                }
            }
        }
    }

    if let Some(req) = current_req {
        if !req.auth_req_id.is_empty() || !req.session_path.is_empty() {
            requests.push(req);
        }
    }

    requests
}

/// Parse IP address (preferring IPv4, falling back to non-link-local IPv6)
/// from `ip -o addr show dev <device>` output.
pub fn parse_ip_addr_output(output: &str) -> Option<String> {
    let mut ipv6_fallback: Option<String> = None;

    for line in output.lines() {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "inet" {
                if let Some(addr) = tokens.next() {
                    let ip = addr.split('/').next().unwrap_or(addr).trim();
                    if !ip.is_empty() {
                        return Some(ip.to_string());
                    }
                }
            } else if tok == "inet6" && ipv6_fallback.is_none() {
                if let Some(addr) = tokens.next() {
                    let ip = addr.split('/').next().unwrap_or(addr).trim();
                    if !ip.is_empty() && !ip.to_lowercase().starts_with("fe80:") {
                        ipv6_fallback = Some(ip.to_string());
                    }
                }
            }
        }
    }

    ipv6_fallback
}

/// Query the assigned VPN IP address for a given network interface (e.g. `tun0`).
pub async fn get_interface_ip(device: &str) -> Option<String> {
    let dev = device.trim();
    if dev.is_empty() || dev == "tun" {
        return None;
    }

    let output = Command::new("ip")
        .args(["-o", "addr", "show", "dev", dev])
        .output()
        .await
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ip_addr_output(&stdout)
}

/// Returns true if a Linux network interface name looks like a VPN tunnel interface
/// (e.g. `tun0`, `tap0`, `ovpn0`, `ovpn-dco0`).
pub fn is_vpn_interface_name(name: &str) -> bool {
    let n = name.trim();
    if n.is_empty() || n == "tun" || n == "tap" {
        return false;
    }
    n.starts_with("tun") || n.starts_with("tap") || n.starts_with("ovpn")
}

/// List active VPN network interfaces from `/sys/class/net`.
pub fn list_vpn_interfaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if is_vpn_interface_name(name) {
                    ifaces.push(name.to_string());
                }
            }
        }
    }
    ifaces.sort();
    ifaces
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvpnRemote {
    pub host: String,
    pub port: Option<u16>,
    pub proto: Option<String>,
}

fn normalize_proto(raw: &str) -> Option<String> {
    let lower = raw.trim().to_lowercase();
    if lower.starts_with("udp") {
        Some("udp".to_string())
    } else if lower.starts_with("tcp") {
        Some("tcp".to_string())
    } else {
        None
    }
}

/// Parse `remote <host> [port] [proto]` directives from an OpenVPN config file.
pub fn parse_ovpn_remotes(content: &str) -> Vec<OvpnRemote> {
    let mut default_proto: Option<String> = None;
    let mut default_port: Option<u16> = None;
    let mut raw_remotes: Vec<(String, Option<u16>, Option<String>)> = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0].to_lowercase().as_str() {
            "proto" if parts.len() >= 2 => {
                default_proto = normalize_proto(parts[1]);
            }
            "port" if parts.len() >= 2 => {
                if let Ok(p) = parts[1].parse::<u16>() {
                    default_port = Some(p);
                }
            }
            "remote" if parts.len() >= 2 => {
                let host = parts[1].to_string();
                let port = parts.get(2).and_then(|s| s.parse::<u16>().ok());
                let proto = parts.get(3).and_then(|s| normalize_proto(s));
                raw_remotes.push((host, port, proto));
            }
            _ => {}
        }
    }

    let mut remotes = Vec::new();
    for (host, port, proto) in raw_remotes {
        let entry = OvpnRemote {
            host,
            port: port.or(default_port),
            proto: proto.or_else(|| default_proto.clone()),
        };
        if !remotes.contains(&entry) {
            remotes.push(entry);
        }
    }
    remotes
}

/// Extract `/32` bypass host route IPs added by OpenVPN via the physical default gateway
/// from `ip route show` output (e.g. `16.78.87.242 via 192.168.1.1 dev wlan0`).
pub fn parse_bypass_route_ips(route_output: &str) -> Vec<String> {
    let mut default_gw: Option<String> = None;
    let mut default_dev: Option<String> = None;

    for line in route_output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() == Some(&"default") {
            let mut gw = None;
            let mut dev = None;
            let mut i = 1;
            while i + 1 < parts.len() {
                match parts[i] {
                    "via" => {
                        gw = Some(parts[i + 1].to_string());
                        i += 2;
                    }
                    "dev" => {
                        dev = Some(parts[i + 1].to_string());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if let (Some(g), Some(d)) = (gw, dev) {
                if !is_vpn_interface_name(&d) {
                    default_gw = Some(g);
                    default_dev = Some(d);
                    break;
                }
            }
        }
    }

    let (Some(def_gw), Some(def_dev)) = (default_gw, default_dev) else {
        return Vec::new();
    };

    let mut ips = Vec::new();
    for line in route_output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(dest) = parts.first() else {
            continue;
        };
        if dest.contains('/') || dest.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }

        let mut gw = None;
        let mut dev = None;
        let mut i = 1;
        while i + 1 < parts.len() {
            match parts[i] {
                "via" => {
                    gw = Some(parts[i + 1]);
                    i += 2;
                }
                "dev" => {
                    dev = Some(parts[i + 1]);
                    i += 2;
                }
                _ => i += 1,
            }
        }

        if gw == Some(def_gw.as_str()) && dev == Some(def_dev.as_str()) {
            let ip = (*dest).to_string();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }

    ips
}

/// Parse established sockets `(proto, remote_ip, remote_port)` from `ss -tunH state established`.
pub fn parse_ss_established(ss_output: &str) -> Vec<(String, String, u16)> {
    let mut results = Vec::new();

    for line in ss_output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let Some(proto) = normalize_proto(parts[0]) else {
            continue;
        };

        // `ss -tunH state established` has 5 columns: proto recv-q send-q local peer
        // `ss -tunH` (without state filter) has 6 columns: proto state recv-q send-q local peer
        let peer_col = if parts[1].eq_ignore_ascii_case("ESTAB") {
            parts.get(5)
        } else {
            parts.get(4)
        };

        let Some(peer) = peer_col else {
            continue;
        };

        if let Some((ip_part, port_str)) = peer.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                let ip = ip_part
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split('%')
                    .next()
                    .unwrap_or(ip_part)
                    .to_string();
                if !ip.is_empty() {
                    results.push((proto, ip, port));
                }
            }
        }
    }

    results
}

fn format_endpoint(proto: Option<&str>, host: &str, port: Option<u16>) -> String {
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };

    match (proto, port) {
        (Some(pr), Some(pt)) => format!("{}:{}:{}", pr, host_fmt, pt),
        (Some(pr), None) => format!("{}:{}", pr, host_fmt),
        (None, Some(pt)) => format!("{}:{}", host_fmt, pt),
        (None, None) => host_fmt,
    }
}

/// Resolve the active remote VPN server endpoint (e.g. `udp:16.78.87.242:1194`) when
/// `openvpn3 sessions-list` omits `Connected to:`.
pub async fn resolve_remote_endpoint(config_path: &str) -> Option<String> {
    let remotes = if !config_path.is_empty() {
        std::fs::read_to_string(config_path)
            .ok()
            .map(|c| parse_ovpn_remotes(&c))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let bypass_ips = match Command::new("ip").args(["route", "show"]).output().await {
        Ok(out) if out.status.success() => {
            parse_bypass_route_ips(&String::from_utf8_lossy(&out.stdout))
        }
        _ => Vec::new(),
    };

    let established = match Command::new("ss")
        .args(["-tunH", "state", "established"])
        .output()
        .await
    {
        Ok(out) if out.status.success() => {
            parse_ss_established(&String::from_utf8_lossy(&out.stdout))
        }
        _ => Vec::new(),
    };

    // 1. Exact match: established socket matching a remote IP + port from `.ovpn`
    for r in &remotes {
        if let Some((proto, ip, port)) = established.iter().find(|(p, ip, pt)| {
            ip == &r.host
                && r.port.is_none_or(|rp| rp == *pt)
                && r.proto.as_deref().is_none_or(|rpr| rpr == p)
        }) {
            return Some(format_endpoint(Some(proto), ip, Some(*port)));
        }
    }

    // 2. Established socket matching a `/32` bypass host route + port from `.ovpn`
    //    (covers `.ovpn` configs that specify a DNS hostname instead of a literal IP)
    if !bypass_ips.is_empty() && !remotes.is_empty() {
        for bip in &bypass_ips {
            if let Some((proto, ip, port)) = established.iter().find(|(p, ip, pt)| {
                ip == bip
                    && remotes.iter().any(|r| {
                        r.port.is_none_or(|rp| rp == *pt)
                            && r.proto.as_deref().is_none_or(|rpr| rpr == p)
                    })
            }) {
                return Some(format_endpoint(Some(proto), ip, Some(*port)));
            }
        }
    }

    // 3. Remote IP from `.ovpn` present in `/32` bypass routes
    for r in &remotes {
        if bypass_ips.iter().any(|bip| bip == &r.host) {
            return Some(format_endpoint(r.proto.as_deref(), &r.host, r.port));
        }
    }

    // 4. Any `/32` bypass host route matched with an established socket or config port/proto
    if let Some(bip) = bypass_ips.first() {
        if let Some((proto, ip, port)) = established.iter().find(|(_, ip, _)| ip == bip) {
            return Some(format_endpoint(Some(proto), ip, Some(*port)));
        }
        let first_remote = remotes.first();
        return Some(format_endpoint(
            first_remote.and_then(|r| r.proto.as_deref()),
            bip,
            first_remote.and_then(|r| r.port),
        ));
    }

    // 5. Fallback to first remote entry declared in `.ovpn`
    remotes
        .first()
        .map(|r| format_endpoint(r.proto.as_deref(), &r.host, r.port))
}

/// Populate missing `device` names (when `openvpn3 sessions-list` leaves `Device:` blank),
/// resolve `vpn_ip`, and resolve `connected_to` remote endpoint for all sessions.
pub async fn enrich_sessions_network_info(sessions: &mut [SessionInfo]) {
    let mut claimed: std::collections::HashSet<String> = sessions
        .iter()
        .filter(|s| !s.device.is_empty() && s.device != "tun")
        .map(|s| s.device.clone())
        .collect();

    let available_ifaces = list_vpn_interfaces();

    for session in sessions.iter_mut() {
        if session.device.is_empty() || session.device == "tun" {
            if session.is_connected() {
                // Prefer an unclaimed VPN interface that already has an IP address
                let mut fallback_iface: Option<String> = None;
                let mut matched: Option<(String, Option<String>)> = None;

                for iface in &available_ifaces {
                    if claimed.contains(iface) {
                        continue;
                    }
                    if let Some(ip) = get_interface_ip(iface).await {
                        matched = Some((iface.clone(), Some(ip)));
                        break;
                    }
                    if fallback_iface.is_none() {
                        fallback_iface = Some(iface.clone());
                    }
                }

                if let Some((iface, ip)) = matched {
                    claimed.insert(iface.clone());
                    session.device = iface;
                    session.vpn_ip = ip;
                } else if let Some(iface) = fallback_iface {
                    claimed.insert(iface.clone());
                    session.device = iface;
                }
            }
        } else if session.vpn_ip.is_none() {
            session.vpn_ip = get_interface_ip(&session.device).await;
        }

        if session.connected_to.is_empty() && session.is_connected() {
            if let Some(endpoint) = resolve_remote_endpoint(&session.config_name).await {
                session.connected_to = endpoint;
            }
        }
    }
}

/// Query active sessions using `openvpn3 sessions-list`
pub async fn list_sessions() -> Result<Vec<SessionInfo>> {
    let output = Command::new("openvpn3")
        .arg("sessions-list")
        .output()
        .await
        .context("Failed to execute `openvpn3 sessions-list`")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut sessions = parse_sessions_list(&stdout);
    enrich_sessions_network_info(&mut sessions).await;
    Ok(sessions)
}

/// Query pending 2FA / interactive authentication requests using `openvpn3 session-auth`
pub async fn check_pending_auth() -> Result<Vec<AuthRequest>> {
    let output = Command::new("openvpn3")
        .arg("session-auth")
        .output()
        .await
        .context("Failed to execute `openvpn3 session-auth`")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_session_auth(&stdout))
}

pub fn parse_session_stats_json(output: &str) -> Option<(u64, u64)> {
    let val: serde_json::Value = serde_json::from_str(output).ok()?;
    let mut rx = None;
    let mut tx = None;

    fn search_val(v: &serde_json::Value, rx: &mut Option<u64>, tx: &mut Option<u64>) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    let k_upper = k.to_uppercase();
                    if k_upper == "TUN_BYTES_IN"
                        || k_upper == "BYTES_IN"
                        || k_upper == "BYTESIN"
                        || k_upper == "IN_BYTES"
                    {
                        if let Some(n) = val.as_u64() {
                            *rx = Some(n);
                        }
                    } else if k_upper == "TUN_BYTES_OUT"
                        || k_upper == "BYTES_OUT"
                        || k_upper == "BYTESOUT"
                        || k_upper == "OUT_BYTES"
                    {
                        if let Some(n) = val.as_u64() {
                            *tx = Some(n);
                        }
                    }
                    search_val(val, rx, tx);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    search_val(item, rx, tx);
                }
            }
            _ => {}
        }
    }

    search_val(&val, &mut rx, &mut tx);

    match (rx, tx) {
        (Some(r), Some(t)) => Some((r, t)),
        (Some(r), None) => Some((r, 0)),
        (None, Some(t)) => Some((0, t)),
        (None, None) => None,
    }
}

pub fn parse_session_stats_text(output: &str) -> Option<(u64, u64)> {
    let mut rx = None;
    let mut tx = None;

    for line in output.lines() {
        let trimmed = line.trim();
        // Support both dots format (BYTES_IN........123) and colon format (BYTES_IN: 123)
        let (key_raw, val_raw) = if let Some(idx) = trimmed.find("...") {
            (&trimmed[..idx], &trimmed[idx + 3..])
        } else if let Some((k, v)) = trimmed.split_once(':') {
            (k, v)
        } else {
            continue;
        };

        let key = key_raw.trim().trim_matches('.').to_uppercase();
        let val_clean = val_raw
            .trim()
            .trim_matches('.')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .replace(',', "");
        if let Ok(num) = val_clean.parse::<u64>() {
            if key == "TUN_BYTES_IN" || key == "BYTES_IN" || key.contains("BYTES IN") {
                rx = Some(num);
            } else if key == "TUN_BYTES_OUT" || key == "BYTES_OUT" || key.contains("BYTES OUT") {
                tx = Some(num);
            }
        }
    }

    match (rx, tx) {
        (Some(r), Some(t)) => Some((r, t)),
        (Some(r), None) => Some((r, 0)),
        (None, Some(t)) => Some((0, t)),
        (None, None) => None,
    }
}

/// Query session stats via `openvpn3 session-stats --path <path> --json`
pub async fn query_session_stats(session_path: &str) -> Option<(u64, u64)> {
    if session_path.is_empty() {
        return None;
    }

    // 1. Try with --json
    if let Ok(output) = Command::new("openvpn3")
        .arg("session-stats")
        .arg("--path")
        .arg(session_path)
        .arg("--json")
        .output()
        .await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(stats) = parse_session_stats_json(&stdout) {
                return Some(stats);
            }
        }
    }

    // 2. Try without --json (plain text)
    if let Ok(output) = Command::new("openvpn3")
        .arg("session-stats")
        .arg("--path")
        .arg(session_path)
        .output()
        .await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(stats) = parse_session_stats_text(&stdout) {
                return Some(stats);
            }
        }
    }

    None
}

/// Provide response / Authenticator code for a pending auth request
pub async fn provide_auth_response(auth_req_id: &str, response: &str) -> Result<String> {
    let mut cmd = Command::new("openvpn3");
    cmd.arg("session-auth").arg("--auth-req").arg(auth_req_id);

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "Failed to spawn openvpn3 session-auth for req {}",
            auth_req_id
        )
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        let response_data = format!("{}\n", response);
        let _ = stdin.write_all(response_data.as_bytes()).await;
        let _ = stdin.flush().await;
    }

    let output = child
        .wait_with_output()
        .await
        .context("Failed waiting for openvpn3 session-auth")?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        let err_msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else if !stdout.trim().is_empty() {
            stdout.trim()
        } else {
            "Failed to provide auth response"
        };
        bail!("{}", err_msg);
    }

    let combined = format!("{}\n{}", stdout, stderr).trim().to_string();
    Ok(combined)
}

/// Start an OpenVPN 3 session in background with optional credentials and OTP piped to stdin.
pub async fn start_session(
    config_path: &str,
    username: Option<&str>,
    password: Option<&str>,
    otp_code: Option<&str>,
) -> Result<String> {
    let mut cmd = Command::new("openvpn3");
    cmd.arg("session-start")
        .arg("--config")
        .arg(config_path)
        .arg("--background");

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn openvpn3 session-start for {}", config_path))?;

    if let (Some(u), Some(p)) = (username, password) {
        if let Some(mut stdin) = child.stdin.take() {
            let cred_data = if let Some(otp) = otp_code {
                if !otp.trim().is_empty() {
                    // Pipe username, password, and otp line by line
                    format!("{}\n{}\n{}\n", u, p, otp.trim())
                } else {
                    format!("{}\n{}\n", u, p)
                }
            } else {
                format!("{}\n{}\n", u, p)
            };

            let _ = stdin.write_all(cred_data.as_bytes()).await;
            let _ = stdin.flush().await;
        }
    }

    let output = child
        .wait_with_output()
        .await
        .context("Failed waiting for openvpn3 session-start")?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        let err_msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else if !stdout.trim().is_empty() {
            stdout.trim()
        } else {
            "Unknown error"
        };
        bail!("Failed to start session: {}", err_msg);
    }

    let combined = format!("{}\n{}", stdout, stderr).trim().to_string();
    Ok(combined)
}

/// Disconnect a running session via path or config name
pub async fn disconnect_session(session_path: &str) -> Result<String> {
    let output = Command::new("openvpn3")
        .arg("session-manage")
        .arg("--path")
        .arg(session_path)
        .arg("--disconnect")
        .output()
        .await
        .context("Failed to execute `openvpn3 session-manage --disconnect`")?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        let err_msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        bail!("Failed to disconnect session: {}", err_msg);
    }

    Ok(stdout.trim().to_string())
}

/// Verify that a specific binary is available in PATH and can be invoked.
pub fn check_binary_exists(bin_name: &str) -> Result<String> {
    match std::process::Command::new(bin_name).arg("version").output() {
        Ok(output) => {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let first_line = stdout.lines().next().unwrap_or(bin_name).trim();
                Ok(first_line.to_string())
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                bail!(
                    "'{}' binary found but exited with error: {}",
                    bin_name,
                    stderr.trim()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "'{}' CLI binary was not found in your PATH.\n\n\
                 ovpn3-tui requires the official OpenVPN 3 Linux client ('{}') to operate.\n\
                 Please ensure OpenVPN 3 Linux is installed and available in your PATH.\n\
                 See: https://community.openvpn.net/openvpn/wiki/OpenVPN3Linux",
                bin_name,
                bin_name
            );
        }
        Err(err) => {
            bail!("Failed to execute '{}': {}", bin_name, err);
        }
    }
}

/// Check if the `openvpn3` binary is installed and executable.
pub fn check_openvpn3_binary() -> Result<String> {
    check_binary_exists("openvpn3")
}

/// Check if the standard `openvpn` binary is installed and executable.
pub fn check_openvpn2_binary() -> Result<String> {
    check_binary_exists("openvpn")
}

/// Verify that at least one of `openvpn3` or `openvpn` binary is available.
pub fn check_installed_binaries() -> Result<(bool, bool)> {
    let v3_ok = check_openvpn3_binary().is_ok();
    let v2_ok = check_openvpn2_binary().is_ok();

    if !v3_ok && !v2_ok {
        bail!(
            "Neither 'openvpn3' nor 'openvpn' CLI binary was found in your PATH.\n\n\
             ovpn3-tui requires either OpenVPN 3 Linux ('openvpn3') or standard OpenVPN ('openvpn') to operate.\n\
             Please install OpenVPN and ensure it is available in your PATH."
        );
    }

    Ok((v3_ok, v2_ok))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sessions_list_empty() {
        let sample = "No sessions available\n";
        let sessions = parse_sessions_list(sample);
        assert!(sessions.is_empty());
    }

    #[test]
    fn test_parse_sessions_list_single() {
        let sample = r#"
-----------------------------------------------------------------------------
        Path: /net/openvpn/v3/sessions/c25771ccs40ces4d1bs814fs94e6be0c5798
     Created: 2026-09-20 22:49:46                       PID: 1507962
       Owner: dizba                                  Device: tun0
 Config name: /home/dizba/.config/ovpn3-tui/configs/aws-sam.ovpn  (Config not available)
Connected to: udp:43.218.199.109:1194
      Status: Connection, Client connected
-----------------------------------------------------------------------------
"#;
        let sessions = parse_sessions_list(sample);
        assert_eq!(sessions.len(), 1);
        let s = &sessions[0];
        assert_eq!(
            s.path,
            "/net/openvpn/v3/sessions/c25771ccs40ces4d1bs814fs94e6be0c5798"
        );
        assert_eq!(s.created, "2026-09-20 22:49:46");
        assert_eq!(s.pid, Some(1507962));
        assert_eq!(s.owner, "dizba");
        assert_eq!(s.device, "tun0");
        assert_eq!(
            s.config_name,
            "/home/dizba/.config/ovpn3-tui/configs/aws-sam.ovpn"
        );
        assert_eq!(s.connected_to, "udp:43.218.199.109:1194");
        assert_eq!(s.status, "Connection, Client connected");
        assert!(s.is_connected());
        assert!(s.matches_profile(
            "aws-sam.ovpn",
            std::path::Path::new("/home/dizba/.config/ovpn3-tui/configs/aws-sam.ovpn")
        ));
    }

    #[test]
    fn test_parse_sessions_list_multiple() {
        let sample = r#"
-----------------------------------------------------------------------------
Path: /net/openvpn/v3/sessions/1111
Config name: vpn1.ovpn
Device: tun0
Status: Connection, client active
-----------------------------------------------------------------------------
Path: /net/openvpn/v3/sessions/2222
Config name: vpn2.ovpn
Device: tun1
Status: Client connected
-----------------------------------------------------------------------------
"#;
        let sessions = parse_sessions_list(sample);
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].config_name, "vpn1.ovpn");
        assert_eq!(sessions[0].device, "tun0");
        assert_eq!(sessions[1].config_name, "vpn2.ovpn");
        assert_eq!(sessions[1].device, "tun1");
    }

    #[test]
    fn test_parse_session_auth() {
        let sample = r#"
-----------------------------------------------------------------------------
Session path: /net/openvpn/v3/sessions/0b5a34f5s5fa8s4801sbfd3sbe91cbe04085
Auth Request: 42
Auth status: Challenge/response authentication
Auth URL: https://auth.vpn.company.com/sso
-----------------------------------------------------------------------------
"#;
        let requests = parse_session_auth(sample);
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert_eq!(
            req.session_path,
            "/net/openvpn/v3/sessions/0b5a34f5s5fa8s4801sbfd3sbe91cbe04085"
        );
        assert_eq!(req.auth_req_id, "42");
        assert_eq!(req.auth_status, "Challenge/response authentication");
        assert_eq!(
            req.auth_url,
            Some("https://auth.vpn.company.com/sso".into())
        );
    }

    #[test]
    fn test_parse_session_stats_json() {
        let json_sample = r#"{
            "statistics": {
                "TUN_BYTES_IN": 1048576,
                "TUN_BYTES_OUT": 524288
            }
        }"#;
        let (rx, tx) = parse_session_stats_json(json_sample).unwrap();
        assert_eq!(rx, 1048576);
        assert_eq!(tx, 524288);

        let json_flat = r#"{
            "BYTES_IN": 2048,
            "BYTES_OUT": 1024
        }"#;
        let (rx2, tx2) = parse_session_stats_json(json_flat).unwrap();
        assert_eq!(rx2, 2048);
        assert_eq!(tx2, 1024);
    }

    #[test]
    fn test_parse_session_stats_text() {
        let text_dots = r#"
Connection statistics:
     BYTES_IN...................71949
     BYTES_OUT..................73261
     PACKETS_IN...................302
     PACKETS_OUT..................565
     TUN_BYTES_IN...............54775
     TUN_BYTES_OUT..............59339
"#;
        let (rx, tx) = parse_session_stats_text(text_dots).unwrap();
        assert_eq!(rx, 54775);
        assert_eq!(tx, 59339);

        let text_colon = r#"
Connection statistics:
TUN_BYTES_IN: 3000
TUN_BYTES_OUT: 1500
TUN_PACKETS_IN: 20
"#;
        let (rx2, tx2) = parse_session_stats_text(text_colon).unwrap();
        assert_eq!(rx2, 3000);
        assert_eq!(tx2, 1500);
    }

    #[test]
    fn test_check_binary_exists_missing() {
        let res = check_binary_exists("nonexistent_binary_xyz_123");
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("was not found in your PATH"));
    }

    #[test]
    fn test_parse_session_auth_with_path_key() {
        let sample = r#"
-----------------------------------------------------------------------------
        Path: /net/openvpn/v3/sessions/6320821fs478as4497s934fsc4c9ec82f104
Auth Request: 3408492
     Created: 2026-12-25 10:34:17
 Config name: /home/dizba/.config/ovpn3-tui/configs/aws-dxtr-jkt.ovpn
 Auth status: Dynamic challenge
-----------------------------------------------------------------------------
"#;
        let requests = parse_session_auth(sample);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].session_path,
            "/net/openvpn/v3/sessions/6320821fs478as4497s934fsc4c9ec82f104"
        );
        assert_eq!(requests[0].auth_req_id, "3408492");
        assert_eq!(requests[0].auth_status, "Dynamic challenge");
    }

    #[test]
    fn test_parse_ip_addr_output() {
        let tun_ipv4 = "7: tun0    inet 10.8.0.6/24 scope global tun0\\       valid_lft forever preferred_lft forever\n";
        assert_eq!(parse_ip_addr_output(tun_ipv4), Some("10.8.0.6".to_string()));

        let tun_peer = "7: tun0    inet 10.8.0.6 peer 10.8.0.5/32 scope global tun0\\       valid_lft forever preferred_lft forever\n";
        assert_eq!(parse_ip_addr_output(tun_peer), Some("10.8.0.6".to_string()));

        let dual_stack = "4: wlan0    inet 192.168.1.33/24 brd 192.168.1.255 scope global wlan0\n4: wlan0    inet6 2400:9800::1/64 scope global\n";
        assert_eq!(
            parse_ip_addr_output(dual_stack),
            Some("192.168.1.33".to_string())
        );

        let ipv6_only =
            "4: tun0    inet6 fe80::1/64 scope link\n4: tun0    inet6 fd00::42/64 scope global\n";
        assert_eq!(
            parse_ip_addr_output(ipv6_only),
            Some("fd00::42".to_string())
        );

        let link_local_only = "4: tun0    inet6 fe80::1/64 scope link\n";
        assert_eq!(parse_ip_addr_output(link_local_only), None);
        assert_eq!(parse_ip_addr_output(""), None);
    }

    #[test]
    fn test_is_vpn_interface_name() {
        assert!(is_vpn_interface_name("tun0"));
        assert!(is_vpn_interface_name("tap1"));
        assert!(is_vpn_interface_name("ovpn0"));
        assert!(is_vpn_interface_name("ovpn-dco0"));
        assert!(!is_vpn_interface_name(""));
        assert!(!is_vpn_interface_name("tun"));
        assert!(!is_vpn_interface_name("tap"));
        assert!(!is_vpn_interface_name("wlan0"));
        assert!(!is_vpn_interface_name("lo"));
        assert!(!is_vpn_interface_name("enp1s0"));
    }

    #[test]
    fn test_parse_ovpn_remotes() {
        let cfg = r#"
client
dev tun
proto udp
remote 16.78.87.242 1194 udp
remote 16.78.87.242 1194 udp
remote 16.78.87.242 443 tcp
# remote 1.2.3.4 9999 udp
"#;
        let remotes = parse_ovpn_remotes(cfg);
        assert_eq!(remotes.len(), 2);
        assert_eq!(
            remotes[0],
            OvpnRemote {
                host: "16.78.87.242".into(),
                port: Some(1194),
                proto: Some("udp".into()),
            }
        );
        assert_eq!(
            remotes[1],
            OvpnRemote {
                host: "16.78.87.242".into(),
                port: Some(443),
                proto: Some("tcp".into()),
            }
        );
    }

    #[test]
    fn test_parse_bypass_route_ips() {
        let routes = r#"
default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.33 metric 600
10.24.0.0/16 via 172.27.232.1 dev tun0
16.78.87.242 via 192.168.1.1 dev wlan0
172.18.21.43 via 172.27.232.1 dev tun0
192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.33 metric 600
"#;
        let ips = parse_bypass_route_ips(routes);
        assert_eq!(ips, vec!["16.78.87.242"]);
    }

    #[test]
    fn test_parse_ss_established() {
        let ss_out = r#"
udp 0      0   192.168.1.33:59286  16.78.87.242:1194
tcp 0      0   192.168.1.33:40708  23.215.35.10:443
udp ESTAB  0 0 192.168.1.33:50000  43.218.199.109:1194
"#;
        let parsed = parse_ss_established(ss_out);
        assert_eq!(
            parsed,
            vec![
                ("udp".to_string(), "16.78.87.242".to_string(), 1194),
                ("tcp".to_string(), "23.215.35.10".to_string(), 443),
                ("udp".to_string(), "43.218.199.109".to_string(), 1194),
            ]
        );
    }

    #[test]
    fn test_session_remote_ip_formatting() {
        let s1 = SessionInfo {
            connected_to: "udp:16.78.87.242:1194".into(),
            ..Default::default()
        };
        assert_eq!(s1.extract_remote_ip(), Some("16.78.87.242".into()));
        assert_eq!(
            s1.format_remote_display(),
            Some("16.78.87.242 (udp:1194)".into())
        );

        let s2 = SessionInfo {
            connected_to: "203.0.113.10:1194".into(),
            ..Default::default()
        };
        assert_eq!(s2.extract_remote_ip(), Some("203.0.113.10".into()));
        assert_eq!(s2.format_remote_display(), Some("203.0.113.10:1194".into()));

        let s3 = SessionInfo {
            connected_to: "16.78.87.242".into(),
            ..Default::default()
        };
        assert_eq!(s3.extract_remote_ip(), Some("16.78.87.242".into()));
        assert_eq!(s3.format_remote_display(), Some("16.78.87.242".into()));
    }

    #[test]
    fn test_check_binary_exists_cargo() {
        let res = check_binary_exists("cargo");
        assert!(res.is_ok());
        let ver = res.unwrap();
        assert!(ver.to_lowercase().contains("cargo"));
    }
}
