use crate::openvpn::cli::SessionInfo;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacySessionMeta {
    pub profile_name: String,
    pub config_path: String,
    pub created: String,
    pub pid_file: String,
    pub log_file: String,
    pub status_file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyStatus {
    Connected,
    Connecting,
    AuthFailed,
    Error(String),
}

/// Convert a config path or profile name into a safe filesystem identifier for PID/log/meta files
pub fn safe_profile_name(name: &str) -> String {
    let clean = name.replace(['/', '\\', ' '], "_");
    clean
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect()
}

/// Check if the current process is running with root permissions (UID 0)
pub fn is_current_user_root() -> bool {
    if let Ok(output) = std::process::Command::new("id").arg("-u").output() {
        if output.status.success() {
            let uid = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return uid == "0";
        }
    }
    false
}

/// Check if sudo requires a password or if cached credentials / NOPASSWD is available
pub async fn check_sudo_needs_password() -> bool {
    if is_current_user_root() {
        return false;
    }

    match Command::new("sudo").arg("-n").arg("true").output().await {
        Ok(out) => !out.status.success(),
        Err(_) => true,
    }
}

/// Validate a sudo password by piping it to `sudo -v -S -p ""`
pub async fn validate_sudo_password(password: &str) -> Result<()> {
    if is_current_user_root() {
        return Ok(());
    }

    let mut cmd = Command::new("sudo");
    cmd.arg("-v")
        .arg("-S")
        .arg("-p")
        .arg("")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().context("Failed to spawn sudo -v")?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(format!("{}\n", password).as_bytes()).await;
        let _ = stdin.flush().await;
    }

    let output = child
        .wait_with_output()
        .await
        .context("Failed waiting for sudo -v")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let err_msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            "Incorrect sudo password"
        };
        bail!("{}", err_msg);
    }

    Ok(())
}

/// Check if a process with the given PID is currently active and belongs to openvpn
pub fn is_process_running_openvpn(pid: u32) -> bool {
    let proc_path = PathBuf::from(format!("/proc/{}", pid));
    if !proc_path.exists() {
        return false;
    }

    // Verify process name in /proc/<pid>/comm or /proc/<pid>/cmdline
    if let Ok(comm) = fs::read_to_string(proc_path.join("comm")) {
        if comm.trim().to_lowercase().contains("openvpn") {
            return true;
        }
    }

    if let Ok(cmdline) = fs::read_to_string(proc_path.join("cmdline")) {
        if cmdline.to_lowercase().contains("openvpn") {
            return true;
        }
    }

    false
}

/// Parse OpenVPN 2 log file to extract interface device (e.g. tun0), remote endpoint, and connection state
pub fn parse_legacy_log(log_content: &str) -> (Option<String>, Option<String>, LegacyStatus) {
    let mut device = None;
    let mut endpoint = None;
    let mut status = LegacyStatus::Connecting;

    for line in log_content.lines() {
        let trimmed = line.trim();

        // Check for auth failure
        if trimmed.contains("AUTH_FAILED") {
            status = LegacyStatus::AuthFailed;
        }

        // Check for successful completion
        if trimmed.contains("Initialization Sequence Completed") {
            status = LegacyStatus::Connected;
        }

        // Extract device name: e.g. "TUN/TAP device tun0 opened" or "net_iface_up: set dev tun0 up"
        if let Some(idx) = trimmed.find("TUN/TAP device ") {
            let rest = &trimmed[idx + 15..];
            if let Some(dev) = rest.split_whitespace().next() {
                if dev.starts_with("tun") || dev.starts_with("tap") {
                    device = Some(dev.to_string());
                }
            }
        } else if let Some(idx) = trimmed.find("dev ") {
            let rest = &trimmed[idx + 4..];
            if let Some(dev) = rest.split_whitespace().next() {
                if dev.starts_with("tun") || dev.starts_with("tap") {
                    device = Some(dev.to_string());
                }
            }
        }

        // Extract endpoint: e.g. "Peer Connection Initiated with [AF_INET]203.0.113.10:1194"
        if let Some(idx) = trimmed.find("Peer Connection Initiated with [AF_INET]") {
            let rest = &trimmed[idx + 40..];
            if let Some(ep) = rest.split_whitespace().next() {
                endpoint = Some(ep.to_string());
            }
        } else if let Some(idx) = trimmed.find("Preserving recently used remote address: [AF_INET]")
        {
            let rest = &trimmed[idx + 50..];
            if let Some(ep) = rest.split_whitespace().next() {
                endpoint = Some(ep.to_string());
            }
        }
    }

    (device, endpoint, status)
}

/// Query active legacy OpenVPN sessions by checking tracking files in `run_dir`
pub async fn list_legacy_sessions(run_dir: &Path) -> Result<Vec<SessionInfo>> {
    let mut sessions = Vec::new();
    if !run_dir.exists() {
        return Ok(sessions);
    }

    let entries = match fs::read_dir(run_dir) {
        Ok(e) => e,
        Err(_) => return Ok(sessions),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("meta") {
            let content = match fs::read_to_string(&path) {
                Ok(c) => c,
                Err(_) => continue,
            };

            let meta: LegacySessionMeta = match serde_json::from_str(&content) {
                Ok(m) => m,
                Err(_) => continue,
            };

            let pid_path = PathBuf::from(&meta.pid_file);
            let pid = if pid_path.exists() {
                fs::read_to_string(&pid_path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
            } else {
                None
            };

            if let Some(p) = pid {
                if is_process_running_openvpn(p) {
                    let log_path = PathBuf::from(&meta.log_file);
                    let log_content = fs::read_to_string(log_path).unwrap_or_default();
                    let (dev, ep, status) = parse_legacy_log(&log_content);

                    let status_str = match status {
                        LegacyStatus::Connected => "Connection, Client connected".to_string(),
                        LegacyStatus::Connecting => "Connecting...".to_string(),
                        LegacyStatus::AuthFailed => "Authentication failed".to_string(),
                        LegacyStatus::Error(e) => format!("Error: {}", e),
                    };

                    let safe_name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("unknown");

                    let device = dev.unwrap_or_else(|| "tun".into());
                    let vpn_ip = crate::openvpn::cli::get_interface_ip(&device).await;

                    sessions.push(SessionInfo {
                        path: format!("legacy:{}", safe_name),
                        created: meta.created,
                        pid: Some(p),
                        owner: if is_current_user_root() {
                            "root".to_string()
                        } else {
                            "root (sudo)".to_string()
                        },
                        config_name: meta.config_path,
                        device,
                        status: status_str,
                        connected_to: ep.unwrap_or_default(),
                        vpn_ip,
                    });
                    continue;
                }
            }

            // If process is no longer running, clean up stale tracking files
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(&meta.pid_file);
            let _ = fs::remove_file(&meta.status_file);
        }
    }

    Ok(sessions)
}

/// Start a standard OpenVPN session in background using `sudo openvpn --daemon`
pub async fn start_legacy_session(
    config_path: &Path,
    username: Option<&str>,
    password: Option<&str>,
    otp_code: Option<&str>,
    sudo_password: Option<&str>,
    run_dir: &Path,
) -> Result<String> {
    if !run_dir.exists() {
        fs::create_dir_all(run_dir)
            .with_context(|| format!("Failed to create run directory: {:?}", run_dir))?;
    }

    if let Some(sudo_pwd) = sudo_password {
        validate_sudo_password(sudo_pwd).await?;
    } else if check_sudo_needs_password().await {
        bail!("Sudo password required to start OpenVPN");
    }

    let file_name = config_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vpn");
    let safe_name = safe_profile_name(file_name);

    let pid_file = run_dir.join(format!("{}.pid", safe_name));
    let log_file = run_dir.join(format!("{}.log", safe_name));
    let status_file = run_dir.join(format!("{}.status", safe_name));
    let meta_file = run_dir.join(format!("{}.meta", safe_name));
    let cred_file = run_dir.join(format!("{}.cred", safe_name));

    // Remove previous run artifacts
    let _ = fs::remove_file(&pid_file);
    let _ = fs::remove_file(&log_file);
    let _ = fs::remove_file(&status_file);
    let _ = fs::remove_file(&meta_file);
    let _ = fs::remove_file(&cred_file);

    // Write credentials file if credentials are provided
    let has_credentials = if let Some(u) = username {
        if !u.trim().is_empty() {
            let p = password.unwrap_or("");
            let effective_password = if let Some(otp) = otp_code {
                if !otp.trim().is_empty() {
                    format!("{}{}", p, otp.trim())
                } else {
                    p.to_string()
                }
            } else {
                p.to_string()
            };

            let cred_content = format!("{}\n{}\n", u.trim(), effective_password);
            fs::write(&cred_file, cred_content)
                .with_context(|| format!("Failed to write credential file: {:?}", cred_file))?;

            #[cfg(unix)]
            let _ = fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600));

            true
        } else {
            false
        }
    } else {
        false
    };

    let is_root = is_current_user_root();
    let mut cmd = if is_root {
        Command::new("openvpn")
    } else {
        let mut c = Command::new("sudo");
        c.arg("-n"); // non-interactive mode: fail fast if sudo requires password
        c.arg("openvpn");
        c
    };

    cmd.arg("--config")
        .arg(config_path)
        .arg("--daemon")
        .arg(format!("ovpn-{}", safe_name))
        .arg("--writepid")
        .arg(&pid_file)
        .arg("--status")
        .arg(&status_file)
        .arg("1")
        .arg("--status-version")
        .arg("2")
        .arg("--log")
        .arg(&log_file);

    if has_credentials {
        cmd.arg("--auth-user-pass")
            .arg(&cred_file)
            .arg("--auth-retry")
            .arg("nointeract")
            .arg("--auth-nocache");
    }

    let output = cmd
        .output()
        .await
        .context("Failed to execute openvpn command")?;

    // Credentials file is read by OpenVPN before/upon daemonizing, remove it from disk
    if has_credentials {
        let _ = fs::remove_file(&cred_file);
    }

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let err_text = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };

        if err_text.contains("password is required") {
            let current_user = std::env::var("USER").unwrap_or_else(|_| "your_user".into());
            bail!(
                "'sudo openvpn' requires a password.\n\
                 Please configure passwordless sudo in /etc/sudoers:\n\
                 {} ALL=(ALL) NOPASSWD: /usr/bin/openvpn, /usr/bin/kill",
                current_user
            );
        }

        bail!("Failed to start OpenVPN: {}", err_text);
    }

    // Save session metadata
    let meta = LegacySessionMeta {
        profile_name: file_name.to_string(),
        config_path: config_path.to_string_lossy().to_string(),
        created: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        pid_file: pid_file.to_string_lossy().to_string(),
        log_file: log_file.to_string_lossy().to_string(),
        status_file: status_file.to_string_lossy().to_string(),
    };
    let meta_json = serde_json::to_string_pretty(&meta)?;
    fs::write(&meta_file, meta_json)?;

    // Monitor startup log for up to 3 seconds to catch immediate auth failure or success
    let mut check_count = 0;
    while check_count < 12 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        check_count += 1;

        if let Ok(pid_str) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = pid_str.trim().parse::<u32>() {
                if !is_process_running_openvpn(pid) {
                    // Process exited
                    let log_content = fs::read_to_string(&log_file).unwrap_or_default();
                    let (_, _, status) = parse_legacy_log(&log_content);
                    let _ = fs::remove_file(&meta_file);
                    let _ = fs::remove_file(&pid_file);

                    if status == LegacyStatus::AuthFailed {
                        bail!("Authentication failed. Please verify username and password.");
                    } else {
                        let last_line = log_content
                            .lines()
                            .rev()
                            .find(|l| !l.trim().is_empty())
                            .unwrap_or("Unknown error");
                        bail!("OpenVPN exited: {}", last_line);
                    }
                }

                // If process is running, check if initialization finished
                if let Ok(log_content) = fs::read_to_string(&log_file) {
                    let (_, _, status) = parse_legacy_log(&log_content);
                    if status == LegacyStatus::Connected {
                        return Ok(format!("Connected to {}", file_name));
                    }
                }
            }
        }
    }

    Ok(format!("Started OpenVPN for {} in background", file_name))
}

/// Disconnect a running legacy OpenVPN session by terminating its process
pub async fn disconnect_legacy_session(
    session_path: &str,
    sudo_password: Option<&str>,
    run_dir: &Path,
) -> Result<String> {
    let safe_name = session_path.strip_prefix("legacy:").unwrap_or(session_path);
    let pid_file = run_dir.join(format!("{}.pid", safe_name));
    let meta_file = run_dir.join(format!("{}.meta", safe_name));
    let status_file = run_dir.join(format!("{}.status", safe_name));

    if !pid_file.exists() {
        let _ = fs::remove_file(&meta_file);
        let _ = fs::remove_file(&status_file);
        return Ok("Session already stopped".into());
    }

    let pid_str = fs::read_to_string(&pid_file).context("Failed to read PID file")?;
    let pid = pid_str
        .trim()
        .parse::<u32>()
        .context("Invalid PID in file")?;

    if let Some(sudo_pwd) = sudo_password {
        let _ = validate_sudo_password(sudo_pwd).await;
    }

    let is_root = is_current_user_root();
    let kill_res = if is_root {
        Command::new("kill")
            .arg("-15")
            .arg(pid.to_string())
            .output()
            .await
    } else {
        Command::new("sudo")
            .arg("-n")
            .arg("kill")
            .arg("-15")
            .arg(pid.to_string())
            .output()
            .await
    };

    let _ = fs::remove_file(&pid_file);
    let _ = fs::remove_file(&meta_file);
    let _ = fs::remove_file(&status_file);

    match kill_res {
        Ok(out) if out.status.success() => Ok(format!("Stopped OpenVPN (PID {})", pid)),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("No such process") {
                Ok("Session already stopped".into())
            } else if stderr.contains("password is required") {
                bail!(
                    "'sudo kill' requires password. Please add /usr/bin/kill to sudoers NOPASSWD."
                );
            } else {
                bail!(
                    "Failed to terminate OpenVPN (PID {}): {}",
                    pid,
                    stderr.trim()
                )
            }
        }
        Err(e) => bail!("Failed to execute kill: {}", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_profile_name() {
        assert_eq!(safe_profile_name("office.ovpn"), "office.ovpn");
        assert_eq!(
            safe_profile_name("openvpn/office space.ovpn"),
            "openvpn_office_space.ovpn"
        );
        assert_eq!(safe_profile_name("v2/test!@#.conf"), "v2_test.conf");
    }

    #[test]
    fn test_parse_legacy_log_connected() {
        let sample = r#"
2026-09-27 10:00:00 OpenVPN 2.7.7 x86_64-pc-linux-gnu
2026-09-27 10:00:01 TCP/UDP: Preserving recently used remote address: [AF_INET]203.0.113.10:1194
2026-09-27 10:00:02 TUN/TAP device tun0 opened
2026-09-27 10:00:03 /sbin/ip link set dev tun0 up
2026-09-27 10:00:04 Initialization Sequence Completed
"#;
        let (dev, ep, status) = parse_legacy_log(sample);
        assert_eq!(dev, Some("tun0".into()));
        assert_eq!(ep, Some("203.0.113.10:1194".into()));
        assert_eq!(status, LegacyStatus::Connected);
    }

    #[test]
    fn test_parse_legacy_log_auth_failed() {
        let sample = r#"
2026-09-27 10:00:00 OpenVPN 2.7.7 x86_64-pc-linux-gnu
2026-09-27 10:00:01 Peer Connection Initiated with [AF_INET]198.51.100.5:1194
2026-09-27 10:00:02 AUTH: Received control message: AUTH_FAILED
"#;
        let (dev, ep, status) = parse_legacy_log(sample);
        assert_eq!(dev, None);
        assert_eq!(ep, Some("198.51.100.5:1194".into()));
        assert_eq!(status, LegacyStatus::AuthFailed);
    }
}
