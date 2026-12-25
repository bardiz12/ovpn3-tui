pub mod app;
pub mod config;
pub mod crypto;
pub mod db;
pub mod openvpn;
pub mod ui;

use anyhow::Result;
use app::{App, ModalField};
use config::{AppPaths, VpnBackend};
use crossterm::{
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
        MouseEventKind,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use openvpn::cli::{
    AuthRequest, SessionInfo, check_installed_binaries, check_pending_auth, disconnect_session,
    list_sessions, provide_auth_response, query_session_stats, start_session,
};
use openvpn::legacy::{disconnect_legacy_session, list_legacy_sessions, start_legacy_session};
use openvpn::stats::ThroughputMonitor;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{IsTerminal, stdout};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;

enum AsyncMessage {
    SessionsUpdated(Vec<SessionInfo>),
    StatsUpdated(u64, u64),
    AuthPendingUpdated(Vec<AuthRequest>),
    ConnectFinished(Result<String, String>),
    DisconnectFinished(Result<String, String>),
    AuthResponseFinished(Result<String, String>),
    SudoValidationFinished(Result<(), String>),
}

async fn fetch_all_sessions(run_dir: &Path) -> Vec<SessionInfo> {
    let mut all = Vec::new();
    if let Ok(sessions) = list_sessions().await {
        all.extend(sessions);
    }
    if let Ok(legacy_sessions) = list_legacy_sessions(run_dir).await {
        all.extend(legacy_sessions);
    }
    openvpn::cli::enrich_sessions_network_info(&mut all).await;
    all
}

fn print_help(paths: &AppPaths) {
    println!("ovpn3-tui — OpenVPN 3 & Standard OpenVPN Terminal User Interface");
    println!();
    println!("USAGE:");
    println!("    ovpn3-tui [OPTIONS]");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help       Print help information");
    println!("    -v, --version    Print version information");
    println!();
    println!("DIRECTORIES & FILES:");
    println!("    Configs Directory:        {:?}", paths.configs_dir);
    println!(
        "    OpenVPN (v2) Subfolder:   {:?}",
        paths.openvpn_configs_dir
    );
    println!(
        "    OpenVPN 3 (v3) Subfolder: {:?}",
        paths.openvpn3_configs_dir
    );
    println!("    Database:                 {:?}", paths.db_path);
    println!("    Encryption Key:           {:?}", paths.key_path);
    println!();
    println!("KEYBINDINGS:");
    println!("    ↑, k, Down, j     Navigate profile list (PgUp/PgDn, g/G, mouse wheel to scroll)");
    println!("    c, Enter          Connect to selected profile");
    println!("    d                 Disconnect active session");
    println!("    t                 Toggle backend between OpenVPN 3 [v3] and OpenVPN 2 [v2]");
    println!("    a                 Open 2FA / Authenticator code challenge prompt");
    println!("    e                 Edit/Save encrypted credentials & optional OTP");
    println!("    x                 Delete saved credentials for selected profile");
    println!("    r                 Refresh profiles, sessions, and auth challenges");
    println!("    q, Esc, Ctrl+C    Quit application");
}

#[tokio::main]
async fn main() -> Result<()> {
    // 1. Setup paths and check command-line arguments
    let paths = AppPaths::default_paths()?;

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_help(&paths);
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-v") {
        println!("ovpn3-tui {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // Check if openvpn3 or openvpn binary is installed and executable
    if let Err(err) = check_installed_binaries() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }

    if !std::io::stdin().is_terminal() {
        eprintln!("Error: ovpn3-tui requires an interactive terminal (TTY) to run.");
        std::process::exit(1);
    }

    // Ensure config directories, crypto key, and database are ready
    paths.ensure_dirs()?;
    let key = crypto::load_or_generate_key(&paths.key_path)?;
    let conn = db::init_db(&paths.db_path)?;

    // 2. Initialize application state
    let mut app = App::new(paths, key);
    let _ = app.refresh_profiles(&conn);

    // Initial check for active sessions (both OpenVPN 3 and OpenVPN 2)
    let sessions = fetch_all_sessions(&app.paths.run_dir).await;
    app.update_sessions(sessions);
    if let Some(session) = app.current_active_session() {
        // Read directly from kernel interface statistics first (no process spawn)
        if let Some((rx, tx)) = ThroughputMonitor::read_interface_bytes(&session.device) {
            app.update_stats_from_bytes(rx, tx);
        } else if !session.path.starts_with("legacy:") {
            if let Some((rx, tx)) = query_session_stats(&session.path).await {
                app.update_stats_from_bytes(rx, tx);
            }
        }
    }

    if let Ok(auths) = check_pending_auth().await {
        app.update_pending_auths(auths);
    }

    // 3. Setup terminal
    enable_raw_mode()?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Channel for background async tasks to send results back to main event loop
    let (tx, mut rx) = mpsc::unbounded_channel::<AsyncMessage>();

    // 4. Main Event Loop
    let mut stats_ticker = tokio::time::interval(Duration::from_millis(1000));
    let mut tick_rate = tokio::time::interval(Duration::from_millis(50));

    loop {
        // Render UI
        terminal.draw(|f| ui::render_ui(f, &mut app))?;

        if app.should_quit {
            break;
        }

        tokio::select! {
            // Receive async background messages (connect/disconnect/session updates/auth updates/stats)
            Some(msg) = rx.recv() => {
                match msg {
                    AsyncMessage::SessionsUpdated(sessions) => {
                        app.update_sessions(sessions);
                    }
                    AsyncMessage::StatsUpdated(rx_bytes, tx_bytes) => {
                        app.update_stats_from_bytes(rx_bytes, tx_bytes);
                    }
                    AsyncMessage::AuthPendingUpdated(auths) => {
                        app.update_pending_auths(auths);
                    }
                    AsyncMessage::ConnectFinished(res) => {
                        app.is_connecting = false;
                        match res {
                            Ok(msg) => {
                                app.set_status(format!("Connected: {}", msg), false);
                            }
                            Err(err) => {
                                app.set_status(err, true);
                            }
                        }
                        // Refresh session list & auth requests immediately after connect attempt
                        let sessions = fetch_all_sessions(&app.paths.run_dir).await;
                        app.update_sessions(sessions);
                        if let Ok(auths) = check_pending_auth().await {
                            app.update_pending_auths(auths);
                        }
                    }
                    AsyncMessage::DisconnectFinished(res) => {
                        match res {
                            Ok(msg) => {
                                app.set_status(format!("Disconnected: {}", msg), false);
                                app.throughput.reset();
                            }
                            Err(err) => {
                                app.set_status(err, true);
                            }
                        }
                        let sessions = fetch_all_sessions(&app.paths.run_dir).await;
                        app.update_sessions(sessions);
                        if let Ok(auths) = check_pending_auth().await {
                            app.update_pending_auths(auths);
                        }
                    }
                    AsyncMessage::AuthResponseFinished(res) => {
                        app.submitting_auth_req_id = None;
                        match res {
                            Ok(msg) => {
                                app.auth_modal = None;
                                app.set_status(format!("2FA verified: {}", msg), false);
                            }
                            Err(err) => {
                                if let Some(ref mut auth) = app.auth_modal {
                                    auth.is_submitting = false;
                                    auth.error_message = Some(err.clone());
                                    auth.code_input.clear();
                                }
                                app.set_status(format!("2FA Verification failed: {}", err), true);
                            }
                        }
                        if let Ok(auths) = check_pending_auth().await {
                            app.update_pending_auths(auths);
                        }
                        let sessions = fetch_all_sessions(&app.paths.run_dir).await;
                        app.update_sessions(sessions);
                    }
                    AsyncMessage::SudoValidationFinished(res) => {
                        match res {
                            Ok(()) => {
                                if let Some(sudo) = app.sudo_modal.take() {
                                    let pwd = sudo.password_input.clone();
                                    app.cached_sudo_password = Some(pwd);
                                    app.set_status("Sudo authenticated successfully", false);

                                    match sudo.action {
                                        app::SudoAction::Connect {
                                            config_path,
                                            username,
                                            password,
                                            otp_code,
                                        } => {
                                            trigger_connect(
                                                &mut app,
                                                VpnBackend::OpenVpn2,
                                                config_path,
                                                username,
                                                password,
                                                otp_code,
                                                &tx,
                                            );
                                        }
                                        app::SudoAction::Disconnect { session_path } => {
                                            trigger_disconnect(&mut app, session_path, &tx);
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                if let Some(ref mut sudo) = app.sudo_modal {
                                    sudo.is_submitting = false;
                                    sudo.error_message = Some(err.clone());
                                    sudo.password_input.clear();
                                }
                                app.set_status(format!("Sudo error: {}", err), true);
                            }
                        }
                    }
                }
            }

            // High-frequency UI tick (keyboard event polling, status expiration)
            _ = tick_rate.tick() => {
                app.clear_expired_status();

                // Drain queued terminal events with zero wait since we are in async select
                while event::poll(Duration::from_millis(0))? {
                    match event::read()? {
                        Event::Key(key)
                            if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                        {
                            handle_key_event(&mut app, key.code, key.modifiers, &conn, &tx).await;
                        }
                        Event::Mouse(mouse)
                            if app.modal.is_none()
                                && app.auth_modal.is_none()
                                && app.sudo_modal.is_none() =>
                        {
                            match mouse.kind {
                                MouseEventKind::ScrollDown => app.page_down_profiles(3),
                                MouseEventKind::ScrollUp => app.page_up_profiles(3),
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }

            // 1-second interval ticker for network throughput calculation, session sync & auth checks
            _ = stats_ticker.tick() => {
                // Read stats directly from Linux kernel files (sysfs/procfs) without spawning subprocesses
                if let Some(session) = app.current_active_session() {
                    if let Some((rx, tx)) = ThroughputMonitor::read_interface_bytes(&session.device) {
                        app.update_stats_from_bytes(rx, tx);
                    } else if !session.path.starts_with("legacy:") {
                        // Fallback to openvpn3 CLI in background only for openvpn3 sessions
                        let session_path = session.path.clone();
                        let tx_stats = tx.clone();

                        tokio::spawn(async move {
                            if let Some((rx, tx)) = query_session_stats(&session_path).await {
                                let _ = tx_stats.send(AsyncMessage::StatsUpdated(rx, tx));
                            }
                        });
                    }
                } else {
                    app.throughput.tick_idle();
                }

                // Always poll sessions & pending auth requests in background (including while
                // connecting, since `openvpn3 session-start` blocks while awaiting 2FA challenges).
                let tx_sessions = tx.clone();
                let run_dir = app.paths.run_dir.clone();
                tokio::spawn(async move {
                    let sessions = fetch_all_sessions(&run_dir).await;
                    let _ = tx_sessions.send(AsyncMessage::SessionsUpdated(sessions));
                });

                // Only poll auth if we aren't currently waiting for a submission response
                if app.submitting_auth_req_id.is_none() {
                    let tx_auth = tx.clone();
                    tokio::spawn(async move {
                        if let Ok(auths) = check_pending_auth().await {
                            let _ = tx_auth.send(AsyncMessage::AuthPendingUpdated(auths));
                        }
                    });
                }
            }
        }
    }

    // 5. Restore terminal
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    Ok(())
}

async fn handle_key_event(
    app: &mut App,
    code: KeyCode,
    modifiers: KeyModifiers,
    conn: &rusqlite::Connection,
    tx: &mpsc::UnboundedSender<AsyncMessage>,
) {
    // 1. If Sudo password modal is active, route keys to sudo modal
    if let Some(ref mut sudo_modal) = app.sudo_modal {
        match code {
            KeyCode::Esc => {
                app.sudo_modal = None;
            }
            KeyCode::F(2) => {
                sudo_modal.show_password = !sudo_modal.show_password;
            }
            KeyCode::Char(c) if !sudo_modal.is_submitting => {
                sudo_modal.password_input.push(c);
            }
            KeyCode::Backspace if !sudo_modal.is_submitting => {
                sudo_modal.password_input.pop();
            }
            KeyCode::Enter => {
                if sudo_modal.is_submitting {
                    return;
                }
                let pwd = sudo_modal.password_input.clone();
                if pwd.is_empty() {
                    sudo_modal.error_message = Some("Please enter your sudo password".into());
                    return;
                }

                sudo_modal.is_submitting = true;
                sudo_modal.error_message = None;
                app.set_status("Verifying sudo password...", false);

                let tx_clone = tx.clone();
                tokio::spawn(async move {
                    let res = openvpn::legacy::validate_sudo_password(&pwd).await;
                    match res {
                        Ok(()) => {
                            let _ = tx_clone.send(AsyncMessage::SudoValidationFinished(Ok(())));
                        }
                        Err(e) => {
                            let _ = tx_clone
                                .send(AsyncMessage::SudoValidationFinished(Err(e.to_string())));
                        }
                    }
                });
            }
            _ => {}
        }
        return;
    }

    // 2. If 2FA challenge modal is active, route keys to 2FA modal
    if let Some(ref mut auth_modal) = app.auth_modal {
        match code {
            KeyCode::Esc => {
                app.close_auth_challenge_modal();
                app.set_status("2FA prompt dismissed (press [a] to reopen)", false);
            }
            KeyCode::Char('o') if auth_modal.auth_url.is_some() && !auth_modal.is_submitting => {
                if let Some(ref url) = auth_modal.auth_url {
                    let url_clone = url.clone();
                    tokio::spawn(async move {
                        let _ = tokio::process::Command::new("xdg-open")
                            .arg(&url_clone)
                            .spawn();
                    });
                    app.set_status("Opening auth URL in browser...", false);
                }
            }
            KeyCode::Char(c) if !auth_modal.is_submitting => {
                auth_modal.code_input.push(c);
            }
            KeyCode::Backspace if !auth_modal.is_submitting => {
                auth_modal.code_input.pop();
            }
            KeyCode::Enter => {
                if auth_modal.is_submitting {
                    return; // Ignore Enter while already awaiting OpenVPN 3 response
                }
                let code_val = auth_modal.code_input.trim().to_string();
                if code_val.is_empty() {
                    auth_modal.error_message =
                        Some("Please enter the Authenticator code".to_string());
                    return;
                }

                let auth_req_id = auth_modal.auth_req_id.clone();
                auth_modal.is_submitting = true;
                auth_modal.error_message = None;
                app.submitting_auth_req_id = Some(auth_req_id.clone());
                app.set_status(
                    format!(
                        "Submitting Authenticator code for request {}...",
                        auth_req_id
                    ),
                    false,
                );

                let tx_clone = tx.clone();
                tokio::spawn(async move {
                    let res = provide_auth_response(&auth_req_id, &code_val).await;
                    match res {
                        Ok(msg) => {
                            let _ = tx_clone.send(AsyncMessage::AuthResponseFinished(Ok(msg)));
                        }
                        Err(e) => {
                            let _ = tx_clone
                                .send(AsyncMessage::AuthResponseFinished(Err(e.to_string())));
                        }
                    }
                });
            }
            _ => {}
        }
        return;
    }

    // 3. If credentials modal dialog is open, route keys to modal
    if let Some(ref mut modal) = app.modal {
        match code {
            KeyCode::Esc => {
                app.modal = None;
            }
            KeyCode::Tab => {
                modal.focused_field = match modal.focused_field {
                    ModalField::Username => ModalField::Password,
                    ModalField::Password => ModalField::OtpCode,
                    ModalField::OtpCode => ModalField::Username,
                };
            }
            KeyCode::BackTab => {
                modal.focused_field = match modal.focused_field {
                    ModalField::Username => ModalField::OtpCode,
                    ModalField::Password => ModalField::Username,
                    ModalField::OtpCode => ModalField::Password,
                };
            }
            KeyCode::F(2) => {
                modal.show_password = !modal.show_password;
            }
            KeyCode::F(3) => {
                modal.append_otp_to_password = !modal.append_otp_to_password;
            }
            KeyCode::Char(c) => match modal.focused_field {
                ModalField::Username => modal.username.push(c),
                ModalField::Password => modal.password.push(c),
                ModalField::OtpCode => modal.otp_code.push(c),
            },
            KeyCode::Backspace => match modal.focused_field {
                ModalField::Username => {
                    modal.username.pop();
                }
                ModalField::Password => {
                    modal.password.pop();
                }
                ModalField::OtpCode => {
                    modal.otp_code.pop();
                }
            },
            KeyCode::Enter => {
                let is_connect_flow = modal.is_connect_flow;
                match app.save_modal_credentials(conn) {
                    Ok((username, effective_password, otp_to_pipe)) => {
                        let selected_profile = app.selected_profile().cloned();
                        app.modal = None;

                        if is_connect_flow {
                            if let Some(profile) = selected_profile {
                                let path_str = profile.path.to_string_lossy().to_string();
                                if profile.backend == VpnBackend::OpenVpn2
                                    && app.cached_sudo_password.is_none()
                                    && openvpn::legacy::check_sudo_needs_password().await
                                {
                                    app.open_sudo_modal(
                                        profile.name.clone(),
                                        app::SudoAction::Connect {
                                            config_path: path_str,
                                            username: Some(username),
                                            password: Some(effective_password),
                                            otp_code: otp_to_pipe,
                                        },
                                    );
                                } else {
                                    trigger_connect(
                                        app,
                                        profile.backend,
                                        path_str,
                                        Some(username),
                                        Some(effective_password),
                                        otp_to_pipe,
                                        tx,
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => {
                        app.set_status(format!("Error saving credentials: {}", e), true);
                    }
                }
            }
            _ => {}
        }
        return;
    }

    // 4. Main screen keybindings
    match code {
        KeyCode::Char('q') => {
            app.should_quit = true;
        }
        KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
            app.should_quit = true;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.prev_profile();
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.next_profile();
        }
        KeyCode::PageDown => {
            app.page_down_profiles(10);
        }
        KeyCode::Char('d') if modifiers.contains(KeyModifiers::CONTROL) => {
            app.page_down_profiles(10);
        }
        KeyCode::PageUp => {
            app.page_up_profiles(10);
        }
        KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
            app.page_up_profiles(10);
        }
        KeyCode::Home | KeyCode::Char('g') => {
            app.first_profile();
        }
        KeyCode::End | KeyCode::Char('G') => {
            app.last_profile();
        }
        KeyCode::Char('t') => {
            if let Err(e) = app.toggle_selected_backend(conn) {
                app.set_status(format!("Error toggling backend: {}", e), true);
            }
        }
        KeyCode::Char('a') => {
            // Open 2FA Challenge prompt if any pending authentication exists
            if let Some(req) = app.pending_auths.first().cloned() {
                app.open_auth_challenge_modal(req);
            } else {
                // Query fresh to see if an auth request just arrived
                match check_pending_auth().await {
                    Ok(auths) if !auths.is_empty() => {
                        let req = auths[0].clone();
                        app.update_pending_auths(auths);
                        app.open_auth_challenge_modal(req);
                    }
                    _ => {
                        app.set_status("No pending 2FA authentication requests", false);
                    }
                }
            }
        }
        KeyCode::Char('r') => {
            if let Err(e) = app.refresh_profiles(conn) {
                app.set_status(format!("Failed to refresh profiles: {}", e), true);
            } else {
                app.set_status("Profiles & sessions refreshed", false);
            }
            let tx_clone = tx.clone();
            let run_dir = app.paths.run_dir.clone();
            tokio::spawn(async move {
                let sessions = fetch_all_sessions(&run_dir).await;
                let _ = tx_clone.send(AsyncMessage::SessionsUpdated(sessions));
                if let Ok(auths) = check_pending_auth().await {
                    let _ = tx_clone.send(AsyncMessage::AuthPendingUpdated(auths));
                }
            });
        }
        KeyCode::Char('e') => {
            if app.selected_profile().is_some() {
                app.open_credential_modal(conn, false);
            } else {
                app.set_status("No profile selected", true);
            }
        }
        KeyCode::Char('x') => {
            if let Err(e) = app.delete_selected_credential(conn) {
                app.set_status(format!("Error deleting credentials: {}", e), true);
            }
        }
        KeyCode::Char('c') | KeyCode::Enter => {
            if let Some(profile) = app.selected_profile() {
                if app.is_profile_active(profile) {
                    app.set_status(
                        format!("Profile '{}' is already connected", profile.name),
                        false,
                    );
                    return;
                }

                if app.is_connecting {
                    app.set_status("Connection attempt already in progress...", true);
                    return;
                }

                let path_str = profile.path.to_string_lossy().to_string();
                let backend = profile.backend;
                let profile_name = profile.name.clone();

                // Check if profile has saved credentials in SQLite
                match db::get_credential(conn, &profile.name, &app.key) {
                    Ok(Some(cred)) => {
                        if backend == VpnBackend::OpenVpn2
                            && app.cached_sudo_password.is_none()
                            && openvpn::legacy::check_sudo_needs_password().await
                        {
                            app.open_sudo_modal(
                                profile_name,
                                app::SudoAction::Connect {
                                    config_path: path_str,
                                    username: Some(cred.username),
                                    password: Some(cred.password),
                                    otp_code: None,
                                },
                            );
                        } else {
                            trigger_connect(
                                app,
                                backend,
                                path_str,
                                Some(cred.username),
                                Some(cred.password),
                                None,
                                tx,
                            );
                        }
                    }
                    Ok(None) => {
                        // Prompt user via modal before connecting
                        app.open_credential_modal(conn, true);
                    }
                    Err(e) => {
                        app.set_status(format!("Error retrieving credentials: {}", e), true);
                    }
                }
            } else {
                app.set_status("No profile selected to connect", true);
            }
        }
        KeyCode::Char('d') => {
            if let Some(session) = app.current_active_session() {
                let session_path = session.path.clone();
                let config_name = session.config_name.clone();

                if session_path.starts_with("legacy:")
                    && app.cached_sudo_password.is_none()
                    && openvpn::legacy::check_sudo_needs_password().await
                {
                    app.open_sudo_modal(config_name, app::SudoAction::Disconnect { session_path });
                } else {
                    trigger_disconnect(app, session_path, tx);
                }
            } else {
                app.set_status("No active session to disconnect", false);
            }
        }
        _ => {}
    }
}

fn trigger_disconnect(
    app: &mut App,
    session_path: String,
    tx: &mpsc::UnboundedSender<AsyncMessage>,
) {
    let run_dir = app.paths.run_dir.clone();
    let sudo_pwd = app.cached_sudo_password.clone();
    let tx_clone = tx.clone();
    app.set_status("Disconnecting session...", false);

    tokio::spawn(async move {
        let res = if session_path.starts_with("legacy:") {
            disconnect_legacy_session(&session_path, sudo_pwd.as_deref(), &run_dir).await
        } else {
            disconnect_session(&session_path).await
        };

        match res {
            Ok(msg) => {
                let _ = tx_clone.send(AsyncMessage::DisconnectFinished(Ok(msg)));
            }
            Err(e) => {
                let _ = tx_clone.send(AsyncMessage::DisconnectFinished(Err(e.to_string())));
            }
        }
    });
}

fn trigger_connect(
    app: &mut App,
    backend: VpnBackend,
    config_path: String,
    username: Option<String>,
    password: Option<String>,
    otp_code: Option<String>,
    tx: &mpsc::UnboundedSender<AsyncMessage>,
) {
    app.is_connecting = true;
    app.dismissed_auth_req_ids.clear();
    app.set_status(
        format!(
            "Starting connection via {} for {}...",
            backend.display_name(),
            config_path
        ),
        false,
    );

    let run_dir = app.paths.run_dir.clone();
    let sudo_pwd = app.cached_sudo_password.clone();
    let tx_clone = tx.clone();

    tokio::spawn(async move {
        let res = match backend {
            VpnBackend::OpenVpn3 => {
                start_session(
                    &config_path,
                    username.as_deref(),
                    password.as_deref(),
                    otp_code.as_deref(),
                )
                .await
            }
            VpnBackend::OpenVpn2 => {
                start_legacy_session(
                    Path::new(&config_path),
                    username.as_deref(),
                    password.as_deref(),
                    otp_code.as_deref(),
                    sudo_pwd.as_deref(),
                    &run_dir,
                )
                .await
            }
        };

        match res {
            Ok(msg) => {
                let _ = tx_clone.send(AsyncMessage::ConnectFinished(Ok(msg)));
            }
            Err(e) => {
                let _ = tx_clone.send(AsyncMessage::ConnectFinished(Err(e.to_string())));
            }
        }
    });
}
