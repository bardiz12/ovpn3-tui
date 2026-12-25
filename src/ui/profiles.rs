use crate::app::App;
use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, List, ListItem, Scrollbar, ScrollbarOrientation, ScrollbarState,
};

pub fn render_profiles(frame: &mut Frame, app: &mut App, area: Rect) {
    app.sync_profile_selection();
    let mut items = Vec::new();

    if app.profiles.is_empty() {
        items.push(ListItem::new(Line::from(vec![Span::styled(
            "  No configs found in ~/.config/ovpn3-tui/configs/",
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::ITALIC),
        )])));
        items.push(ListItem::new(Line::from(vec![Span::styled(
            "  Drop .ovpn/.conf files in configs/, configs/openvpn/, or configs/openvpn3/",
            Style::default().fg(Color::DarkGray),
        )])));
        items.push(ListItem::new(Line::from(vec![Span::styled(
            "  Press [r] to refresh.",
            Style::default().fg(Color::DarkGray),
        )])));
    } else {
        for (i, profile) in app.profiles.iter().enumerate() {
            let is_selected = i == app.selected_index;
            let is_active = app.is_profile_active(profile);

            let prefix = if is_selected { "▶ " } else { "  " };

            let (status_badge, status_color) = if is_active {
                ("[● Connected] ", Color::LightGreen)
            } else if app.is_connecting && is_selected {
                ("[◌ Connecting]", Color::LightYellow)
            } else {
                ("[○ Idle]      ", Color::DarkGray)
            };

            let (backend_badge, backend_color) = match profile.backend {
                crate::config::VpnBackend::OpenVpn3 => ("[v3] ", Color::Cyan),
                crate::config::VpnBackend::OpenVpn2 => ("[v2] ", Color::LightMagenta),
            };

            let (cred_badge, cred_color) = if profile.has_credential {
                ("[K] ", Color::Yellow)
            } else {
                ("[ ] ", Color::DarkGray)
            };

            let name_style = if is_selected {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            let line = Line::from(vec![
                Span::styled(
                    prefix,
                    if is_selected {
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    },
                ),
                Span::styled(
                    status_badge,
                    Style::default()
                        .fg(status_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    backend_badge,
                    Style::default()
                        .fg(backend_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(cred_badge, Style::default().fg(cred_color)),
                Span::styled(&profile.name, name_style),
            ]);

            let item = ListItem::new(line);
            let item = if is_selected {
                item.style(Style::default().bg(Color::Rgb(30, 40, 55)))
            } else {
                item
            };

            items.push(item);
        }
    }

    let title = if app.profiles.is_empty() {
        " Config Profiles (0) ".to_string()
    } else {
        format!(
            " Config Profiles ({}/{}) ",
            app.selected_index + 1,
            app.profiles.len()
        )
    };

    let list_widget = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Blue))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
    );

    frame.render_stateful_widget(list_widget, area, &mut app.profile_list_state);

    let inner_height = area.height.saturating_sub(2) as usize;
    if app.profiles.len() > inner_height && inner_height > 0 {
        let mut scrollbar_state =
            ScrollbarState::new(app.profiles.len()).position(app.selected_index);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some("↑"))
            .end_symbol(Some("↓"))
            .track_symbol(Some("│"))
            .thumb_symbol("█")
            .style(Style::default().fg(Color::DarkGray))
            .thumb_style(Style::default().fg(Color::Cyan));
        frame.render_stateful_widget(
            scrollbar,
            area.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut scrollbar_state,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ProfileItem;
    use crate::config::{AppPaths, VpnBackend};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::path::PathBuf;

    #[test]
    fn test_profile_list_scrolls_when_selection_exceeds_viewport() {
        let mut app = App::new(AppPaths::from_base(PathBuf::from("/tmp")), [0u8; 32]);
        for i in 0..40 {
            app.profiles.push(ProfileItem {
                path: PathBuf::from(format!("/tmp/configs/vpn-{:02}.ovpn", i)),
                name: format!("vpn-{:02}.ovpn", i),
                backend: VpnBackend::OpenVpn3,
                has_credential: false,
            });
        }
        app.sync_profile_selection();

        let backend = TestBackend::new(60, 12); // 10 inner rows
        let mut terminal = Terminal::new(backend).unwrap();

        // Initial render at index 0 -> offset 0
        terminal
            .draw(|f| render_profiles(f, &mut app, f.area()))
            .unwrap();
        assert_eq!(app.profile_list_state.offset(), 0);

        // Scroll down to index 25 -> offset must advance so index 25 is visible
        app.page_down_profiles(25);
        terminal
            .draw(|f| render_profiles(f, &mut app, f.area()))
            .unwrap();
        let offset = app.profile_list_state.offset();
        assert!(offset >= 16, "expected offset >= 16, got {}", offset);
        assert!(offset <= 25, "expected offset <= 25, got {}", offset);
    }
}
