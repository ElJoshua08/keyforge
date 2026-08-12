//! The entry pane.
//!
//! Secrets render as a mask until explicitly revealed, and the mask is a fixed
//! width so it does not leak the length of the key to anyone glancing over.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};

use super::{ACCENT, App, DIM};
use crate::keygen::entropy;
use crate::vault::format_date;

pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let block = Block::bordered().title(" detail ");

    let Some(entry) = app.selected() else {
        frame.render_widget(
            Paragraph::new("")
                .style(Style::default().fg(DIM))
                .block(block),
            area,
        );
        return;
    };

    let mut lines = vec![
        Line::styled(
            entry.name.clone(),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Line::styled(
            format!("{} · {}", entry.kind.name(), entry.detail),
            Style::default().fg(DIM),
        ),
        Line::styled(
            entropy::describe(entry.entropy_bits),
            Style::default().fg(DIM),
        ),
        Line::from(""),
    ];

    if app.revealed() {
        lines.push(Line::styled(
            entry.secret.expose().to_string(),
            Style::default().add_modifier(Modifier::BOLD),
        ));
        lines.push(Line::styled(
            "visible — press r to hide",
            Style::default().fg(DIM),
        ));
    } else {
        lines.push(Line::from(vec![
            Span::raw(entry.secret.masked()),
            Span::styled("   press r to reveal", Style::default().fg(DIM)),
        ]));
    }

    if let Some(public) = &entry.public {
        lines.push(Line::from(""));
        lines.push(Line::styled("public", Style::default().fg(DIM)));
        lines.push(Line::raw(public.clone()));
    }

    lines.push(Line::from(""));
    if !entry.tags.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("tags     ", Style::default().fg(DIM)),
            Span::raw(entry.tags.join(", ")),
        ]));
    }
    lines.push(Line::from(vec![
        Span::styled("created  ", Style::default().fg(DIM)),
        Span::raw(format_date(entry.created_at)),
    ]));
    lines.push(Line::from(vec![
        Span::styled("last use ", Style::default().fg(DIM)),
        Span::raw(
            entry
                .last_used_at
                .map(format_date)
                .unwrap_or_else(|| "never".to_string()),
        ),
    ]));

    if !entry.notes.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::styled(entry.notes.clone(), Style::default().fg(DIM)));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}
