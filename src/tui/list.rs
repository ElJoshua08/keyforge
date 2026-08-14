//! The results pane.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, List, ListItem, Paragraph};

use super::{ACCENT, App, DIM};
use crate::vault::unix_seconds;

/// Columns reserved for the overdue marker. Always present rather than
/// conditional, so a key going overdue does not reflow the whole pane under the
/// cursor.
const MARKER_WIDTH: usize = 2;

pub fn draw(frame: &mut Frame, area: Rect, app: &mut App) {
    let block = Block::bordered().title(" keys ");

    if app.hits.is_empty() {
        let message = if app.vault.is_empty() {
            "no keys yet\n\npress n to create one"
        } else {
            "nothing matches"
        };
        frame.render_widget(
            Paragraph::new(message)
                .style(Style::default().fg(DIM))
                .block(block),
            area,
        );
        return;
    }

    // The kind column is right-aligned into a fixed gutter so names stay
    // scannable down the left edge regardless of how long the kind is. Every
    // width here saturates: a pane narrower than its own furniture must render
    // something ugly rather than panic on an out-of-bounds write.
    let inner_width = area.width.saturating_sub(2) as usize;
    let kind_width = 10usize.min(inner_width / 3);
    let name_width = inner_width
        .saturating_sub(kind_width)
        .saturating_sub(MARKER_WIDTH)
        .saturating_sub(2);

    let now = unix_seconds();
    let items: Vec<ListItem> = app
        .hits
        .iter()
        .filter_map(|hit| app.vault.entries.get(hit.index))
        .map(|entry| {
            let overdue = entry.is_overdue_at(now);
            ListItem::new(Line::from(vec![
                Span::styled(
                    if overdue { "! " } else { "  " },
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
                Span::raw(truncate(&entry.name, name_width)),
                Span::styled(
                    format!("{:>width$}", entry.kind.name(), width = kind_width + 1),
                    Style::default().fg(DIM),
                ),
            ]))
        })
        .collect();

    let list = List::new(items).block(block).highlight_style(
        Style::default()
            .fg(ACCENT)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED),
    );

    frame.render_stateful_widget(list, area, &mut app.list_state);
}

/// Truncates to `width` display columns, padding shorter values so the kind
/// column lines up.
fn truncate(value: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let count = value.chars().count();
    if count <= width {
        format!("{value:<width$}")
    } else {
        let kept: String = value.chars().take(width.saturating_sub(1)).collect();
        format!("{kept}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_are_padded_to_width() {
        assert_eq!(truncate("abc", 6), "abc   ");
    }

    #[test]
    fn long_names_are_elided() {
        assert_eq!(truncate("abcdefghij", 5), "abcd…");
    }

    #[test]
    fn zero_width_is_survivable() {
        assert_eq!(truncate("anything", 0), "");
    }

    #[test]
    fn multibyte_names_are_not_split_mid_character() {
        // Slicing by bytes here would panic; this walks chars instead.
        let value = "日本語のキー名";
        let out = truncate(value, 4);
        assert_eq!(out.chars().count(), 4);
    }
}
