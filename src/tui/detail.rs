//! The entry pane.
//!
//! Secrets render as a mask until explicitly revealed, and the mask is a fixed
//! width so it does not leak the length of the key to anyone glancing over.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};

use super::{ACCENT, App, DIM};
use crate::keygen::entropy;
use crate::vault::{Entry, format_date, unix_seconds};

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

    frame.render_widget(
        Paragraph::new(lines(entry, app.revealed(), unix_seconds()))
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// The pane's contents.
///
/// Split out from [`draw`] so the security properties below can be asserted
/// against the lines themselves rather than against a rendered buffer.
///
/// **The retired secret is never rendered here, even when `revealed` is true.**
/// `r` reveals the current value and only the current value; reading a retired
/// one takes the deliberate `p` overlay.
pub fn lines(entry: &Entry, revealed: bool, now: i64) -> Vec<Line<'static>> {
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
            entropy::describe_with(entry.entropy_bits, entry.entropy_confidence),
            Style::default().fg(DIM),
        ),
        Line::from(""),
    ];

    if revealed {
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
        lines.push(field("tags     ", entry.tags.join(", ")));
    }
    lines.push(field("origin   ", entry.origin.name().to_string()));
    lines.push(field("created  ", format_date(entry.created_at)));
    if let Some(rotated) = entry.rotated_at {
        lines.push(field("rolled   ", format_date(rotated)));
    }
    lines.push(field(
        "last use ",
        entry
            .last_used_at
            .map(format_date)
            .unwrap_or_else(|| "never".to_string()),
    ));

    match (entry.rotate_every_days, entry.overdue_days_at(now)) {
        (Some(days), Some(overdue)) => {
            lines.push(field("rotate   ", format!("every {days} days")));
            lines.push(if overdue >= 0 {
                Line::from(vec![
                    Span::styled("due      ", Style::default().fg(DIM)),
                    Span::styled(
                        format!("overdue by {overdue} day(s)"),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                ])
            } else {
                field("due      ", format!("in {} day(s)", -overdue))
            });
        }
        _ => lines.push(field("rotate   ", "not set".to_string())),
    }

    if let Some(previous) = &entry.previous {
        // Says that one is kept and when; never what it is.
        lines.push(field(
            "previous ",
            format!("kept, retired {}", format_date(previous.retired_at)),
        ));
    }

    if !entry.notes.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::styled(entry.notes.clone(), Style::default().fg(DIM)));
    }

    lines
}

fn field(label: &'static str, value: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(label, Style::default().fg(DIM)),
        Span::raw(value),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{Alphabet, GenSpec, KeyKind, SecureRng, generate};

    fn rendered(entry: &Entry, revealed: bool) -> String {
        lines(entry, revealed, unix_seconds())
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn rolled() -> (Entry, String, String) {
        let mut rng = SecureRng::new().unwrap();
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        let generated = generate(&mut rng, &spec).unwrap();
        let mut entry = Entry::from_generated(&mut rng, "stripe-prod", &generated).unwrap();

        let retired = entry.secret.expose().to_string();
        let generated = generate(&mut rng, &spec).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();
        let current = entry.secret.expose().to_string();

        (entry, current, retired)
    }

    #[test]
    fn revealing_the_current_secret_never_reveals_the_previous_one() {
        // `r` reveals one thing. Reading a retired value is a deliberate act
        // with its own overlay, not a side effect of this one.
        let (entry, current, retired) = rolled();

        let hidden = rendered(&entry, false);
        assert!(!hidden.contains(&current));
        assert!(!hidden.contains(&retired));

        let shown = rendered(&entry, true);
        assert!(
            shown.contains(&current),
            "reveal should show the current value"
        );
        assert!(
            !shown.contains(&retired),
            "revealing the current secret also revealed the retired one"
        );
    }

    #[test]
    fn a_retained_previous_value_is_announced_but_not_shown() {
        let (entry, _, retired) = rolled();
        let shown = rendered(&entry, true);

        assert!(
            shown.contains("previous"),
            "the user should know one is kept"
        );
        assert!(shown.contains("kept, retired"));
        assert!(!shown.contains(&retired));
    }

    #[test]
    fn a_pasted_value_is_never_described_as_measured() {
        let mut rng = SecureRng::new().unwrap();
        let entry = Entry::from_external(
            &mut rng,
            "gh-pat",
            KeyKind::Random,
            "0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();

        let shown = rendered(&entry, false);
        assert!(
            shown.contains("~128 bits (estimated upper bound)"),
            "{shown}"
        );
        assert!(shown.contains("origin   external"), "{shown}");
        for label in ["weak", "fair", "strong", "excellent"] {
            assert!(!shown.contains(label), "claimed `{label}`: {shown}");
        }
    }

    #[test]
    fn an_overdue_key_says_so_and_a_pending_one_counts_down() {
        let mut rng = SecureRng::new().unwrap();
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        let generated = generate(&mut rng, &spec).unwrap();
        let mut entry = Entry::from_generated(&mut rng, "aging", &generated).unwrap();

        assert!(rendered(&entry, false).contains("rotate   not set"));

        entry.rotate_every_days = Some(90);
        entry.created_at = unix_seconds() - 100 * 86_400;
        let shown = rendered(&entry, false);
        assert!(shown.contains("every 90 days"), "{shown}");
        assert!(shown.contains("overdue by 10 day(s)"), "{shown}");

        entry.created_at = unix_seconds() - 80 * 86_400;
        assert!(rendered(&entry, false).contains("in 10 day(s)"));
    }
}
