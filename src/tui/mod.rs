//! The interactive interface.
//!
//! Terminal setup goes through [`ratatui::run`], which installs a panic hook and
//! restores the terminal on the way out — so a crash or a Ctrl-C mid-render
//! leaves your shell usable rather than in raw mode with no echo.

mod detail;
mod generate;
pub mod keymap;
mod list;

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, ListState, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use zeroize::Zeroizing;

use crate::clip;
use crate::keygen::SecureRng;
use crate::search::{Hit, SearchIndex};
use crate::vault::{Entry, Vault, VaultStore};

use generate::GenForm;

/// How long a status line stays up before fading.
const STATUS_TTL: Duration = Duration::from_secs(4);

/// A revealed secret re-masks itself after this long, in case you walk away.
const REVEAL_TTL: Duration = Duration::from_secs(15);

/// How often the loop wakes with no input, to expire the timers above.
const TICK: Duration = Duration::from_millis(250);

pub const ACCENT: Color = Color::Cyan;
pub const DIM: Color = Color::DarkGray;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Search,
    Generate,
    Confirm,
    Help,
}

/// What a pending confirmation would do.
#[derive(Debug, Clone)]
struct Pending {
    id: uuid::Uuid,
    name: String,
}

pub struct App {
    store: VaultStore,
    vault: Vault,
    index: SearchIndex,
    hits: Vec<Hit>,
    list_state: ListState,
    query: String,
    mode: Mode,
    form: GenForm,
    pending: Option<Pending>,
    status: Option<(String, Instant)>,
    revealed_until: Option<Instant>,
    /// What we last put on the clipboard, so it can be cleared without wiping
    /// something the user copied elsewhere in the meantime.
    clipboard: Option<(Zeroizing<String>, Instant)>,
    rng: SecureRng,
    should_quit: bool,
}

/// Opens the vault and runs the interface until the user quits.
pub fn run(store: VaultStore) -> Result<()> {
    let mut app = App::new(store)?;
    ratatui::run(|terminal| app.event_loop(terminal))
}

impl App {
    fn new(store: VaultStore) -> Result<Self> {
        let vault = store.load().context("loading the vault")?;
        let mut index = SearchIndex::build(&vault.entries);
        let hits = index.search("");

        let mut list_state = ListState::default();
        if !hits.is_empty() {
            list_state.select(Some(0));
        }

        Ok(Self {
            store,
            vault,
            index,
            hits,
            list_state,
            query: String::new(),
            mode: Mode::Normal,
            form: GenForm::default(),
            pending: None,
            status: None,
            revealed_until: None,
            clipboard: None,
            rng: SecureRng::new()?,
            should_quit: false,
        })
    }

    fn event_loop(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        while !self.should_quit {
            terminal.draw(|frame| self.draw(frame))?;

            // Poll rather than block so the reveal timeout and the clipboard
            // clear still fire while the user sits idle.
            if event::poll(TICK)? {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => self.on_key(key),
                    _ => {}
                }
            }
            self.tick();
        }

        // Do not leave a secret sitting on the clipboard after quitting.
        self.clear_clipboard();
        Ok(())
    }

    /// Expires the timed states.
    fn tick(&mut self) {
        if let Some((_, at)) = &self.status
            && at.elapsed() > STATUS_TTL
        {
            self.status = None;
        }
        if let Some(until) = self.revealed_until
            && Instant::now() >= until
        {
            self.revealed_until = None;
        }
        if let Some((_, at)) = &self.clipboard
            && at.elapsed() > clip::CLEAR_AFTER
        {
            self.clear_clipboard();
        }
    }

    fn clear_clipboard(&mut self) {
        if let Some((value, _)) = self.clipboard.take() {
            let _ = clip::clear_if_unchanged(value.as_str());
        }
    }

    fn revealed(&self) -> bool {
        self.revealed_until.is_some_and(|t| Instant::now() < t)
    }

    fn selected(&self) -> Option<&Entry> {
        let hit = self.hits.get(self.list_state.selected()?)?;
        self.vault.entries.get(hit.index)
    }

    fn status(&mut self, message: impl Into<String>) {
        self.status = Some((message.into(), Instant::now()));
    }

    /// Re-runs the query and keeps the selection in bounds.
    fn refilter(&mut self) {
        self.hits = self.index.search(&self.query);
        let selection = match self.hits.len() {
            0 => None,
            len => Some(self.list_state.selected().unwrap_or(0).min(len - 1)),
        };
        self.list_state.select(selection);
        // Selecting something else should never carry a reveal over to it.
        self.revealed_until = None;
    }

    fn reload(&mut self) {
        self.index.rebuild(&self.vault.entries);
        self.refilter();
    }

    fn move_selection(&mut self, delta: isize) {
        if self.hits.is_empty() {
            return;
        }
        let last = self.hits.len() - 1;
        let current = self.list_state.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, last as isize) as usize;
        self.list_state.select(Some(next));
        self.revealed_until = None;
    }

    // ---- input -----------------------------------------------------------

    fn on_key(&mut self, key: KeyEvent) {
        // Ctrl-C always exits, in every mode. Muscle memory beats modality.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        match self.mode {
            Mode::Normal => self.on_key_normal(key),
            Mode::Search => self.on_key_search(key),
            Mode::Generate => self.on_key_generate(key),
            Mode::Confirm => self.on_key_confirm(key),
            Mode::Help => {
                self.mode = Mode::Normal;
            }
        }
    }

    fn on_key_normal(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Char('/') => self.mode = Mode::Search,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('n') => {
                self.form.reset();
                self.mode = Mode::Generate;
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('g') | KeyCode::Home => self.move_selection(isize::MIN / 2),
            KeyCode::Char('G') | KeyCode::End => self.move_selection(isize::MAX / 2),
            KeyCode::Char('r') => self.toggle_reveal(),
            KeyCode::Enter | KeyCode::Char('c') => self.copy_secret(),
            KeyCode::Char('y') => self.copy_public(),
            KeyCode::Char('d') => self.begin_delete(),
            _ => {}
        }
    }

    fn on_key_search(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.query.clear();
                self.refilter();
                self.mode = Mode::Normal;
            }
            KeyCode::Enter => self.mode = Mode::Normal,
            KeyCode::Backspace => {
                self.query.pop();
                self.refilter();
            }
            KeyCode::Down => self.move_selection(1),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Char(c) => {
                self.query.push(c);
                self.refilter();
            }
            _ => {}
        }
    }

    fn on_key_generate(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.mode = Mode::Normal,
            KeyCode::Tab => self.form.focus_next(),
            KeyCode::BackTab => self.form.focus_previous(),
            KeyCode::Left => self.form.adjust(-1),
            KeyCode::Right => self.form.adjust(1),
            KeyCode::Backspace => self.form.backspace(),
            KeyCode::Enter => self.submit_form(),
            KeyCode::Char(c) => self.form.push(c),
            _ => {}
        }
    }

    fn on_key_confirm(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => self.confirm_delete(),
            _ => {
                self.pending = None;
                self.mode = Mode::Normal;
            }
        }
    }

    // ---- actions ---------------------------------------------------------

    fn toggle_reveal(&mut self) {
        if self.revealed() {
            self.revealed_until = None;
        } else if self.selected().is_some() {
            self.revealed_until = Some(Instant::now() + REVEAL_TTL);
        }
    }

    fn copy_secret(&mut self) {
        let Some(entry) = self.selected() else { return };
        let name = entry.name.clone();
        let value = Zeroizing::new(entry.secret.expose().to_string());
        let id = entry.id;

        match clip::copy(value.as_str()) {
            Ok(()) => {
                self.clipboard = Some((value, Instant::now()));
                self.status(format!(
                    "copied `{name}` — clears in {}s",
                    clip::CLEAR_AFTER.as_secs()
                ));
                self.vault.touch(id);
                self.persist();
            }
            Err(e) => self.status(format!("clipboard unavailable: {e}")),
        }
    }

    fn copy_public(&mut self) {
        let Some(entry) = self.selected() else { return };
        let Some(public) = entry.public.clone() else {
            self.status("this key has no public half");
            return;
        };
        let name = entry.name.clone();

        match clip::copy(&public) {
            // The public half is not secret, so it is not scheduled for clearing.
            Ok(()) => self.status(format!("copied the public half of `{name}`")),
            Err(e) => self.status(format!("clipboard unavailable: {e}")),
        }
    }

    fn begin_delete(&mut self) {
        if let Some(entry) = self.selected() {
            self.pending = Some(Pending {
                id: entry.id,
                name: entry.name.clone(),
            });
            self.mode = Mode::Confirm;
        }
    }

    fn confirm_delete(&mut self) {
        if let Some(pending) = self.pending.take() {
            self.vault.remove(pending.id);
            self.persist();
            self.reload();
            self.status(format!("deleted `{}`", pending.name));
        }
        self.mode = Mode::Normal;
    }

    fn submit_form(&mut self) {
        let name = self.form.name.trim().to_string();
        if name.is_empty() {
            self.status("give the key a name first");
            return;
        }

        let spec = self.form.spec();
        let generated = match crate::keygen::generate(&mut self.rng, &spec) {
            Ok(generated) => generated,
            Err(e) => {
                self.status(format!("could not generate: {e}"));
                return;
            }
        };

        let entry = match Entry::from_generated(&mut self.rng, name.clone(), &generated) {
            Ok(entry) => entry,
            Err(e) => {
                self.status(format!("could not create: {e}"));
                return;
            }
        };
        let id = entry.id;

        if let Err(e) = self.vault.add(entry) {
            self.status(format!("{e}"));
            return;
        }

        self.persist();
        self.reload();

        // Land on the key that was just made, so it can be copied immediately.
        if let Some(position) = self.hits.iter().position(|hit| {
            self.vault
                .entries
                .get(hit.index)
                .is_some_and(|entry| entry.id == id)
        }) {
            self.list_state.select(Some(position));
        }

        self.mode = Mode::Normal;
        self.status(format!("created `{name}`"));
    }

    fn persist(&mut self) {
        if let Err(e) = self.store.save(&self.vault) {
            self.status(format!("could not save: {e}"));
        }
    }

    // ---- rendering -------------------------------------------------------

    fn draw(&mut self, frame: &mut Frame) {
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        let [left, right] =
            Layout::horizontal([Constraint::Percentage(38), Constraint::Fill(1)]).areas(body);

        self.draw_header(frame, header);
        list::draw(frame, left, self);
        detail::draw(frame, right, self);
        self.draw_footer(frame, footer);

        match self.mode {
            Mode::Generate => self.draw_form(frame, frame.area()),
            Mode::Confirm => self.draw_confirm(frame, frame.area()),
            Mode::Help => self.draw_help(frame, frame.area()),
            _ => {}
        }
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let searching = self.mode == Mode::Search;
        let prompt = if searching || !self.query.is_empty() {
            format!("/ {}{}", self.query, if searching { "▌" } else { "" })
        } else {
            "keyforge — press / to search, n to create".to_string()
        };

        let count = format!("{}/{} ", self.hits.len(), self.vault.len());

        let [left, right] =
            Layout::horizontal([Constraint::Fill(1), Constraint::Length(count.len() as u16)])
                .areas(area);

        let style = if searching {
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(DIM)
        };
        frame.render_widget(Paragraph::new(prompt).style(style), left);
        frame.render_widget(Paragraph::new(count).style(Style::default().fg(DIM)), right);
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        if let Some((message, _)) = &self.status {
            frame.render_widget(
                Paragraph::new(message.as_str()).style(Style::default().fg(ACCENT)),
                area,
            );
            return;
        }

        let bindings = match self.mode {
            Mode::Search => keymap::SEARCH,
            Mode::Generate => keymap::GENERATE,
            Mode::Confirm => keymap::CONFIRM,
            _ => keymap::NORMAL,
        };
        frame.render_widget(
            Paragraph::new(keymap::footer(bindings)).style(Style::default().fg(DIM)),
            area,
        );
    }

    fn draw_form(&self, frame: &mut Frame, area: Rect) {
        let popup = centered(area, 52, 12);
        frame.render_widget(Clear, popup);

        let mut lines = vec![
            Line::from(vec![
                Span::styled("name  ", Style::default().fg(DIM)),
                Span::styled(
                    if self.form.name.is_empty() {
                        "(required)".to_string()
                    } else {
                        self.form.name.clone()
                    },
                    if self.form.name.is_empty() {
                        Style::default().fg(DIM)
                    } else {
                        Style::default().add_modifier(Modifier::BOLD)
                    },
                ),
                Span::styled("▌", Style::default().fg(ACCENT)),
            ]),
            Line::from(""),
        ];

        for (label, value, focused) in self.form.rows() {
            let marker = if focused { "▸ " } else { "  " };
            let style = if focused {
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{marker}{label:<8}"), Style::default().fg(DIM)),
                Span::styled(value, style),
            ]));
        }

        lines.push(Line::from(""));
        lines.push(Line::styled(
            crate::keygen::entropy::describe(self.form.entropy_bits()),
            Style::default().fg(DIM),
        ));

        frame.render_widget(
            Paragraph::new(lines).block(Block::bordered().title(" new key ")),
            popup,
        );
    }

    fn draw_confirm(&self, frame: &mut Frame, area: Rect) {
        let Some(pending) = &self.pending else { return };
        let popup = centered(area, 48, 6);
        frame.render_widget(Clear, popup);

        let lines = vec![
            Line::from(""),
            Line::from(format!("Delete `{}`?", pending.name)),
            Line::styled("This cannot be undone.", Style::default().fg(Color::Red)),
        ];
        frame.render_widget(
            Paragraph::new(lines)
                .block(Block::bordered().title(" confirm "))
                .wrap(Wrap { trim: true }),
            popup,
        );
    }

    fn draw_help(&self, frame: &mut Frame, area: Rect) {
        let popup = centered(area, 44, (keymap::NORMAL.len() + 4) as u16);
        frame.render_widget(Clear, popup);

        let lines: Vec<Line> = keymap::NORMAL
            .iter()
            .map(|binding| {
                Line::from(vec![
                    Span::styled(
                        format!("  {:<10}", binding.keys),
                        Style::default().fg(ACCENT),
                    ),
                    Span::raw(binding.action),
                ])
            })
            .collect();

        frame.render_widget(
            Paragraph::new(lines).block(Block::bordered().title(" keys — any key closes ")),
            popup,
        );
    }
}

/// A centred popup of at most `width` x `height`, clamped to the screen.
fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{Alphabet, GenSpec};

    fn app_with(names: &[&str]) -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.bin"));

        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        for name in names {
            let generated = crate::keygen::generate(
                &mut rng,
                &GenSpec::Random {
                    len: 32,
                    alphabet: Alphabet::Base64Url,
                    exclude_ambiguous: false,
                    prefix: None,
                },
            )
            .unwrap();
            vault
                .add(Entry::from_generated(&mut rng, *name, &generated).unwrap())
                .unwrap();
        }
        store.save(&vault).unwrap();

        let app = App::new(VaultStore::at(dir.path().join("vault.bin"))).unwrap();
        (dir, app)
    }

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    #[test]
    fn opens_with_the_first_entry_selected() {
        let (_dir, app) = app_with(&["alpha", "beta"]);
        assert_eq!(app.hits.len(), 2);
        assert_eq!(app.selected().unwrap().name, "alpha");
    }

    #[test]
    fn an_empty_vault_has_nothing_selected() {
        let (_dir, app) = app_with(&[]);
        assert!(app.selected().is_none());
        assert_eq!(app.list_state.selected(), None);
    }

    #[test]
    fn movement_clamps_at_both_ends() {
        let (_dir, mut app) = app_with(&["a", "b", "c"]);

        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.selected().unwrap().name, "b");

        for _ in 0..10 {
            press(&mut app, KeyCode::Char('j'));
        }
        assert_eq!(app.selected().unwrap().name, "c", "ran off the end");

        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.selected().unwrap().name, "a");
    }

    #[test]
    fn search_filters_and_escape_restores() {
        let (_dir, mut app) = app_with(&["stripe-prod", "stripe-test", "supabase"]);

        press(&mut app, KeyCode::Char('/'));
        assert_eq!(app.mode, Mode::Search);
        for c in "stripe".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert_eq!(app.hits.len(), 2);

        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.hits.len(), 3, "escape should clear the filter");
    }

    #[test]
    fn search_keeps_the_selection_in_bounds() {
        let (_dir, mut app) = app_with(&["aaa", "bbb", "ccc"]);
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.selected().unwrap().name, "ccc");

        // Filter down to one result while the selection points at index 2.
        press(&mut app, KeyCode::Char('/'));
        for c in "aaa".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert_eq!(app.hits.len(), 1);
        assert_eq!(
            app.selected().unwrap().name,
            "aaa",
            "stale selection index survived filtering"
        );
    }

    #[test]
    fn reveal_toggles_and_resets_when_the_selection_moves() {
        let (_dir, mut app) = app_with(&["one", "two"]);
        assert!(!app.revealed());

        press(&mut app, KeyCode::Char('r'));
        assert!(app.revealed());

        press(&mut app, KeyCode::Char('j'));
        assert!(!app.revealed(), "a revealed secret followed the cursor");
    }

    #[test]
    fn deleting_asks_first() {
        let (_dir, mut app) = app_with(&["doomed", "safe"]);

        press(&mut app, KeyCode::Char('d'));
        assert_eq!(app.mode, Mode::Confirm);

        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.vault.len(), 2, "cancelling still deleted");

        press(&mut app, KeyCode::Char('d'));
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.vault.len(), 1);
        assert_eq!(app.hits.len(), 1);
        assert_eq!(app.selected().unwrap().name, "safe");
    }

    #[test]
    fn a_delete_survives_a_reload_from_disk() {
        let (dir, mut app) = app_with(&["doomed", "safe"]);
        press(&mut app, KeyCode::Char('d'));
        press(&mut app, KeyCode::Char('y'));

        let reopened = VaultStore::at(dir.path().join("vault.bin")).load().unwrap();
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.entries[0].name, "safe");
    }

    #[test]
    fn the_generator_form_creates_and_selects_a_key() {
        let (_dir, mut app) = app_with(&["existing"]);

        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.mode, Mode::Generate);
        for c in "brand-new".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.vault.len(), 2);
        assert_eq!(
            app.selected().unwrap().name,
            "brand-new",
            "should land on the key just created"
        );
    }

    #[test]
    fn the_form_refuses_a_nameless_key() {
        let (_dir, mut app) = app_with(&[]);
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Generate, "should stay in the form");
        assert!(app.vault.is_empty());
        assert!(app.status.as_ref().unwrap().0.contains("name"));
    }

    #[test]
    fn the_form_reports_a_duplicate_name_instead_of_saving() {
        let (_dir, mut app) = app_with(&["taken"]);
        press(&mut app, KeyCode::Char('n'));
        for c in "taken".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.vault.len(), 1);
        assert!(app.status.as_ref().unwrap().0.contains("already exists"));
    }

    #[test]
    fn quitting_works_from_normal_mode_and_ctrl_c_anywhere() {
        let (_dir, mut app) = app_with(&["a"]);
        press(&mut app, KeyCode::Char('q'));
        assert!(app.should_quit);

        let (_dir, mut app) = app_with(&["a"]);
        press(&mut app, KeyCode::Char('/'));
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit, "ctrl-c should exit from search mode too");
    }

    #[test]
    fn help_opens_and_any_key_closes_it() {
        let (_dir, mut app) = app_with(&["a"]);
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.mode, Mode::Help);
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.mode, Mode::Normal);
    }

    #[test]
    fn status_messages_expire() {
        let (_dir, mut app) = app_with(&["a"]);
        app.status("something happened");
        assert!(app.status.is_some());

        app.status = Some(("stale".into(), Instant::now() - STATUS_TTL * 2));
        app.tick();
        assert!(app.status.is_none());
    }

    #[test]
    fn a_reveal_expires_on_its_own() {
        let (_dir, mut app) = app_with(&["a"]);
        press(&mut app, KeyCode::Char('r'));
        assert!(app.revealed());

        app.revealed_until = Some(Instant::now() - Duration::from_secs(1));
        app.tick();
        assert!(!app.revealed());
    }

    #[test]
    fn centered_popup_fits_inside_a_tiny_terminal() {
        // Popups must never be given a rect larger than the screen, or ratatui
        // panics on out-of-bounds writes.
        let screen = Rect::new(0, 0, 10, 3);
        let popup = centered(screen, 52, 12);
        assert!(popup.width <= screen.width && popup.height <= screen.height);
        assert!(popup.right() <= screen.right() && popup.bottom() <= screen.bottom());
    }
}
