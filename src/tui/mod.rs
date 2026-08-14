//! The interactive interface.
//!
//! Terminal setup goes through [`ratatui::run`], which installs a panic hook and
//! restores the terminal on the way out — so a crash or a Ctrl-C mid-render
//! leaves your shell usable rather than in raw mode with no echo.

mod detail;
mod generate;
pub mod keymap;
mod list;
mod rotate_form;
mod secret_form;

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
use rotate_form::RotateForm;
use secret_form::SecretForm;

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
    /// Store a credential issued somewhere else.
    Add,
    /// Supply a replacement value for an entry that came from somewhere else.
    Roll,
    /// Read the value kept from before the last roll.
    Previous,
    /// Set or clear the rotation reminder.
    Rotate,
    Confirm,
    Help,
}

/// What a pending confirmation would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingAction {
    Delete,
    /// Discard the retained previous value.
    Forget,
    /// Regenerate from the stored recipe.
    Roll,
}

/// What a pending confirmation would do, and to which entry.
#[derive(Debug, Clone)]
struct Pending {
    id: uuid::Uuid,
    name: String,
    action: PendingAction,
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
    secret_form: SecretForm,
    rotate_form: RotateForm,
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
            secret_form: SecretForm::adding(),
            rotate_form: RotateForm::for_entry("", None),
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
            // A retired secret is on screen only while it is revealed, so the
            // same timer that re-masks a current secret closes this overlay.
            if self.mode == Mode::Previous {
                self.mode = Mode::Normal;
            }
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
            Mode::Add | Mode::Roll => self.on_key_secret_form(key),
            Mode::Previous => self.on_key_previous(key),
            Mode::Rotate => self.on_key_rotate(key),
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
            KeyCode::Char('a') => {
                self.secret_form = SecretForm::adding();
                self.mode = Mode::Add;
            }
            KeyCode::Char('R') => self.begin_roll(),
            KeyCode::Char('p') => self.open_previous(),
            KeyCode::Char('t') => self.begin_rotate(),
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

    fn on_key_secret_form(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => {
                // Drops the typed secret with the form.
                self.secret_form = SecretForm::adding();
                self.mode = Mode::Normal;
            }
            KeyCode::Tab => self.secret_form.focus_next(),
            KeyCode::BackTab => self.secret_form.focus_previous(),
            KeyCode::Left => self.secret_form.adjust(-1),
            KeyCode::Right => self.secret_form.adjust(1),
            KeyCode::Backspace => self.secret_form.backspace(),
            KeyCode::Char('u') if ctrl => self.secret_form.clear_focused(),
            KeyCode::Enter => self.submit_secret_form(),
            KeyCode::Char(c) if !ctrl => self.secret_form.push(c),
            _ => {}
        }
    }

    fn on_key_previous(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('p') | KeyCode::Char('q') => {
                self.revealed_until = None;
                self.mode = Mode::Normal;
            }
            KeyCode::Char('r') => self.toggle_reveal(),
            KeyCode::Char('c') => self.copy_previous(),
            KeyCode::Char('f') => self.begin_forget(),
            _ => {}
        }
    }

    fn on_key_rotate(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.mode = Mode::Normal,
            KeyCode::Left => self.rotate_form.adjust(-1),
            KeyCode::Right => self.rotate_form.adjust(1),
            KeyCode::Char('0') => self.rotate_form.clear(),
            KeyCode::Enter => self.save_rotation(),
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
            KeyCode::Char('y') | KeyCode::Char('Y') => self.confirm_pending(),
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
        self.ask(PendingAction::Delete);
    }

    fn begin_forget(&mut self) {
        if self.selected().is_some_and(|e| e.previous.is_some()) {
            self.ask(PendingAction::Forget);
        }
    }

    /// Shift-R. Regenerating opens a confirmation rather than acting straight
    /// away — `r` right next to it is reveal, and a mistimed shift should not
    /// silently replace a live credential. An external entry has no recipe to
    /// regenerate from, so it goes to the paste form instead.
    fn begin_roll(&mut self) {
        let Some(entry) = self.selected() else { return };

        if entry.origin == crate::vault::Origin::External {
            self.secret_form = SecretForm::rolling(&entry.name, entry.kind);
            self.mode = Mode::Roll;
            return;
        }

        if let Err(e) = entry.recipe() {
            self.status(format!("{e}"));
            return;
        }
        self.ask(PendingAction::Roll);
    }

    fn ask(&mut self, action: PendingAction) {
        if let Some(entry) = self.selected() {
            self.pending = Some(Pending {
                id: entry.id,
                name: entry.name.clone(),
                action,
            });
            self.mode = Mode::Confirm;
        }
    }

    fn confirm_pending(&mut self) {
        self.mode = Mode::Normal;
        let Some(pending) = self.pending.take() else {
            return;
        };

        match pending.action {
            PendingAction::Delete => {
                self.vault.remove(pending.id);
                self.persist();
                self.reload();
                self.status(format!("deleted `{}`", pending.name));
            }
            PendingAction::Forget => {
                if let Some(entry) = self.vault.by_id_mut(pending.id) {
                    entry.forget_previous();
                }
                self.persist();
                self.status(format!("forgot the previous value of `{}`", pending.name));
            }
            PendingAction::Roll => self.roll_generated(pending.id, &pending.name),
        }
    }

    fn roll_generated(&mut self, id: uuid::Uuid, name: &str) {
        // Cloned so the immutable borrow ends before `by_id_mut` below; the
        // recipe is also not `Copy`, since an alphabet can be a custom string.
        let spec = match self.vault.by_id(id).map(|e| e.recipe().cloned()) {
            Some(Ok(spec)) => spec,
            Some(Err(e)) => return self.status(format!("{e}")),
            None => return,
        };

        let generated = match crate::keygen::generate(&mut self.rng, &spec) {
            Ok(generated) => generated,
            Err(e) => return self.status(format!("could not generate: {e}")),
        };

        let Some(entry) = self.vault.by_id_mut(id) else {
            return;
        };
        if let Err(e) = entry.roll_to_generated(&generated, true) {
            return self.status(format!("{e}"));
        }

        self.persist();
        self.reload();
        self.select(id);
        self.status(format!("rolled `{name}` — press p for the previous value"));
    }

    fn submit_secret_form(&mut self) {
        let secret = match self.secret_form.submit() {
            Ok(secret) => zeroize::Zeroizing::new(secret.to_string()),
            Err(e) => return self.status(e.message()),
        };

        let id = match self.mode {
            Mode::Roll => {
                let Some(id) = self.selected().map(|e| e.id) else {
                    return;
                };
                let Some(entry) = self.vault.by_id_mut(id) else {
                    return;
                };
                if let Err(e) = entry.roll_to_external(secret.as_str(), None, true) {
                    return self.status(format!("{e}"));
                }
                id
            }
            _ => {
                let name = self.secret_form.name.trim().to_string();
                let entry = match Entry::from_external(
                    &mut self.rng,
                    name,
                    self.secret_form.kind(),
                    secret.as_str(),
                    None,
                ) {
                    Ok(entry) => entry,
                    Err(e) => return self.status(format!("{e}")),
                };
                let id = entry.id;
                if let Err(e) = self.vault.add(entry) {
                    return self.status(format!("{e}"));
                }
                id
            }
        };

        let rolled = self.mode == Mode::Roll;
        let name = self
            .vault
            .by_id(id)
            .map(|e| e.name.clone())
            .unwrap_or_default();

        self.persist();
        self.reload();
        self.select(id);

        // Drops the typed secret and its confirmation.
        self.secret_form = SecretForm::adding();
        self.mode = Mode::Normal;
        self.status(if rolled {
            format!("rolled `{name}` — press p for the previous value")
        } else {
            format!("stored `{name}`")
        });
    }

    fn open_previous(&mut self) {
        let Some(entry) = self.selected() else { return };
        if entry.previous.is_none() {
            self.status("this key has no previous value");
            return;
        }
        // Reuses the reveal timer, so a retired secret gets the same
        // walk-away protection as a current one and `tick` closes the overlay
        // when it expires.
        self.revealed_until = None;
        self.mode = Mode::Previous;
    }

    fn copy_previous(&mut self) {
        let Some(entry) = self.selected() else { return };
        let Some(previous) = &entry.previous else {
            return;
        };
        let name = entry.name.clone();
        let value = Zeroizing::new(previous.secret.expose().to_string());

        match clip::copy(value.as_str()) {
            Ok(()) => {
                // Scheduled for clearing like any other secret — a retired value
                // is still live somewhere until the user has finished cutting
                // over, so it must not sit on the clipboard indefinitely.
                self.clipboard = Some((value, Instant::now()));
                self.status(format!(
                    "copied the previous value of `{name}` — clears in {}s",
                    clip::CLEAR_AFTER.as_secs()
                ));
            }
            Err(e) => self.status(format!("clipboard unavailable: {e}")),
        }
    }

    fn begin_rotate(&mut self) {
        if let Some(entry) = self.selected() {
            self.rotate_form = RotateForm::for_entry(&entry.name, entry.rotate_every_days);
            self.mode = Mode::Rotate;
        }
    }

    fn save_rotation(&mut self) {
        let Some(id) = self.selected().map(|e| e.id) else {
            self.mode = Mode::Normal;
            return;
        };
        let days = self.rotate_form.days();
        let label = self.rotate_form.label();

        if let Some(entry) = self.vault.by_id_mut(id) {
            // Deliberately does not touch `rotated_at`: changing when to be
            // reminded is not the same as changing the value.
            entry.rotate_every_days = days;
        }
        self.persist();
        self.mode = Mode::Normal;
        self.status(format!("`{}` — {label}", self.rotate_form.name));
    }

    /// Moves the cursor to a given entry, if it is in the current results.
    fn select(&mut self, id: uuid::Uuid) {
        if let Some(position) = self.hits.iter().position(|hit| {
            self.vault
                .entries
                .get(hit.index)
                .is_some_and(|entry| entry.id == id)
        }) {
            self.list_state.select(Some(position));
        }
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
        self.select(id);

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

        // Written out rather than caught by a `_ =>` arm, so a mode added later
        // without an overlay fails to compile instead of silently drawing
        // nothing. Same reasoning in `draw_footer`.
        match self.mode {
            Mode::Generate => self.draw_form(frame, frame.area()),
            Mode::Add | Mode::Roll => self.draw_secret_form(frame, frame.area()),
            Mode::Previous => self.draw_previous(frame, frame.area()),
            Mode::Rotate => self.draw_rotate(frame, frame.area()),
            Mode::Confirm => self.draw_confirm(frame, frame.area()),
            Mode::Help => self.draw_help(frame, frame.area()),
            Mode::Normal | Mode::Search => {}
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
            Mode::Add => keymap::ADD,
            Mode::Roll => keymap::ROLL,
            Mode::Previous => keymap::PREVIOUS,
            Mode::Rotate => keymap::ROTATE,
            Mode::Confirm => keymap::CONFIRM,
            Mode::Normal | Mode::Help => keymap::NORMAL,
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

    fn draw_secret_form(&self, frame: &mut Frame, area: Rect) {
        let popup = centered(area, 52, 11);
        frame.render_widget(Clear, popup);

        let mut lines = vec![Line::styled(
            if self.mode == Mode::Roll {
                "Paste the replacement issued to you."
            } else {
                "Store a credential issued somewhere else."
            },
            Style::default().fg(DIM),
        )];
        lines.push(Line::from(""));

        for (label, value, focused) in self.secret_form.rows() {
            let marker = if focused { "▸ " } else { "  " };
            let style = if focused {
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{marker}{label:<8}"), Style::default().fg(DIM)),
                Span::styled(value, style),
                Span::styled(if focused { "▌" } else { "" }, Style::default().fg(ACCENT)),
            ]));
        }

        lines.push(Line::from(""));
        lines.push(Line::styled(
            "nothing is echoed — its length is not shown either",
            Style::default().fg(DIM),
        ));

        let title = if self.mode == Mode::Roll {
            " roll — paste "
        } else {
            " add existing key "
        };
        frame.render_widget(
            Paragraph::new(lines).block(Block::bordered().title(title)),
            popup,
        );
    }

    fn draw_previous(&self, frame: &mut Frame, area: Rect) {
        let Some(entry) = self.selected() else { return };
        let Some(previous) = &entry.previous else {
            return;
        };
        let popup = centered(area, 64, 10);
        frame.render_widget(Clear, popup);

        let mut lines = vec![
            Line::styled(
                entry.name.clone(),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Line::styled(
                format!("retired {}", crate::vault::format_date(previous.retired_at)),
                Style::default().fg(DIM),
            ),
            Line::from(""),
        ];

        if self.revealed() {
            lines.push(Line::styled(
                previous.secret.expose().to_string(),
                Style::default().add_modifier(Modifier::BOLD),
            ));
        } else {
            lines.push(Line::from(vec![
                Span::raw(previous.secret.masked()),
                Span::styled("   press r to reveal", Style::default().fg(DIM)),
            ]));
        }

        if let Some(public) = &previous.public {
            lines.push(Line::from(""));
            lines.push(Line::styled("public", Style::default().fg(DIM)));
            lines.push(Line::raw(public.clone()));
        }

        lines.push(Line::from(""));
        lines.push(Line::styled(
            "keep this only until the old credential is revoked",
            Style::default().fg(DIM),
        ));

        frame.render_widget(
            Paragraph::new(lines)
                .block(Block::bordered().title(" previous value "))
                .wrap(Wrap { trim: false }),
            popup,
        );
    }

    fn draw_rotate(&self, frame: &mut Frame, area: Rect) {
        let popup = centered(area, 48, 8);
        frame.render_widget(Clear, popup);

        let lines = vec![
            Line::styled(
                format!("Remind me to rotate `{}`", self.rotate_form.name),
                Style::default().fg(DIM),
            ),
            Line::from(""),
            Line::from(vec![
                Span::styled("  ◂  ", Style::default().fg(DIM)),
                Span::styled(
                    self.rotate_form.label(),
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled("  ▸", Style::default().fg(DIM)),
            ]),
            Line::from(""),
            Line::styled(
                "counted from when the value was last set",
                Style::default().fg(DIM),
            ),
        ];

        frame.render_widget(
            Paragraph::new(lines).block(Block::bordered().title(" rotate every ")),
            popup,
        );
    }

    fn draw_confirm(&self, frame: &mut Frame, area: Rect) {
        let Some(pending) = &self.pending else { return };
        let popup = centered(area, 52, 6);
        frame.render_widget(Clear, popup);

        let (question, caveat, tone) = match pending.action {
            PendingAction::Delete => (
                format!("Delete `{}`?", pending.name),
                "This cannot be undone.",
                Color::Red,
            ),
            PendingAction::Forget => (
                format!("Forget the previous value of `{}`?", pending.name),
                "This cannot be undone.",
                Color::Red,
            ),
            PendingAction::Roll => (
                format!("Roll `{}`?", pending.name),
                "The current value is kept — press p to read it.",
                DIM,
            ),
        };

        let lines = vec![
            Line::from(""),
            Line::from(question),
            Line::styled(caveat, Style::default().fg(tone)),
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

    /// Types a value into the focused field of the secret form.
    fn type_into(app: &mut App, value: &str) {
        for c in value.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    #[test]
    fn adding_an_external_secret_requires_a_matching_confirmation() {
        let (_dir, mut app) = app_with(&[]);

        press(&mut app, KeyCode::Char('a'));
        assert_eq!(app.mode, Mode::Add);

        type_into(&mut app, "gh-pat");
        press(&mut app, KeyCode::Tab); // kind
        press(&mut app, KeyCode::Tab); // secret
        type_into(&mut app, "ghp_secret");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Add, "an unconfirmed secret was stored");
        assert!(app.vault.is_empty());
        assert!(app.status.as_ref().unwrap().0.contains("did not match"));

        press(&mut app, KeyCode::Tab); // confirm
        type_into(&mut app, "ghp_secret");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.vault.len(), 1);
        let entry = app.selected().unwrap();
        assert_eq!(entry.name, "gh-pat");
        assert_eq!(entry.origin, crate::vault::Origin::External);
        assert_eq!(entry.secret.expose(), "ghp_secret");
    }

    #[test]
    fn cancelling_the_add_form_keeps_nothing() {
        let (_dir, mut app) = app_with(&[]);
        press(&mut app, KeyCode::Char('a'));
        type_into(&mut app, "half-typed");
        press(&mut app, KeyCode::Esc);

        assert_eq!(app.mode, Mode::Normal);
        assert!(app.vault.is_empty());
        assert!(
            app.secret_form.name.is_empty(),
            "the form kept its contents"
        );
    }

    #[test]
    fn shift_r_opens_a_confirmation_rather_than_rolling_immediately() {
        // `r` is reveal and sits right next to it. A mistimed shift must not
        // silently replace a live credential.
        let (_dir, mut app) = app_with(&["stripe-prod"]);
        let before = app.selected().unwrap().secret.expose().to_string();

        press(&mut app, KeyCode::Char('R'));
        assert_eq!(app.mode, Mode::Confirm);
        assert_eq!(app.selected().unwrap().secret.expose(), before);

        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(
            app.selected().unwrap().secret.expose(),
            before,
            "cancelling still rolled"
        );
    }

    #[test]
    fn rolling_from_the_tui_keeps_the_selection_on_the_same_entry() {
        let (_dir, mut app) = app_with(&["alpha", "beta", "gamma"]);
        press(&mut app, KeyCode::Char('j')); // -> beta
        let (id, before) = {
            let entry = app.selected().unwrap();
            (entry.id, entry.secret.expose().to_string())
        };

        press(&mut app, KeyCode::Char('R'));
        press(&mut app, KeyCode::Char('y'));

        assert_eq!(app.mode, Mode::Normal);
        let entry = app.selected().unwrap();
        assert_eq!(entry.id, id, "the cursor moved off the key that was rolled");
        assert_eq!(entry.name, "beta");
        assert_ne!(entry.secret.expose(), before);
        assert_eq!(entry.previous.as_ref().unwrap().secret.expose(), before);
        assert_eq!(app.vault.len(), 3, "a roll is not a create");
    }

    #[test]
    fn rolling_an_external_entry_asks_for_the_replacement() {
        // keyforge cannot reissue somebody else's credential, so this path goes
        // to the paste form instead of a confirmation.
        let (_dir, mut app) = app_with(&[]);
        let mut rng = SecureRng::new().unwrap();
        let entry = Entry::from_external(
            &mut rng,
            "gh-pat",
            crate::keygen::KeyKind::Random,
            "old",
            None,
        )
        .unwrap();
        app.vault.add(entry).unwrap();
        app.reload();

        press(&mut app, KeyCode::Char('R'));
        assert_eq!(app.mode, Mode::Roll);
        assert!(app.secret_form.name_locked, "a roll must not rename");
        assert!(app.secret_form.kind_locked);

        type_into(&mut app, "new-value");
        press(&mut app, KeyCode::Tab);
        type_into(&mut app, "new-value");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Normal);
        let entry = app.selected().unwrap();
        assert_eq!(entry.name, "gh-pat");
        assert_eq!(entry.secret.expose(), "new-value");
        assert_eq!(entry.previous.as_ref().unwrap().secret.expose(), "old");
    }

    #[test]
    fn the_previous_overlay_never_opens_for_an_entry_without_one() {
        let (_dir, mut app) = app_with(&["fresh"]);
        press(&mut app, KeyCode::Char('p'));

        assert_eq!(app.mode, Mode::Normal);
        assert!(app.status.as_ref().unwrap().0.contains("no previous value"));
    }

    #[test]
    fn the_previous_overlay_opens_masked_and_closes_when_the_reveal_expires() {
        let (_dir, mut app) = app_with(&["key"]);
        press(&mut app, KeyCode::Char('R'));
        press(&mut app, KeyCode::Char('y'));

        press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.mode, Mode::Previous);
        assert!(!app.revealed(), "a retired secret should not open revealed");

        press(&mut app, KeyCode::Char('r'));
        assert!(app.revealed());

        // The same walk-away timer that re-masks a current secret takes the
        // retired one off the screen entirely.
        app.revealed_until = Some(Instant::now() - Duration::from_secs(1));
        app.tick();
        assert!(!app.revealed());
        assert_eq!(app.mode, Mode::Normal);
    }

    #[test]
    fn forgetting_the_previous_value_asks_first() {
        let (_dir, mut app) = app_with(&["key"]);
        press(&mut app, KeyCode::Char('R'));
        press(&mut app, KeyCode::Char('y'));
        let retired = app
            .selected()
            .unwrap()
            .previous
            .as_ref()
            .unwrap()
            .secret
            .expose()
            .to_string();

        press(&mut app, KeyCode::Char('p'));
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.mode, Mode::Confirm);

        press(&mut app, KeyCode::Char('n'));
        assert_eq!(
            app.selected()
                .unwrap()
                .previous
                .as_ref()
                .unwrap()
                .secret
                .expose(),
            retired,
            "cancelling still forgot it"
        );

        press(&mut app, KeyCode::Char('p'));
        press(&mut app, KeyCode::Char('f'));
        press(&mut app, KeyCode::Char('y'));
        assert!(app.selected().unwrap().previous.is_none());
    }

    #[test]
    fn the_rotate_picker_saves_and_clears_an_interval() {
        let (_dir, mut app) = app_with(&["key"]);
        assert!(app.selected().unwrap().rotate_every_days.is_none());

        press(&mut app, KeyCode::Char('t'));
        assert_eq!(app.mode, Mode::Rotate);
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.selected().unwrap().rotate_every_days, Some(7));

        press(&mut app, KeyCode::Char('t'));
        press(&mut app, KeyCode::Char('0'));
        press(&mut app, KeyCode::Enter);
        assert!(app.selected().unwrap().rotate_every_days.is_none());
    }

    #[test]
    fn a_rotation_interval_survives_a_reload_from_disk() {
        let (dir, mut app) = app_with(&["key"]);
        press(&mut app, KeyCode::Char('t'));
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);

        let reopened = VaultStore::at(dir.path().join("vault.bin")).load().unwrap();
        assert_eq!(reopened.entries[0].rotate_every_days, Some(7));
    }

    #[test]
    fn every_mode_is_reachable_and_leavable_with_escape() {
        // The compile-time half of this is the exhaustive `match self.mode` in
        // `draw` and `draw_footer`; this is the behavioural half.
        let (_dir, mut app) = app_with(&["key"]);
        press(&mut app, KeyCode::Char('R'));
        press(&mut app, KeyCode::Char('y')); // give it a previous value

        for (key, mode) in [
            (KeyCode::Char('/'), Mode::Search),
            (KeyCode::Char('n'), Mode::Generate),
            (KeyCode::Char('a'), Mode::Add),
            (KeyCode::Char('p'), Mode::Previous),
            (KeyCode::Char('t'), Mode::Rotate),
            (KeyCode::Char('d'), Mode::Confirm),
        ] {
            press(&mut app, key);
            assert_eq!(app.mode, mode, "{key:?} did not open {mode:?}");
            press(&mut app, KeyCode::Esc);
            assert_eq!(app.mode, Mode::Normal, "escape did not leave {mode:?}");
        }
        assert_eq!(app.vault.len(), 1, "a tour of the modes changed something");
    }

    /// Renders one frame at a given size and returns it as text.
    ///
    /// ratatui panics on an out-of-bounds write, so simply getting through
    /// `draw` is most of what this asserts.
    fn render(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();

        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn every_mode_draws_without_panicking_at_any_size() {
        // No test called `draw` at all before this one — the mode machine was
        // covered and the rendering was not. Every overlay is a fixed-size
        // popup, and ratatui panics rather than clips when a widget is handed a
        // rect larger than the screen.
        let modes = [
            KeyCode::Char('/'),
            KeyCode::Char('n'),
            KeyCode::Char('a'),
            KeyCode::Char('p'),
            KeyCode::Char('t'),
            KeyCode::Char('d'),
            KeyCode::Char('?'),
        ];

        // 6x2 is smaller than any popup and smaller than the header, body and
        // footer the layout wants; 200x60 is a maximised window.
        for (width, height) in [(6, 2), (20, 6), (80, 24), (200, 60)] {
            let (_dir, mut app) = app_with(&["alpha", "beta"]);
            press(&mut app, KeyCode::Char('R'));
            press(&mut app, KeyCode::Char('y')); // give it a previous value

            render(&mut app, width, height);
            for key in modes {
                press(&mut app, key);
                render(&mut app, width, height);
                press(&mut app, KeyCode::Esc);
            }
        }
    }

    #[test]
    fn an_overdue_key_is_marked_in_the_list() {
        let (_dir, mut app) = app_with(&["fine", "stale"]);
        let id = app.vault.by_name("stale").unwrap().id;
        {
            let entry = app.vault.by_id_mut(id).unwrap();
            entry.rotate_every_days = Some(30);
            entry.created_at = crate::vault::unix_seconds() - 400 * 86_400;
        }

        let screen = render(&mut app, 60, 12);
        let stale = screen
            .lines()
            .find(|line| line.contains("stale"))
            .expect("the entry should be listed");
        let fine = screen
            .lines()
            .find(|line| line.contains("fine"))
            .expect("the entry should be listed");

        assert!(stale.contains('!'), "overdue key not marked: {stale:?}");
        assert!(
            !fine.contains('!'),
            "a key that is fine was marked: {fine:?}"
        );
    }

    #[test]
    fn the_detail_pane_never_renders_a_retired_secret() {
        // The same promise `detail::lines` is tested for, asserted against what
        // actually reaches the screen.
        let (_dir, mut app) = app_with(&["key"]);
        let before = app.selected().unwrap().secret.expose().to_string();
        press(&mut app, KeyCode::Char('R'));
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Char('r')); // reveal the current one

        let screen = render(&mut app, 120, 30);
        assert!(
            !screen.contains(&before),
            "a retired secret reached the screen"
        );
        assert!(screen.contains("previous"), "{screen}");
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
