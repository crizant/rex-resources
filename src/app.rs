use std::cmp::Ordering;
use std::collections::HashSet;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use crate::config::{Config, SortField, ViewMode};
use crate::resources::{MonitorSnapshot, PaneMetrics, PaneStatus, ProcessNode, SessionMetrics};

const NOTICE_TTL: Duration = Duration::from_secs(4);
const MOUSE_SCROLL_STEP: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Asc,
    Desc,
}

impl SortOrder {
    pub fn toggle(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }

    pub fn arrow(self) -> &'static str {
        match self {
            Self::Asc => "↑",
            Self::Desc => "↓",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RexState {
    Connecting,
    Connected,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RowId {
    Session(String),
    Pane(String),
    Process {
        block_id: String,
        pid: u32,
        start_time: u64,
    },
}

#[derive(Debug, Clone)]
pub enum RowKind {
    Session {
        session_id: String,
        label: String,
        pane_count: usize,
        top_process: String,
        expanded: bool,
        expandable: bool,
    },
    Pane {
        block_id: String,
        session_label: String,
        pane_label: String,
        foreground_process: String,
        status: PaneStatus,
        is_focused: bool,
        in_session_tree: bool,
        expanded: bool,
        expandable: bool,
    },
    Process {
        pid: u32,
        name: String,
        tree_prefix: String,
        is_foreground: bool,
    },
}

#[derive(Debug, Clone)]
pub struct VisibleRow {
    pub id: RowId,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub process_count: Option<usize>,
    pub kind: RowKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpTarget {
    pub session_id: String,
    pub window_id: Option<String>,
    pub block_id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    None,
    Quit,
    Jump(JumpTarget),
    SetPaused(bool),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LayoutHits {
    pub tab_panes: Rect,
    pub tab_sessions: Rect,
    pub table_rows: Rect,
}

pub struct App {
    pub snapshot: MonitorSnapshot,
    pub rex_state: RexState,
    pub view: ViewMode,
    pub sort_field: SortField,
    pub sort_order: SortOrder,
    pub filter: String,
    pub filter_editing: bool,
    pub paused: bool,
    pub show_help: bool,
    pub should_quit: bool,
    pub refresh_interval_ms: u64,
    pub selected: Option<RowId>,
    pub selected_index: usize,
    pub scroll_offset: usize,
    pub viewport_height: usize,
    pub expanded_panes: HashSet<String>,
    pub expanded_sessions: HashSet<String>,
    pub visible_rows: Vec<VisibleRow>,
    pub status_notice: Option<(String, Instant)>,
    pub last_sample_at: Option<Instant>,
    pub hits: LayoutHits,
    pub dirty: bool,
}

impl App {
    pub fn new(config: &Config) -> Self {
        let sort_order = match config.default_sort {
            SortField::Name => SortOrder::Asc,
            SortField::Cpu | SortField::Memory => SortOrder::Desc,
        };
        let status_notice = config
            .warning
            .clone()
            .map(|msg| (msg, Instant::now() + NOTICE_TTL));
        Self {
            snapshot: MonitorSnapshot::default(),
            rex_state: RexState::Connecting,
            view: config.default_view,
            sort_field: config.default_sort,
            sort_order,
            filter: String::new(),
            filter_editing: false,
            paused: false,
            show_help: false,
            should_quit: false,
            refresh_interval_ms: config.refresh_interval_ms,
            selected: None,
            selected_index: 0,
            scroll_offset: 0,
            viewport_height: 16,
            expanded_panes: HashSet::new(),
            expanded_sessions: HashSet::new(),
            visible_rows: Vec::new(),
            status_notice,
            last_sample_at: None,
            hits: LayoutHits::default(),
            dirty: true,
        }
    }

    pub fn set_notice(&mut self, msg: impl Into<String>) {
        self.status_notice = Some((msg.into(), Instant::now() + NOTICE_TTL));
        self.dirty = true;
    }

    pub fn expire_notice(&mut self, now: Instant) {
        if let Some((_, expires_at)) = &self.status_notice {
            if now >= *expires_at {
                self.status_notice = None;
                self.dirty = true;
            }
        }
    }

    pub fn set_rex_state(&mut self, state: RexState) {
        if self.rex_state != state {
            self.rex_state = state;
            self.dirty = true;
        }
    }

    pub fn apply_snapshot(&mut self, snapshot: MonitorSnapshot) {
        let live_panes: HashSet<&str> =
            snapshot.panes.iter().map(|p| p.block_id.as_str()).collect();
        let live_sessions: HashSet<&str> = snapshot
            .sessions
            .iter()
            .map(|s| s.session_id.as_str())
            .collect();

        self.expanded_panes
            .retain(|id| live_panes.contains(id.as_str()));
        self.expanded_sessions
            .retain(|id| live_sessions.contains(id.as_str()));

        self.snapshot = snapshot;
        self.last_sample_at = Some(Instant::now());
        self.rebuild_rows();
        self.dirty = true;
    }

    pub fn set_viewport_height(&mut self, height: usize) {
        let h = height.max(1);
        if self.viewport_height != h {
            self.viewport_height = h;
            self.ensure_selected_visible();
        }
    }

    pub fn rebuild_rows(&mut self) {
        let needle = self.filter.trim().to_ascii_lowercase();
        let mut rows = Vec::new();

        match self.view {
            ViewMode::Panes => {
                let mut panes: Vec<&PaneMetrics> = self
                    .snapshot
                    .panes
                    .iter()
                    .filter(|p| needle.is_empty() || pane_matches(p, &needle))
                    .collect();
                sort_panes(&mut panes, self.sort_field, self.sort_order);

                for pane in panes {
                    let expanded = self.expanded_panes.contains(&pane.block_id);
                    let expandable = !pane.tree.is_empty();
                    rows.push(VisibleRow {
                        id: RowId::Pane(pane.block_id.clone()),
                        cpu_percent: pane.cpu_percent,
                        rss_bytes: pane.rss_bytes,
                        process_count: Some(pane.process_count),
                        kind: RowKind::Pane {
                            block_id: pane.block_id.clone(),
                            session_label: pane.session_label.clone(),
                            pane_label: pane.label.clone(),
                            foreground_process: pane.foreground_process.clone(),
                            status: pane.status,
                            is_focused: pane.is_focused,
                            in_session_tree: false,
                            expanded,
                            expandable,
                        },
                    });
                    if expanded {
                        append_process_rows(&mut rows, &pane.block_id, &pane.tree, "");
                    }
                }
            }
            ViewMode::Sessions => {
                let mut sessions: Vec<&SessionMetrics> = self
                    .snapshot
                    .sessions
                    .iter()
                    .filter(|s| needle.is_empty() || session_matches(s, &needle))
                    .collect();
                sort_sessions(&mut sessions, self.sort_field, self.sort_order);

                for session in sessions {
                    let expanded = self.expanded_sessions.contains(&session.session_id);
                    let matching_panes: Vec<&PaneMetrics> = session
                        .panes
                        .iter()
                        .filter(|p| {
                            needle.is_empty()
                                || session.label.to_ascii_lowercase().contains(&needle)
                                || pane_matches(p, &needle)
                        })
                        .collect();
                    let expandable = !matching_panes.is_empty();

                    rows.push(VisibleRow {
                        id: RowId::Session(session.session_id.clone()),
                        cpu_percent: session.cpu_percent,
                        rss_bytes: session.rss_bytes,
                        process_count: Some(session.process_count),
                        kind: RowKind::Session {
                            session_id: session.session_id.clone(),
                            label: session.label.clone(),
                            pane_count: session.pane_count,
                            top_process: session.top_process.clone(),
                            expanded,
                            expandable,
                        },
                    });

                    if expanded {
                        let mut sorted_panes = matching_panes;
                        sort_panes(&mut sorted_panes, self.sort_field, self.sort_order);
                        for pane in sorted_panes {
                            let pane_expanded = self.expanded_panes.contains(&pane.block_id);
                            let pane_expandable = !pane.tree.is_empty();
                            rows.push(VisibleRow {
                                id: RowId::Pane(pane.block_id.clone()),
                                cpu_percent: pane.cpu_percent,
                                rss_bytes: pane.rss_bytes,
                                process_count: Some(pane.process_count),
                                kind: RowKind::Pane {
                                    block_id: pane.block_id.clone(),
                                    session_label: pane.session_label.clone(),
                                    pane_label: pane.label.clone(),
                                    foreground_process: pane.foreground_process.clone(),
                                    status: pane.status,
                                    is_focused: pane.is_focused,
                                    in_session_tree: true,
                                    expanded: pane_expanded,
                                    expandable: pane_expandable,
                                },
                            });
                            if pane_expanded {
                                append_process_rows(&mut rows, &pane.block_id, &pane.tree, "  ");
                            }
                        }
                    }
                }
            }
        }

        self.visible_rows = rows;
        self.restore_selection();
    }

    fn restore_selection(&mut self) {
        if self.visible_rows.is_empty() {
            self.selected = None;
            self.selected_index = 0;
            self.scroll_offset = 0;
            return;
        }

        if let Some(prev) = self.selected.clone() {
            if let Some(idx) = self.visible_rows.iter().position(|r| r.id == prev) {
                self.selected_index = idx;
                self.ensure_selected_visible();
                return;
            }
            if let RowId::Process { block_id, .. } = prev {
                let fallback = RowId::Pane(block_id);
                if let Some(idx) = self.visible_rows.iter().position(|r| r.id == fallback) {
                    self.selected_index = idx;
                    self.selected = Some(fallback);
                    self.ensure_selected_visible();
                    return;
                }
            }
        }

        self.selected_index = self.selected_index.min(self.visible_rows.len() - 1);
        self.selected = Some(self.visible_rows[self.selected_index].id.clone());
        self.ensure_selected_visible();
    }

    fn ensure_selected_visible(&mut self) {
        if self.visible_rows.is_empty() {
            self.scroll_offset = 0;
            return;
        }
        let max_offset = self.visible_rows.len().saturating_sub(self.viewport_height);
        if self.selected_index < self.scroll_offset {
            self.scroll_offset = self.selected_index;
        } else if self.selected_index >= self.scroll_offset + self.viewport_height {
            self.scroll_offset = self.selected_index + 1 - self.viewport_height;
        }
        self.scroll_offset = self.scroll_offset.min(max_offset);
    }

    fn move_selection(&mut self, delta: isize) {
        if self.visible_rows.is_empty() {
            return;
        }
        let max_idx = (self.visible_rows.len() - 1) as isize;
        let next = (self.selected_index as isize + delta).clamp(0, max_idx) as usize;
        if next != self.selected_index || self.selected.is_none() {
            self.selected_index = next;
            self.selected = Some(self.visible_rows[next].id.clone());
            self.ensure_selected_visible();
            self.dirty = true;
        }
    }

    fn select_index(&mut self, idx: usize) {
        if idx >= self.visible_rows.len() {
            return;
        }
        self.selected_index = idx;
        self.selected = Some(self.visible_rows[idx].id.clone());
        self.ensure_selected_visible();
        self.dirty = true;
    }

    fn set_sort(&mut self, field: SortField) {
        if self.sort_field == field {
            self.sort_order = self.sort_order.toggle();
        } else {
            self.sort_field = field;
            self.sort_order = match field {
                SortField::Name => SortOrder::Asc,
                SortField::Cpu | SortField::Memory => SortOrder::Desc,
            };
        }
        self.rebuild_rows();
        self.dirty = true;
    }

    fn switch_view(&mut self, next: ViewMode) {
        if self.view != next {
            self.view = next;
            self.rebuild_rows();
            self.dirty = true;
        }
    }

    fn toggle_expand(&mut self) {
        let Some(row) = self.visible_rows.get(self.selected_index) else {
            return;
        };
        match &row.id {
            RowId::Pane(block_id) => {
                if !self.expanded_panes.remove(block_id) {
                    self.expanded_panes.insert(block_id.clone());
                }
                self.rebuild_rows();
                self.dirty = true;
            }
            RowId::Session(session_id) => {
                if !self.expanded_sessions.remove(session_id) {
                    self.expanded_sessions.insert(session_id.clone());
                }
                self.rebuild_rows();
                self.dirty = true;
            }
            RowId::Process { .. } => {}
        }
    }

    fn set_expanded(&mut self, expand: bool) {
        let Some(row) = self.visible_rows.get(self.selected_index) else {
            return;
        };
        match row.id.clone() {
            RowId::Pane(block_id) => {
                let changed = if expand {
                    self.expanded_panes.insert(block_id)
                } else {
                    self.expanded_panes.remove(&block_id)
                };
                if changed {
                    self.rebuild_rows();
                    self.dirty = true;
                } else if !expand && self.view == ViewMode::Sessions {
                    // Collapse from a pane in Sessions view jumps back to its parent session.
                    if let Some(pane) = self
                        .snapshot
                        .panes
                        .iter()
                        .find(|p| matches!(&row.id, RowId::Pane(id) if id == &p.block_id))
                    {
                        let parent = RowId::Session(pane.session_id.clone());
                        if let Some(idx) = self.visible_rows.iter().position(|r| r.id == parent) {
                            self.select_index(idx);
                        }
                    }
                }
            }
            RowId::Session(session_id) => {
                let changed = if expand {
                    self.expanded_sessions.insert(session_id)
                } else {
                    self.expanded_sessions.remove(&session_id)
                };
                if changed {
                    self.rebuild_rows();
                    self.dirty = true;
                }
            }
            RowId::Process { block_id, .. } if !expand => {
                let parent = RowId::Pane(block_id);
                if let Some(idx) = self.visible_rows.iter().position(|r| r.id == parent) {
                    self.select_index(idx);
                }
            }
            RowId::Process { .. } => {}
        }
    }

    fn resolve_jump(&mut self) -> Option<JumpTarget> {
        let row = self.visible_rows.get(self.selected_index)?;
        match &row.id {
            RowId::Pane(block_id) | RowId::Process { block_id, .. } => {
                let pane = self
                    .snapshot
                    .panes
                    .iter()
                    .find(|p| &p.block_id == block_id)?;
                if pane.status == PaneStatus::Detached || pane.window_id.is_none() {
                    self.set_notice("Cannot jump: pane is detached");
                    return None;
                }
                Some(JumpTarget {
                    session_id: pane.session_id.clone(),
                    window_id: pane.window_id.clone(),
                    block_id: pane.block_id.clone(),
                    label: pane.label.clone(),
                })
            }
            RowId::Session(session_id) => {
                let session = self
                    .snapshot
                    .sessions
                    .iter()
                    .find(|s| &s.session_id == session_id)?;
                let placed: Vec<&PaneMetrics> = session
                    .panes
                    .iter()
                    .filter(|p| p.status != PaneStatus::Detached && p.window_id.is_some())
                    .collect();
                let target = placed
                    .iter()
                    .copied()
                    .find(|p| p.is_focused)
                    .or_else(|| {
                        placed
                            .iter()
                            .copied()
                            .find(|p| p.window_id == session.active_window_id)
                    })
                    .or_else(|| {
                        placed.into_iter().max_by(|a, b| {
                            a.cpu_percent
                                .total_cmp(&b.cpu_percent)
                                .then_with(|| a.rss_bytes.cmp(&b.rss_bytes))
                        })
                    });
                match target {
                    Some(pane) => Some(JumpTarget {
                        session_id: pane.session_id.clone(),
                        window_id: pane.window_id.clone(),
                        block_id: pane.block_id.clone(),
                        label: format!("{} / {}", session.label, pane.label),
                    }),
                    None => {
                        self.set_notice("Cannot jump: session has no placed panes");
                        None
                    }
                }
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> AppAction {
        if key.kind != KeyEventKind::Press {
            return AppAction::None;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return AppAction::Quit;
        }

        if self.show_help {
            match key.code {
                KeyCode::Esc | KeyCode::Char('?') => {
                    self.show_help = false;
                    self.dirty = true;
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                    return AppAction::Quit;
                }
                _ => {}
            }
            return AppAction::None;
        }

        if self.filter_editing {
            return self.handle_filter_key(key);
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                AppAction::Quit
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                AppAction::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                AppAction::None
            }
            KeyCode::PageUp => {
                let step = self.viewport_height.max(1) as isize;
                self.move_selection(-step);
                AppAction::None
            }
            KeyCode::PageDown => {
                let step = self.viewport_height.max(1) as isize;
                self.move_selection(step);
                AppAction::None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.select_index(0);
                AppAction::None
            }
            KeyCode::End | KeyCode::Char('G') => {
                if !self.visible_rows.is_empty() {
                    self.select_index(self.visible_rows.len() - 1);
                }
                AppAction::None
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let next = match self.view {
                    ViewMode::Panes => ViewMode::Sessions,
                    ViewMode::Sessions => ViewMode::Panes,
                };
                self.switch_view(next);
                AppAction::None
            }
            KeyCode::Enter => match self.resolve_jump() {
                Some(target) => {
                    self.set_notice(format!("Jumping to {}…", target.label));
                    AppAction::Jump(target)
                }
                None => AppAction::None,
            },
            KeyCode::Char(' ') => {
                self.toggle_expand();
                AppAction::None
            }
            KeyCode::Right | KeyCode::Char('l') => {
                self.set_expanded(true);
                AppAction::None
            }
            KeyCode::Left | KeyCode::Char('h') => {
                self.set_expanded(false);
                AppAction::None
            }
            KeyCode::Char('c') => {
                self.set_sort(SortField::Cpu);
                AppAction::None
            }
            KeyCode::Char('m') => {
                self.set_sort(SortField::Memory);
                AppAction::None
            }
            KeyCode::Char('n') => {
                self.set_sort(SortField::Name);
                AppAction::None
            }
            KeyCode::Char('r') => {
                self.sort_order = self.sort_order.toggle();
                self.rebuild_rows();
                self.dirty = true;
                AppAction::None
            }
            KeyCode::Char('/') => {
                self.filter_editing = true;
                self.dirty = true;
                AppAction::None
            }
            KeyCode::Char('p') => {
                self.paused = !self.paused;
                self.dirty = true;
                AppAction::SetPaused(self.paused)
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                self.dirty = true;
                AppAction::None
            }
            KeyCode::Esc => {
                if !self.filter.is_empty() {
                    self.filter.clear();
                    self.rebuild_rows();
                    self.dirty = true;
                }
                AppAction::None
            }
            _ => AppAction::None,
        }
    }

    fn handle_filter_key(&mut self, key: KeyEvent) -> AppAction {
        match key.code {
            KeyCode::Esc => {
                self.filter.clear();
                self.filter_editing = false;
                self.rebuild_rows();
                self.dirty = true;
            }
            KeyCode::Enter => {
                self.filter_editing = false;
                self.dirty = true;
            }
            KeyCode::Backspace => {
                if self.filter.pop().is_some() {
                    self.rebuild_rows();
                    self.dirty = true;
                }
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if !self.filter.is_empty() {
                    self.filter.clear();
                    self.rebuild_rows();
                    self.dirty = true;
                }
            }
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Down => self.move_selection(1),
            KeyCode::Char(ch)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.filter.push(ch);
                self.rebuild_rows();
                self.dirty = true;
            }
            _ => {}
        }
        AppAction::None
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) -> AppAction {
        if self.show_help {
            return AppAction::None;
        }
        let col = mouse.column;
        let row = mouse.row;
        match mouse.kind {
            MouseEventKind::ScrollUp => self.move_selection(-(MOUSE_SCROLL_STEP as isize)),
            MouseEventKind::ScrollDown => self.move_selection(MOUSE_SCROLL_STEP as isize),
            MouseEventKind::Down(crossterm::event::MouseButton::Left) => {
                if rect_contains(self.hits.tab_panes, col, row) {
                    self.switch_view(ViewMode::Panes);
                } else if rect_contains(self.hits.tab_sessions, col, row) {
                    self.switch_view(ViewMode::Sessions);
                } else if rect_contains(self.hits.table_rows, col, row) {
                    let clicked = self.scroll_offset + (row - self.hits.table_rows.y) as usize;
                    if clicked < self.visible_rows.len() {
                        self.select_index(clicked);
                    }
                }
            }
            _ => {}
        }
        AppAction::None
    }
}

fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    rect.width > 0
        && rect.height > 0
        && col >= rect.x
        && col < rect.x + rect.width
        && row >= rect.y
        && row < rect.y + rect.height
}

fn pane_matches(pane: &PaneMetrics, needle: &str) -> bool {
    pane.session_label.to_ascii_lowercase().contains(needle)
        || pane.label.to_ascii_lowercase().contains(needle)
        || pane
            .foreground_process
            .to_ascii_lowercase()
            .contains(needle)
        || pane.tree.iter().any(|n| tree_matches(n, needle))
}

fn session_matches(session: &SessionMetrics, needle: &str) -> bool {
    session.label.to_ascii_lowercase().contains(needle)
        || session.panes.iter().any(|p| pane_matches(p, needle))
}

fn tree_matches(node: &ProcessNode, needle: &str) -> bool {
    node.name.to_ascii_lowercase().contains(needle)
        || node.children.iter().any(|c| tree_matches(c, needle))
}

fn sort_panes(panes: &mut [&PaneMetrics], field: SortField, order: SortOrder) {
    panes.sort_by(|a, b| {
        let ord = match field {
            SortField::Cpu => a
                .cpu_percent
                .total_cmp(&b.cpu_percent)
                .then_with(|| a.rss_bytes.cmp(&b.rss_bytes)),
            SortField::Memory => a
                .rss_bytes
                .cmp(&b.rss_bytes)
                .then_with(|| a.cpu_percent.total_cmp(&b.cpu_percent)),
            SortField::Name => a
                .label
                .to_ascii_lowercase()
                .cmp(&b.label.to_ascii_lowercase())
                .then_with(|| {
                    a.session_label
                        .to_ascii_lowercase()
                        .cmp(&b.session_label.to_ascii_lowercase())
                }),
        };
        let ord = match order {
            SortOrder::Asc => ord,
            SortOrder::Desc => ord.reverse(),
        };
        match ord {
            Ordering::Equal => a.block_id.cmp(&b.block_id),
            other => other,
        }
    });
}

fn sort_sessions(sessions: &mut [&SessionMetrics], field: SortField, order: SortOrder) {
    sessions.sort_by(|a, b| {
        let ord = match field {
            SortField::Cpu => a
                .cpu_percent
                .total_cmp(&b.cpu_percent)
                .then_with(|| a.rss_bytes.cmp(&b.rss_bytes)),
            SortField::Memory => a
                .rss_bytes
                .cmp(&b.rss_bytes)
                .then_with(|| a.cpu_percent.total_cmp(&b.cpu_percent)),
            SortField::Name => a
                .label
                .to_ascii_lowercase()
                .cmp(&b.label.to_ascii_lowercase()),
        };
        let ord = match order {
            SortOrder::Asc => ord,
            SortOrder::Desc => ord.reverse(),
        };
        match ord {
            Ordering::Equal => a.session_id.cmp(&b.session_id),
            other => other,
        }
    });
}

fn append_process_rows(
    out: &mut Vec<VisibleRow>,
    block_id: &str,
    nodes: &[ProcessNode],
    ancestor_prefix: &str,
) {
    let last_idx = nodes.len().saturating_sub(1);
    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx == last_idx;
        let branch = if is_last { "└─ " } else { "├─ " };
        let tree_prefix = format!("{ancestor_prefix}{branch}");
        out.push(VisibleRow {
            id: RowId::Process {
                block_id: block_id.to_string(),
                pid: node.pid,
                start_time: node.start_time,
            },
            cpu_percent: node.cpu_percent,
            rss_bytes: node.rss_bytes,
            process_count: None,
            kind: RowKind::Process {
                pid: node.pid,
                name: node.name.clone(),
                tree_prefix,
                is_foreground: node.is_foreground,
            },
        });
        let next_prefix = if is_last {
            format!("{ancestor_prefix}   ")
        } else {
            format!("{ancestor_prefix}│  ")
        };
        append_process_rows(out, block_id, &node.children, &next_prefix);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::RexTotals;
    use crossterm::event::MouseButton;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl_key(ch: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
    }

    fn sample_snapshot(swap_cpu: bool) -> MonitorSnapshot {
        let (a_cpu, b_cpu) = if swap_cpu { (10.0, 90.0) } else { (80.0, 20.0) };
        let pane_a = PaneMetrics {
            block_id: "block:a".to_string(),
            session_id: "session:1".to_string(),
            session_label: "alpha".to_string(),
            window_id: Some("window:1".to_string()),
            window_label: "main".to_string(),
            window_index: Some(1),
            layer_kind: Some("tiled".to_string()),
            label: "server".to_string(),
            foreground_process: "cargo".to_string(),
            status: PaneStatus::Running,
            is_focused: true,
            cpu_percent: a_cpu,
            rss_bytes: 200_000,
            process_count: 2,
            root_pid: Some(10),
            tree: vec![ProcessNode {
                pid: 10,
                name: "zsh".to_string(),
                start_time: 1,
                cpu_percent: 1.0,
                rss_bytes: 50_000,
                is_foreground: false,
                children: vec![ProcessNode {
                    pid: 11,
                    name: "cargo".to_string(),
                    start_time: 2,
                    cpu_percent: a_cpu - 1.0,
                    rss_bytes: 150_000,
                    is_foreground: true,
                    children: Vec::new(),
                }],
            }],
        };
        let pane_b = PaneMetrics {
            block_id: "block:b".to_string(),
            session_id: "session:2".to_string(),
            session_label: "beta".to_string(),
            window_id: Some("window:2".to_string()),
            window_label: "logs".to_string(),
            window_index: Some(1),
            layer_kind: Some("tiled".to_string()),
            label: "agent".to_string(),
            foreground_process: "node".to_string(),
            status: PaneStatus::Running,
            is_focused: false,
            cpu_percent: b_cpu,
            rss_bytes: 500_000,
            process_count: 1,
            root_pid: Some(20),
            tree: vec![ProcessNode {
                pid: 20,
                name: "node".to_string(),
                start_time: 3,
                cpu_percent: b_cpu,
                rss_bytes: 500_000,
                is_foreground: true,
                children: Vec::new(),
            }],
        };
        MonitorSnapshot {
            host_name: "mac".to_string(),
            logical_cores: 8,
            system_cpu_percent: 15.0,
            system_used_memory_bytes: 10_000_000,
            system_total_memory_bytes: 32_000_000,
            rex_totals: RexTotals {
                session_count: 2,
                pane_count: 2,
                process_count: 3,
                cpu_percent: a_cpu + b_cpu,
                rss_bytes: 700_000,
            },
            sessions: vec![
                SessionMetrics {
                    session_id: "session:1".to_string(),
                    label: "alpha".to_string(),
                    active_window_id: Some("window:1".to_string()),
                    pane_count: 1,
                    process_count: 2,
                    cpu_percent: a_cpu,
                    rss_bytes: 200_000,
                    top_process: "cargo".to_string(),
                    panes: vec![pane_a.clone()],
                },
                SessionMetrics {
                    session_id: "session:2".to_string(),
                    label: "beta".to_string(),
                    active_window_id: Some("window:2".to_string()),
                    pane_count: 1,
                    process_count: 1,
                    cpu_percent: b_cpu,
                    rss_bytes: 500_000,
                    top_process: "node".to_string(),
                    panes: vec![pane_b.clone()],
                },
            ],
            panes: vec![pane_a, pane_b],
            own_pane: None,
        }
    }

    #[test]
    fn preserves_selection_by_stable_id_across_reorders() {
        let mut app = App::new(&Config::default());
        app.apply_snapshot(sample_snapshot(false));
        assert_eq!(app.selected, Some(RowId::Pane("block:a".to_string())));
        assert_eq!(app.selected_index, 0);

        // Swap CPU so block:b moves to row 0 and block:a moves to row 1.
        app.apply_snapshot(sample_snapshot(true));
        assert_eq!(app.selected, Some(RowId::Pane("block:a".to_string())));
        assert_eq!(app.selected_index, 1);
    }

    #[test]
    fn sorting_and_reversing_work() {
        let mut app = App::new(&Config::default());
        app.apply_snapshot(sample_snapshot(false));

        // Default CPU desc -> block:a first.
        assert_eq!(app.visible_rows[0].id, RowId::Pane("block:a".to_string()));

        // Memory desc -> block:b first (500k > 200k).
        app.handle_key(key(KeyCode::Char('m')));
        assert_eq!(app.visible_rows[0].id, RowId::Pane("block:b".to_string()));

        // Reverse -> block:a first.
        app.handle_key(key(KeyCode::Char('r')));
        assert_eq!(app.visible_rows[0].id, RowId::Pane("block:a".to_string()));

        // Name asc -> "agent" (block:b) before "server" (block:a).
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(app.visible_rows[0].id, RowId::Pane("block:b".to_string()));
    }

    #[test]
    fn filtering_isolates_typing_and_esc_clears() {
        let mut app = App::new(&Config::default());
        app.apply_snapshot(sample_snapshot(false));

        app.handle_key(key(KeyCode::Char('/')));
        assert!(app.filter_editing);
        // 'q' while filtering must append to filter, not quit.
        assert_eq!(app.handle_key(key(KeyCode::Char('n'))), AppAction::None);
        app.handle_key(key(KeyCode::Char('o')));
        app.handle_key(key(KeyCode::Char('d')));
        app.handle_key(key(KeyCode::Char('e')));
        assert_eq!(app.visible_rows.len(), 1);
        assert_eq!(app.visible_rows[0].id, RowId::Pane("block:b".to_string()));

        // Enter keeps filter active and exits editing mode.
        app.handle_key(key(KeyCode::Enter));
        assert!(!app.filter_editing);
        assert_eq!(app.visible_rows.len(), 1);

        // Esc in normal mode clears active filter.
        app.handle_key(key(KeyCode::Esc));
        assert!(app.filter.is_empty());
        assert_eq!(app.visible_rows.len(), 2);
    }

    #[test]
    fn expand_collapse_and_fallback_when_process_exits() {
        let mut app = App::new(&Config::default());
        app.apply_snapshot(sample_snapshot(false));

        app.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(app.visible_rows.len(), 4); // pane a + zsh + cargo + pane b

        // Navigate onto child cargo process (index 2).
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        assert_eq!(
            app.selected,
            Some(RowId::Process {
                block_id: "block:a".to_string(),
                pid: 11,
                start_time: 2,
            })
        );

        // Simulate cargo exiting.
        let mut snap = sample_snapshot(false);
        snap.panes[0].tree[0].children.clear();
        app.apply_snapshot(snap);
        assert_eq!(app.selected, Some(RowId::Pane("block:a".to_string())));
    }

    #[test]
    fn tab_switches_view_pause_help_and_mouse_work() {
        let mut app = App::new(&Config::default());
        app.apply_snapshot(sample_snapshot(false));
        app.hits.table_rows = Rect::new(0, 5, 80, 10);

        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.view, ViewMode::Sessions);
        assert_eq!(app.visible_rows.len(), 2);

        assert_eq!(
            app.handle_key(key(KeyCode::Char('p'))),
            AppAction::SetPaused(true)
        );
        app.handle_key(key(KeyCode::Char('?')));
        assert!(app.show_help);
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.show_help);

        // Click second row via mouse.
        app.handle_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 10,
            row: 6,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(app.selected_index, 1);

        // Jump returns session target.
        let action = app.handle_key(key(KeyCode::Enter));
        assert!(matches!(action, AppAction::Jump(t) if t.block_id == "block:b"));
        assert_eq!(app.handle_key(ctrl_key('c')), AppAction::Quit);
    }
}
