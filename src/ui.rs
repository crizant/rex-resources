use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneNesting, RexState, RowKind};
use crate::config::{SortField, ViewMode};
use crate::resources::{MetricsStatus, PaneStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WidthTier {
    Wide,
    Medium,
    Narrow,
}

impl WidthTier {
    fn from_width(w: u16) -> Self {
        if w >= 108 {
            Self::Wide
        } else if w >= 76 {
            Self::Medium
        } else {
            Self::Narrow
        }
    }
}

pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let tier = WidthTier::from_width(area.width);
    let show_filter = app.filter_editing || !app.filter.is_empty();

    let mut constraints = vec![Constraint::Length(2), Constraint::Length(1)];
    if show_filter {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(1));
    constraints.push(Constraint::Length(1));

    let chunks = Layout::vertical(constraints).split(area);
    let header_area = chunks[0];
    let col_header_area = chunks[1];
    let (filter_area, body_area, footer_area) = if show_filter {
        (Some(chunks[2]), chunks[3], chunks[4])
    } else {
        (None, chunks[2], chunks[3])
    };

    app.hits.table_rows = body_area;
    app.set_viewport_height(body_area.height as usize);

    render_header(frame, app, header_area, tier);
    render_column_header(frame, app, col_header_area, tier);
    if let Some(area) = filter_area {
        render_filter_bar(frame, app, area);
    }
    render_rows(frame, app, body_area, tier);
    render_footer(frame, app, footer_area, tier);

    if app.show_help {
        render_help_overlay(frame, area);
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect, tier: WidthTier) {
    let snap = &app.snapshot;
    let host = if snap.host_name.is_empty() {
        "local"
    } else {
        snap.host_name.as_str()
    };

    let mem_ratio = if snap.system_total_memory_bytes > 0 {
        snap.system_used_memory_bytes as f32 / snap.system_total_memory_bytes as f32
    } else {
        0.0
    };
    let cpu_ratio = (snap.system_cpu_percent / 100.0).clamp(0.0, 1.0);

    let mut right_spans: Vec<Span<'_>> = Vec::new();
    let mut right_len = 0usize;

    if area.width >= 58 {
        let cpu_str = format!("{:>4.1}%", snap.system_cpu_percent);
        let mem_str = format!(
            "{}/{}",
            format_bytes_compact(snap.system_used_memory_bytes),
            format_bytes_compact(snap.system_total_memory_bytes)
        );
        let cpu_color = system_cpu_color(snap.system_cpu_percent);
        let mem_color = mem_ratio_color(mem_ratio);
        let show_bars = area.width >= 88;
        let show_cores = tier == WidthTier::Wide && snap.logical_cores > 0;

        right_spans.push(Span::styled(
            "  CPU ",
            Style::default().add_modifier(Modifier::DIM),
        ));
        right_len += 6;
        if show_bars {
            right_spans.push(bar_span(cpu_ratio, 6, cpu_color));
            right_spans.push(Span::raw(" "));
            right_len += 7;
        }
        right_spans.push(Span::styled(
            cpu_str.clone(),
            Style::default().fg(cpu_color),
        ));
        right_len += cpu_str.chars().count();
        if show_cores {
            let cores = format!(" ({}c)", snap.logical_cores);
            right_len += cores.chars().count();
            right_spans.push(Span::styled(
                cores,
                Style::default().add_modifier(Modifier::DIM),
            ));
        }

        right_spans.push(Span::styled(
            "  Mem ",
            Style::default().add_modifier(Modifier::DIM),
        ));
        right_len += 6;
        if show_bars {
            right_spans.push(bar_span(mem_ratio, 6, mem_color));
            right_spans.push(Span::raw(" "));
            right_len += 7;
        }
        right_len += mem_str.chars().count();
        right_spans.push(Span::raw(mem_str));
    } else {
        let compact = format!(
            "  {:.0}% · {}",
            snap.system_cpu_percent,
            format_bytes_compact(snap.system_used_memory_bytes)
        );
        right_len += compact.chars().count();
        right_spans.push(Span::styled(
            compact,
            Style::default().add_modifier(Modifier::DIM),
        ));
    }

    if app.paused {
        right_spans.push(Span::raw("  "));
        right_spans.push(Span::styled(
            "PAUSED",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
        right_len += 8;
    }

    let brand = "rex-resources";
    let sep = " · ";
    let host_budget = (area.width as usize)
        .saturating_sub(brand.chars().count() + sep.chars().count() + right_len);

    let mut line1 = vec![Span::styled(
        brand,
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )];
    if host_budget >= 4 {
        line1.push(Span::styled(
            sep,
            Style::default().add_modifier(Modifier::DIM),
        ));
        line1.push(Span::raw(truncate_chars(host, host_budget.min(24))));
    }
    line1.extend(right_spans);

    let tab_style = |mode: ViewMode| {
        if app.view == mode {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default().add_modifier(Modifier::DIM)
        }
    };

    let totals = &snap.rex_totals;
    let total_cpu = format_opt_cpu(totals.cpu_percent, totals.metrics_status);
    let total_rss = format_opt_bytes(totals.rss_bytes, totals.metrics_status, false);
    let total_rss_compact = format_opt_bytes(totals.rss_bytes, totals.metrics_status, true);
    let total_procs = totals
        .process_count
        .map(|n| n.to_string())
        .unwrap_or_else(|| "n/a".to_string());

    let mut line2 = vec![
        Span::styled("Panes", tab_style(ViewMode::Panes)),
        Span::raw("  "),
        Span::styled("Tabs", tab_style(ViewMode::Tabs)),
        Span::raw("  "),
        Span::styled("Sessions", tab_style(ViewMode::Sessions)),
    ];

    if area.width >= 82 {
        line2.push(Span::styled(
            "  │  ",
            Style::default().add_modifier(Modifier::DIM),
        ));
        line2.push(Span::styled(
            format!(
                "Rex: {}s · {}t · {}p · {} proc · CPU {} · RSS {}",
                totals.session_count,
                totals.tab_count,
                totals.pane_count,
                total_procs,
                total_cpu,
                total_rss,
            ),
            Style::default().add_modifier(Modifier::DIM),
        ));
    } else if area.width >= 52 {
        line2.push(Span::styled(
            "  │ ",
            Style::default().add_modifier(Modifier::DIM),
        ));
        line2.push(Span::styled(
            format!(
                "{}s {}t {}p · {} · {}",
                totals.session_count,
                totals.tab_count,
                totals.pane_count,
                total_cpu,
                total_rss_compact,
            ),
            Style::default().add_modifier(Modifier::DIM),
        ));
    }

    frame.render_widget(
        Paragraph::new(vec![Line::from(line1), Line::from(line2)]),
        area,
    );
}

#[derive(Debug, Clone, Copy)]
struct Columns {
    col1_w: usize,
    col2_w: usize,
    col3_w: usize,
    proc_w: usize,
    cpu_bar_w: usize,
    cpu_w: usize,
    rss_bar_w: usize,
    rss_w: usize,
    procs_w: usize,
    show_procs: bool,
}

fn compute_columns(width: u16, tier: WidthTier, view: ViewMode) -> Columns {
    let w = width as usize;
    match tier {
        WidthTier::Wide => {
            let cpu_bar_w = 6;
            let cpu_w = 7;
            let rss_bar_w = 6;
            let rss_w = 9;
            let procs_w = 5;
            if view == ViewMode::Panes {
                // marker(2) + col1 + 2 + col2 + 2 + col3 + 2 + proc + 2 + cpu_bar + 1 + cpu + 2 + rss_bar + 1 + rss + 2 + procs
                let fixed = 2
                    + 2
                    + 2
                    + 2
                    + 2
                    + cpu_bar_w
                    + 1
                    + cpu_w
                    + 2
                    + rss_bar_w
                    + 1
                    + rss_w
                    + 2
                    + procs_w;
                let flex = w.saturating_sub(fixed);
                let col1_w = (flex * 20 / 100).clamp(10, 20);
                let col2_w = (flex * 22 / 100).clamp(12, 22);
                let col3_w = (flex * 30 / 100).max(12);
                let proc_w = flex.saturating_sub(col1_w + col2_w + col3_w).max(10);
                Columns {
                    col1_w,
                    col2_w,
                    col3_w,
                    proc_w,
                    cpu_bar_w,
                    cpu_w,
                    rss_bar_w,
                    rss_w,
                    procs_w,
                    show_procs: true,
                }
            } else {
                let fixed =
                    2 + 2 + 2 + 2 + cpu_bar_w + 1 + cpu_w + 2 + rss_bar_w + 1 + rss_w + 2 + procs_w;
                let flex = w.saturating_sub(fixed);
                let (col1_w, col2_w, proc_w) = if view == ViewMode::Sessions {
                    let s = (flex * 38 / 100).max(16);
                    let p = (flex * 28 / 100).max(12);
                    (s, p, flex.saturating_sub(s + p).max(10))
                } else {
                    let s = (flex * 24 / 100).clamp(12, 24);
                    let t = (flex * 42 / 100).max(16);
                    (s, t, flex.saturating_sub(s + t).max(12))
                };
                Columns {
                    col1_w,
                    col2_w,
                    col3_w: 0,
                    proc_w,
                    cpu_bar_w,
                    cpu_w,
                    rss_bar_w,
                    rss_w,
                    procs_w,
                    show_procs: true,
                }
            }
        }
        WidthTier::Medium => {
            let cpu_bar_w = 4;
            let cpu_w = 7;
            let rss_bar_w = 0;
            let rss_w = 9;
            let procs_w = 5;
            let fixed = 2 + cpu_bar_w + 1 + cpu_w + 1 + rss_w + 1 + procs_w + 3;
            let flex = w.saturating_sub(fixed);
            let col1_w = (flex * 64 / 100).max(18);
            let proc_w = flex.saturating_sub(col1_w).max(10);
            Columns {
                col1_w,
                col2_w: 0,
                col3_w: 0,
                proc_w,
                cpu_bar_w,
                cpu_w,
                rss_bar_w,
                rss_w,
                procs_w,
                show_procs: true,
            }
        }
        WidthTier::Narrow => {
            let show_procs = w >= 52;
            let cpu_w = 6;
            let rss_w = 8;
            let procs_w = if show_procs { 3 } else { 0 };
            let gaps = if show_procs { 4 } else { 3 };
            let fixed = 2 + cpu_w + rss_w + procs_w + gaps;
            let col1_w = w.saturating_sub(fixed).max(8);
            Columns {
                col1_w,
                col2_w: 0,
                col3_w: 0,
                proc_w: 0,
                cpu_bar_w: 0,
                cpu_w,
                rss_bar_w: 0,
                rss_w,
                procs_w,
                show_procs,
            }
        }
    }
}

fn render_column_header(frame: &mut Frame, app: &App, area: Rect, tier: WidthTier) {
    let cols = compute_columns(area.width, tier, app.view);
    let dim = Style::default().add_modifier(Modifier::DIM | Modifier::UNDERLINED);
    let active = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD | Modifier::UNDERLINED);

    let name_style = if app.sort_field == SortField::Name {
        active
    } else {
        dim
    };
    let cpu_style = if app.sort_field == SortField::Cpu {
        active
    } else {
        dim
    };
    let rss_style = if app.sort_field == SortField::Memory {
        active
    } else {
        dim
    };

    let with_arrow = |label: &str, field: SortField| {
        if app.sort_field == field {
            format!("{label} {}", app.sort_order.arrow())
        } else {
            label.to_string()
        }
    };

    let cpu_label = with_arrow("CPU", SortField::Cpu);
    let rss_label = with_arrow("RSS", SortField::Memory);

    let mut spans = vec![Span::styled("  ", dim)];
    match tier {
        WidthTier::Wide => {
            match app.view {
                ViewMode::Panes => {
                    spans.push(Span::styled(pad_right("SESSION", cols.col1_w), dim));
                    spans.push(Span::styled("  ", dim));
                    spans.push(Span::styled(pad_right("TAB", cols.col2_w), dim));
                    spans.push(Span::styled("  ", dim));
                    spans.push(Span::styled(
                        pad_right(&with_arrow("PANE", SortField::Name), cols.col3_w),
                        name_style,
                    ));
                }
                ViewMode::Tabs => {
                    spans.push(Span::styled(pad_right("SESSION", cols.col1_w), dim));
                    spans.push(Span::styled("  ", dim));
                    spans.push(Span::styled(
                        pad_right(&with_arrow("TAB", SortField::Name), cols.col2_w),
                        name_style,
                    ));
                }
                ViewMode::Sessions => {
                    spans.push(Span::styled(
                        pad_right(&with_arrow("SESSION", SortField::Name), cols.col1_w),
                        name_style,
                    ));
                    spans.push(Span::styled("  ", dim));
                    spans.push(Span::styled(pad_right("TABS / PANES", cols.col2_w), dim));
                }
            }
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(pad_right("PROCESS", cols.proc_w), dim));
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(
                pad_left(&cpu_label, cols.cpu_bar_w + 1 + cols.cpu_w),
                cpu_style,
            ));
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(
                pad_left(&rss_label, cols.rss_bar_w + 1 + cols.rss_w),
                rss_style,
            ));
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(pad_left("PROCS", cols.procs_w), dim));
        }
        WidthTier::Medium => {
            let label = match app.view {
                ViewMode::Panes => with_arrow("SESSION / TAB / PANE", SortField::Name),
                ViewMode::Tabs => with_arrow("SESSION / TAB", SortField::Name),
                ViewMode::Sessions => with_arrow("SESSION / PANE", SortField::Name),
            };
            spans.push(Span::styled(pad_right(&label, cols.col1_w), name_style));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_right("PROCESS", cols.proc_w), dim));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(
                pad_left(&cpu_label, cols.cpu_bar_w + 1 + cols.cpu_w),
                cpu_style,
            ));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_left(&rss_label, cols.rss_w), rss_style));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_left("PROCS", cols.procs_w), dim));
        }
        WidthTier::Narrow => {
            let label = match app.view {
                ViewMode::Panes => with_arrow("TAB / PANE", SortField::Name),
                ViewMode::Tabs => with_arrow("SESSION / TAB", SortField::Name),
                ViewMode::Sessions => with_arrow("SESSION / PANE", SortField::Name),
            };
            spans.push(Span::styled(pad_right(&label, cols.col1_w), name_style));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_left(&cpu_label, cols.cpu_w), cpu_style));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_left(&rss_label, cols.rss_w), rss_style));
            if cols.show_procs {
                spans.push(Span::styled(" ", dim));
                spans.push(Span::styled(pad_left("P", cols.procs_w), dim));
            }
        }
    }

    frame.render_widget(Paragraph::new(Line::from(spans)).style(dim), area);
}

fn render_filter_bar(frame: &mut Frame, app: &App, area: Rect) {
    let cursor = if app.filter_editing { "▏" } else { "" };
    let line = Line::from(vec![
        Span::styled(
            " / ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("{}{cursor}", app.filter)),
        Span::styled(
            if app.filter_editing {
                "  (Enter keep · Esc clear)"
            } else {
                "  (Esc clear)"
            },
            Style::default().add_modifier(Modifier::DIM),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_rows(frame: &mut Frame, app: &mut App, area: Rect, tier: WidthTier) {
    // Store clickable tab hit boxes matching header line 2: "Panes  Tabs  Sessions".
    app.hits.tab_panes = Rect::new(0, 1, 5, 1);
    app.hits.tab_tabs = Rect::new(7, 1, 4, 1);
    app.hits.tab_sessions = Rect::new(13, 1, 8, 1);

    if app.visible_rows.is_empty() {
        let msg = match &app.rex_state {
            RexState::Connecting => "Connecting to Rex…".to_string(),
            RexState::Error(err) => format!("Rex unavailable: {err}"),
            RexState::Connected if !app.filter.is_empty() => {
                format!("No rows match filter \"{}\"", app.filter)
            }
            RexState::Connected => match app.view {
                ViewMode::Tabs => "No local Rex tabs found.".to_string(),
                ViewMode::Sessions => "No local Rex sessions found.".to_string(),
                ViewMode::Panes => "No local Rex terminal panes found.".to_string(),
            },
        };
        let style = if matches!(app.rex_state, RexState::Error(_)) {
            Style::default().fg(Color::Red)
        } else {
            Style::default().add_modifier(Modifier::DIM)
        };
        frame.render_widget(Paragraph::new(Line::from(Span::styled(msg, style))), area);
        return;
    }

    let cols = compute_columns(area.width, tier, app.view);
    let max_rss_scale = app
        .snapshot
        .panes
        .iter()
        .filter_map(|p| p.rss_bytes)
        .max()
        .unwrap_or(0)
        .max(256 * 1024 * 1024) as f32;

    let end = (app.scroll_offset + area.height as usize).min(app.visible_rows.len());
    let mut lines = Vec::with_capacity(end.saturating_sub(app.scroll_offset));

    for idx in app.scroll_offset..end {
        let row = &app.visible_rows[idx];
        let is_selected = idx == app.selected_index;
        let base_style = if is_selected {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
        };

        let mut spans = Vec::new();
        let marker = if is_selected { "❯ " } else { "  " };
        spans.push(Span::styled(
            marker,
            if is_selected {
                base_style.fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                base_style
            },
        ));

        match &row.kind {
            RowKind::Session {
                label,
                tab_count,
                pane_count,
                top_process,
                partial,
                expanded,
                expandable,
                ..
            } => {
                let twisty = twisty_char(*expanded, *expandable);
                let mark = if *partial { " !" } else { "" };
                let session_text = format!("{twisty} {label}{mark}");
                let counts_text = format!("{tab_count}t · {pane_count}p");
                match tier {
                    WidthTier::Wide => {
                        spans.push(Span::styled(
                            pad_right(&session_text, cols.col1_w),
                            base_style.add_modifier(Modifier::BOLD),
                        ));
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(&counts_text, cols.col2_w),
                            base_style.add_modifier(Modifier::DIM),
                        ));
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(top_process, cols.proc_w),
                            base_style,
                        ));
                    }
                    WidthTier::Medium => {
                        let combined = format!("{session_text} ({counts_text})");
                        spans.push(Span::styled(
                            pad_right(&combined, cols.col1_w),
                            base_style.add_modifier(Modifier::BOLD),
                        ));
                        spans.push(Span::styled(" ", base_style));
                        spans.push(Span::styled(
                            pad_right(top_process, cols.proc_w),
                            base_style,
                        ));
                    }
                    WidthTier::Narrow => {
                        let combined = format!("{session_text} ({pane_count}p)");
                        spans.push(Span::styled(
                            pad_right(&combined, cols.col1_w),
                            base_style.add_modifier(Modifier::BOLD),
                        ));
                    }
                }
            }
            RowKind::Tab {
                session_label,
                label,
                pane_count,
                is_active,
                is_detached_group,
                top_process,
                expanded,
                expandable,
                ..
            } => {
                let twisty = twisty_char(*expanded, *expandable);
                let active_dot = if *is_active { "● " } else { "" };
                let tab_text = format!("{twisty} {active_dot}{label} ({pane_count}p)");
                let tab_style = if *is_detached_group {
                    base_style.fg(Color::Yellow)
                } else {
                    base_style.add_modifier(Modifier::BOLD)
                };
                match tier {
                    WidthTier::Wide => {
                        spans.push(Span::styled(
                            pad_right(session_label, cols.col1_w),
                            base_style.add_modifier(Modifier::DIM),
                        ));
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(pad_right(&tab_text, cols.col2_w), tab_style));
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(top_process, cols.proc_w),
                            base_style,
                        ));
                    }
                    WidthTier::Medium => {
                        let combined = format!("{twisty} {active_dot}{session_label} / {label}");
                        spans.push(Span::styled(pad_right(&combined, cols.col1_w), tab_style));
                        spans.push(Span::styled(" ", base_style));
                        spans.push(Span::styled(
                            pad_right(top_process, cols.proc_w),
                            base_style,
                        ));
                    }
                    WidthTier::Narrow => {
                        let combined = format!("{twisty} {session_label} / {label}");
                        spans.push(Span::styled(pad_right(&combined, cols.col1_w), tab_style));
                    }
                }
            }
            RowKind::Pane {
                session_label,
                tab_label,
                pane_label,
                foreground_process,
                status,
                is_detached,
                is_focused,
                nesting,
                expanded,
                expandable,
                ..
            } => {
                let twisty = twisty_char(*expanded, *expandable);
                let focus_dot = if *is_focused { "● " } else { "" };
                let badge = match (status, *is_detached) {
                    (PaneStatus::Unavailable, true) => " [det·n/a]",
                    (PaneStatus::Unavailable, false) => " [n/a]",
                    (PaneStatus::Exited, true) => " [det·exit]",
                    (PaneStatus::Exited, false) => " [exit]",
                    (PaneStatus::Running, true) => " [det]",
                    (PaneStatus::Running, false) => "",
                };
                let proc_style = match status {
                    PaneStatus::Exited => base_style.add_modifier(Modifier::DIM),
                    PaneStatus::Unavailable => base_style.fg(Color::Yellow),
                    PaneStatus::Running if *is_detached => base_style.fg(Color::Yellow),
                    PaneStatus::Running => base_style,
                };
                match tier {
                    WidthTier::Wide => {
                        match nesting {
                            PaneNesting::TopLevel => {
                                let pane_text = format!("{twisty} {focus_dot}{pane_label}{badge}");
                                spans.push(Span::styled(
                                    pad_right(session_label, cols.col1_w),
                                    base_style.add_modifier(Modifier::DIM),
                                ));
                                spans.push(Span::styled("  ", base_style));
                                spans.push(Span::styled(
                                    pad_right(tab_label, cols.col2_w),
                                    base_style.add_modifier(Modifier::DIM),
                                ));
                                spans.push(Span::styled("  ", base_style));
                                spans.push(Span::styled(
                                    pad_right(&pane_text, cols.col3_w),
                                    base_style,
                                ));
                            }
                            PaneNesting::UnderTab => {
                                let pane_text =
                                    format!("  {twisty} {focus_dot}{pane_label}{badge}");
                                spans.push(Span::styled(pad_right("", cols.col1_w), base_style));
                                spans.push(Span::styled("  ", base_style));
                                spans.push(Span::styled(
                                    pad_right(&pane_text, cols.col2_w),
                                    base_style,
                                ));
                            }
                            PaneNesting::UnderSession => {
                                let pane_text =
                                    format!("  {twisty} {focus_dot}{pane_label}{badge}");
                                spans.push(Span::styled(
                                    pad_right(&pane_text, cols.col1_w),
                                    base_style,
                                ));
                                spans.push(Span::styled("  ", base_style));
                                spans.push(Span::styled(
                                    pad_right(tab_label, cols.col2_w),
                                    base_style.add_modifier(Modifier::DIM),
                                ));
                            }
                        }
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(foreground_process, cols.proc_w),
                            proc_style,
                        ));
                    }
                    WidthTier::Medium => {
                        let combined = match nesting {
                            PaneNesting::TopLevel => {
                                format!("{twisty} {focus_dot}{session_label} / {tab_label} / {pane_label}{badge}")
                            }
                            PaneNesting::UnderTab => {
                                format!("  {twisty} {focus_dot}{pane_label}{badge}")
                            }
                            PaneNesting::UnderSession => {
                                format!("  {twisty} {focus_dot}[{tab_label}] {pane_label}{badge}")
                            }
                        };
                        spans.push(Span::styled(pad_right(&combined, cols.col1_w), base_style));
                        spans.push(Span::styled(" ", base_style));
                        spans.push(Span::styled(
                            pad_right(foreground_process, cols.proc_w),
                            proc_style,
                        ));
                    }
                    WidthTier::Narrow => {
                        let label = match nesting {
                            PaneNesting::TopLevel => {
                                format!(
                                    "{twisty} {tab_label} / {pane_label} · {foreground_process}"
                                )
                            }
                            PaneNesting::UnderTab => {
                                format!(" {twisty} {pane_label}{badge}")
                            }
                            PaneNesting::UnderSession => {
                                format!(" {twisty} [{tab_label}] {pane_label}{badge}")
                            }
                        };
                        spans.push(Span::styled(pad_right(&label, cols.col1_w), base_style));
                    }
                }
            }
            RowKind::Process {
                pid,
                name,
                tree_prefix,
                is_foreground,
            } => {
                let fg_mark = if *is_foreground { "*" } else { "" };
                let label = format!("{tree_prefix}{name}{fg_mark} ({pid})");
                let text_style = if *is_foreground {
                    base_style.fg(Color::Green)
                } else {
                    base_style.add_modifier(Modifier::DIM)
                };
                match tier {
                    WidthTier::Wide => {
                        let full = if app.view == ViewMode::Panes {
                            cols.col1_w + 2 + cols.col2_w + 2 + cols.col3_w + 2 + cols.proc_w
                        } else {
                            cols.col1_w + 2 + cols.col2_w + 2 + cols.proc_w
                        };
                        spans.push(Span::styled(pad_right(&label, full), text_style));
                    }
                    WidthTier::Medium => {
                        let full = cols.col1_w + 1 + cols.proc_w;
                        spans.push(Span::styled(pad_right(&label, full), text_style));
                    }
                    WidthTier::Narrow => {
                        spans.push(Span::styled(pad_right(&label, cols.col1_w), text_style));
                    }
                }
            }
        }

        let procs_str =
            row.process_count
                .map(|n| n.to_string())
                .unwrap_or_else(|| match row.metrics_status {
                    MetricsStatus::Unavailable => "n/a".to_string(),
                    MetricsStatus::Verified | MetricsStatus::Partial => "—".to_string(),
                });

        let cpu_text = format_opt_cpu(row.cpu_percent, row.metrics_status);
        let rss_text =
            format_opt_bytes(row.rss_bytes, row.metrics_status, tier == WidthTier::Narrow);
        let cpu_color = match (row.metrics_status, row.cpu_percent) {
            (MetricsStatus::Unavailable, _) => Color::Yellow,
            (_, Some(pct)) => pane_cpu_color(pct),
            (_, None) => Color::Yellow,
        };
        let rss_color_val = match (row.metrics_status, row.rss_bytes) {
            (MetricsStatus::Unavailable, _) => Color::Yellow,
            (_, Some(bytes)) => rss_color(bytes),
            (_, None) => Color::Yellow,
        };
        let procs_style = if row.metrics_status == MetricsStatus::Unavailable {
            base_style.fg(Color::Yellow)
        } else {
            base_style.add_modifier(Modifier::DIM)
        };

        match tier {
            WidthTier::Wide => {
                spans.push(Span::styled("  ", base_style));
                spans.push(opt_bar_span(
                    row.cpu_percent.map(|c| (c / 100.0).clamp(0.0, 1.0)),
                    row.metrics_status,
                    cols.cpu_bar_w,
                    cpu_color,
                    base_style,
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&cpu_text, cols.cpu_w),
                    base_style.fg(cpu_color),
                ));
                spans.push(Span::styled("  ", base_style));
                spans.push(opt_bar_span(
                    row.rss_bytes
                        .map(|b| (b as f32 / max_rss_scale).clamp(0.0, 1.0)),
                    row.metrics_status,
                    cols.rss_bar_w,
                    rss_color_val,
                    base_style,
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&rss_text, cols.rss_w),
                    base_style.fg(rss_color_val),
                ));
                spans.push(Span::styled("  ", base_style));
                spans.push(Span::styled(
                    pad_left(&procs_str, cols.procs_w),
                    procs_style,
                ));
            }
            WidthTier::Medium => {
                spans.push(Span::styled(" ", base_style));
                spans.push(opt_bar_span(
                    row.cpu_percent.map(|c| (c / 100.0).clamp(0.0, 1.0)),
                    row.metrics_status,
                    cols.cpu_bar_w,
                    cpu_color,
                    base_style,
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&cpu_text, cols.cpu_w),
                    base_style.fg(cpu_color),
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&rss_text, cols.rss_w),
                    base_style.fg(rss_color_val),
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&procs_str, cols.procs_w),
                    procs_style,
                ));
            }
            WidthTier::Narrow => {
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&cpu_text, cols.cpu_w),
                    base_style.fg(cpu_color),
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&rss_text, cols.rss_w),
                    base_style.fg(rss_color_val),
                ));
                if cols.show_procs {
                    spans.push(Span::styled(" ", base_style));
                    spans.push(Span::styled(
                        pad_left(&procs_str, cols.procs_w),
                        procs_style,
                    ));
                }
            }
        }

        lines.push(Line::from(spans));
    }

    frame.render_widget(Paragraph::new(lines), area);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect, tier: WidthTier) {
    let status_right = if app.paused {
        ("PAUSED".to_string(), Style::default().fg(Color::Yellow))
    } else {
        match &app.rex_state {
            RexState::Connecting => (
                "connecting…".to_string(),
                Style::default().add_modifier(Modifier::DIM),
            ),
            RexState::Connected if app.snapshot.partial_discovery => {
                let count = app
                    .snapshot
                    .warnings
                    .len()
                    .max(app.snapshot.rex_totals.unavailable_pane_count);
                (
                    format!(
                        "{} · partial ({})",
                        format_interval(app.refresh_interval_ms),
                        count.max(1)
                    ),
                    Style::default().fg(Color::Yellow),
                )
            }
            RexState::Connected => (
                format!("{} · live", format_interval(app.refresh_interval_ms)),
                Style::default().fg(Color::Green),
            ),
            RexState::Error(_) => ("rex error".to_string(), Style::default().fg(Color::Red)),
        }
    };

    let right_len = status_right.0.chars().count() + 1;
    let left_budget = (area.width as usize).saturating_sub(right_len + 1);

    let left_span = if let Some((msg, _)) = &app.status_notice {
        Span::styled(
            truncate_chars(msg, left_budget),
            Style::default().fg(Color::Yellow),
        )
    } else if let Some(warn) = app.snapshot.warnings.first() {
        Span::styled(
            truncate_chars(&format!("⚠ {warn}"), left_budget),
            Style::default().fg(Color::Yellow),
        )
    } else {
        let hints = match tier {
            WidthTier::Wide => {
                "j/k nav · Enter jump · Space tree · Tab view · c/m/n/r sort · / filter · p pause · ? help · q quit"
            }
            WidthTier::Medium => "j/k · Enter jump · Space tree · Tab view · c/m/n · / · p · ? · q",
            WidthTier::Narrow => "j/k ↵ jump ␣ tree ⇥ view / ? q",
        };
        Span::styled(
            truncate_chars(hints, left_budget),
            Style::default().add_modifier(Modifier::DIM),
        )
    };

    let used_left = left_span.content.chars().count();
    let pad = (area.width as usize).saturating_sub(used_left + status_right.0.chars().count());
    let line = Line::from(vec![
        left_span,
        Span::raw(" ".repeat(pad)),
        Span::styled(status_right.0, status_right.1),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_help_overlay(frame: &mut Frame, area: Rect) {
    let width = 64.min(area.width.saturating_sub(4)).max(24);
    let height = 21.min(area.height.saturating_sub(2)).max(10);
    let x = area.x + (area.width.saturating_sub(width)) / 2;
    let y = area.y + (area.height.saturating_sub(height)) / 2;
    let modal = Rect::new(x, y, width, height);

    frame.render_widget(Clear, modal);
    let block = Block::default()
        .title(" Shortcuts & Metrics ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan));

    let lines = vec![
        Line::from(vec![
            Span::styled("Up/Down, j/k   ", Style::default().fg(Color::Cyan)),
            Span::raw("Move selection (Home/g, End/G, PgUp/PgDn)"),
        ]),
        Line::from(vec![
            Span::styled("Tab / Shift+Tab", Style::default().fg(Color::Cyan)),
            Span::raw(" Switch between Panes, Tabs, and Sessions views"),
        ]),
        Line::from(vec![
            Span::styled("Enter          ", Style::default().fg(Color::Cyan)),
            Span::raw("Jump to the selected Rex pane or tab"),
        ]),
        Line::from(vec![
            Span::styled("Space, h/l     ", Style::default().fg(Color::Cyan)),
            Span::raw("Expand or collapse process tree / tab / session"),
        ]),
        Line::from(vec![
            Span::styled("c / m / n      ", Style::default().fg(Color::Cyan)),
            Span::raw("Sort by CPU / RSS memory / Name"),
        ]),
        Line::from(vec![
            Span::styled("r              ", Style::default().fg(Color::Cyan)),
            Span::raw("Reverse sort order"),
        ]),
        Line::from(vec![
            Span::styled("/              ", Style::default().fg(Color::Cyan)),
            Span::raw("Filter session/tab/pane/process (Esc clear)"),
        ]),
        Line::from(vec![
            Span::styled("p              ", Style::default().fg(Color::Cyan)),
            Span::raw("Pause or resume live refresh"),
        ]),
        Line::from(vec![
            Span::styled("?, Esc, q      ", Style::default().fg(Color::Cyan)),
            Span::raw("Toggle help / Close or clear / Quit"),
        ]),
        Line::from(vec![
            Span::styled("Mouse          ", Style::default().fg(Color::Cyan)),
            Span::raw("Scroll list, click views or rows"),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "CPU%: 100% = 1 logical core (multi-core processes can exceed 100%). Header Sys CPU is host-wide 0-100%.",
            Style::default().add_modifier(Modifier::DIM),
        )),
        Line::from(Span::styled(
            "RSS: summed per unique attributed process; shared pages are not deduplicated against physical RAM (Sys Mem).",
            Style::default().add_modifier(Modifier::DIM),
        )),
        Line::from(Span::styled(
            "n/a = metrics unavailable (RPC error, missing root, or rejected reused PID). * = partial aggregate.",
            Style::default().add_modifier(Modifier::DIM),
        )),
    ];

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, modal);
}

fn twisty_char(expanded: bool, expandable: bool) -> &'static str {
    if !expandable {
        " "
    } else if expanded {
        "▾"
    } else {
        "▸"
    }
}

fn bar_span(ratio: f32, width: usize, color: Color) -> Span<'static> {
    bar_span_with_base(ratio, width, color, Style::default())
}

fn opt_bar_span(
    ratio: Option<f32>,
    status: MetricsStatus,
    width: usize,
    color: Color,
    base: Style,
) -> Span<'static> {
    if status == MetricsStatus::Unavailable || ratio.is_none() {
        return Span::styled(" ".repeat(width), base);
    }
    bar_span_with_base(ratio.unwrap_or(0.0), width, color, base)
}

fn bar_span_with_base(ratio: f32, width: usize, color: Color, base: Style) -> Span<'static> {
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = (clamped * width as f32).round() as usize;
    let filled = filled.min(width);
    let empty = width.saturating_sub(filled);
    let mut s = String::with_capacity(width * 3);
    for _ in 0..filled {
        s.push('█');
    }
    for _ in 0..empty {
        s.push('░');
    }
    Span::styled(s, base.fg(color))
}

fn system_cpu_color(pct: f32) -> Color {
    if pct >= 85.0 {
        Color::Red
    } else if pct >= 50.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn pane_cpu_color(pct: f32) -> Color {
    if pct >= 100.0 {
        Color::Red
    } else if pct >= 50.0 {
        Color::Yellow
    } else if pct >= 5.0 {
        Color::Cyan
    } else {
        Color::Green
    }
}

fn mem_ratio_color(ratio: f32) -> Color {
    if ratio >= 0.85 {
        Color::Red
    } else if ratio >= 0.65 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn rss_color(bytes: u64) -> Color {
    const MIB: u64 = 1024 * 1024;
    if bytes >= 2048 * MIB {
        Color::Red
    } else if bytes >= 512 * MIB {
        Color::Yellow
    } else {
        Color::Green
    }
}

pub fn format_cpu(pct: f32) -> String {
    if pct >= 100.0 {
        format!("{pct:.0}%")
    } else {
        format!("{pct:.1}%")
    }
}

fn format_opt_cpu(pct: Option<f32>, status: MetricsStatus) -> String {
    match (status, pct) {
        (MetricsStatus::Unavailable, _) | (_, None) => "n/a".to_string(),
        (MetricsStatus::Partial, Some(v)) => format!("{}*", format_cpu(v)),
        (MetricsStatus::Verified, Some(v)) => format_cpu(v),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_opt_bytes(bytes: Option<u64>, status: MetricsStatus, compact: bool) -> String {
    let fmt = if compact {
        format_bytes_compact
    } else {
        format_bytes
    };
    match (status, bytes) {
        (MetricsStatus::Unavailable, _) | (_, None) => "n/a".to_string(),
        (MetricsStatus::Partial, Some(v)) => format!("{}*", fmt(v)),
        (MetricsStatus::Verified, Some(v)) => fmt(v),
    }
}

fn format_bytes_compact(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1}G", b / GIB)
    } else if b >= MIB {
        format!("{:.0}M", b / MIB)
    } else if b >= KIB {
        format!("{:.0}K", b / KIB)
    } else {
        format!("{bytes}B")
    }
}

fn format_interval(ms: u64) -> String {
    if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{ms}ms")
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn pad_right(s: &str, width: usize) -> String {
    let t = truncate_chars(s, width);
    let len = t.chars().count();
    if len >= width {
        t
    } else {
        format!("{t}{}", " ".repeat(width - len))
    }
}

fn pad_left(s: &str, width: usize) -> String {
    let t = truncate_chars(s, width);
    let len = t.chars().count();
    if len >= width {
        t
    } else {
        format!("{}{t}", " ".repeat(width - len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::resources::{
        MonitorSnapshot, PaneMetrics, PaneStatus, ProcessNode, RexTotals, SessionMetrics,
        TabMetrics,
    };
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn demo_app() -> App {
        let mut app = App::new(&Config::default());
        app.set_rex_state(RexState::Connected);
        let pane = PaneMetrics {
            block_id: "block:1".to_string(),
            session_id: "session:1".to_string(),
            session_label: "rex-app".to_string(),
            window_id: Some("window:1".to_string()),
            window_label: "dev".to_string(),
            tab_label: "dev".to_string(),
            window_index: Some(1),
            layer_kind: Some("tiled".to_string()),
            owner: Some("client:1".to_string()),
            label: "backend".to_string(),
            foreground_process: "cargo test".to_string(),
            status: PaneStatus::Running,
            is_detached: false,
            is_focused: true,
            metrics_status: MetricsStatus::Verified,
            attribution_note: None,
            cpu_percent: Some(142.5),
            rss_bytes: Some(1_200_000_000),
            process_count: Some(3),
            root_pid: Some(100),
            tree: vec![ProcessNode {
                pid: 100,
                name: "zsh".to_string(),
                start_time: 10,
                cpu_percent: 0.2,
                rss_bytes: 5_000_000,
                is_foreground: false,
                children: vec![ProcessNode {
                    pid: 101,
                    name: "cargo".to_string(),
                    start_time: 11,
                    cpu_percent: 142.3,
                    rss_bytes: 1_195_000_000,
                    is_foreground: true,
                    children: Vec::new(),
                }],
            }],
        };
        app.apply_snapshot(MonitorSnapshot {
            host_name: "macbook-pro".to_string(),
            logical_cores: 10,
            system_cpu_percent: 28.4,
            system_used_memory_bytes: 16_000_000_000,
            system_total_memory_bytes: 32_000_000_000,
            rex_totals: RexTotals {
                session_count: 1,
                tab_count: 1,
                pane_count: 1,
                unavailable_pane_count: 0,
                process_count: Some(3),
                cpu_percent: Some(142.5),
                rss_bytes: Some(1_200_000_000),
                metrics_status: MetricsStatus::Verified,
            },
            sessions: vec![SessionMetrics {
                session_id: "session:1".to_string(),
                label: "rex-app".to_string(),
                active_window_id: Some("window:1".to_string()),
                partial: false,
                tab_count: 1,
                pane_count: 1,
                unavailable_pane_count: 0,
                process_count: Some(3),
                cpu_percent: Some(142.5),
                rss_bytes: Some(1_200_000_000),
                metrics_status: MetricsStatus::Verified,
                top_process: "cargo test".to_string(),
                panes: vec![pane.clone()],
            }],
            tabs: vec![TabMetrics {
                tab_key: "window:1".to_string(),
                session_id: "session:1".to_string(),
                session_label: "rex-app".to_string(),
                window_id: Some("window:1".to_string()),
                window_index: Some(1),
                label: "dev".to_string(),
                is_active: true,
                is_detached_group: false,
                pane_count: 1,
                unavailable_pane_count: 0,
                process_count: Some(3),
                cpu_percent: Some(142.5),
                rss_bytes: Some(1_200_000_000),
                metrics_status: MetricsStatus::Verified,
                top_process: "cargo test".to_string(),
                panes: vec![pane.clone()],
            }],
            panes: vec![pane],
            own_pane: None,
            warnings: Vec::new(),
            partial_discovery: false,
        });
        app
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_wide_medium_narrow_and_tiny_layouts_with_tab_column() {
        for (w, h) in [(130, 32), (80, 24), (56, 18), (40, 8)] {
            let mut app = demo_app();
            app.expanded_panes.insert("block:1".to_string());
            app.rebuild_rows();
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| render(f, &mut app)).unwrap();
            let text = buffer_text(&terminal);
            assert!(text.contains("rex-resources"), "missing title at {w}x{h}");
            assert!(text.contains("backend"), "missing pane at {w}x{h}");
            assert!(text.contains("dev"), "missing tab label at {w}x{h}");
            if w == 130 {
                assert!(text.contains("TAB"), "missing TAB column header");
            }
            if w == 80 {
                let first_line = text.lines().next().unwrap();
                assert!(
                    first_line.contains("29.8G"),
                    "header memory total clipped at 80 cols: {first_line:?}"
                );
            }
        }
    }

    #[test]
    fn renders_tabs_sessions_partial_warnings_and_unavailable_metrics() {
        let mut app = demo_app();
        // Mark pane unavailable and add partial discovery warning.
        let mut snap = app.snapshot.clone();
        snap.warnings.push("session.view failed".to_string());
        snap.partial_discovery = true;
        snap.panes[0].status = PaneStatus::Unavailable;
        snap.panes[0].metrics_status = MetricsStatus::Unavailable;
        snap.panes[0].cpu_percent = None;
        snap.panes[0].rss_bytes = None;
        snap.panes[0].process_count = None;
        snap.panes[0].foreground_process = "(unavailable)".to_string();
        snap.rex_totals.metrics_status = MetricsStatus::Unavailable;
        snap.rex_totals.cpu_percent = None;
        snap.rex_totals.rss_bytes = None;
        snap.rex_totals.process_count = None;
        app.apply_snapshot(snap);

        let mut terminal = Terminal::new(TestBackend::new(112, 28)).unwrap();
        terminal.draw(|f| render(f, &mut app)).unwrap();
        let panes_text = buffer_text(&terminal);
        assert!(
            panes_text.contains("n/a"),
            "expected n/a for unavailable pane"
        );
        assert!(panes_text.contains("partial"), "expected partial indicator");
        assert!(
            panes_text.contains("session.view failed"),
            "expected warning"
        );

        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut app)).unwrap();
        assert!(buffer_text(&terminal).contains("dev"));

        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut app)).unwrap();
        assert!(buffer_text(&terminal).contains("rex-app"));

        app.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut app)).unwrap();
        assert!(buffer_text(&terminal).contains("No rows match filter"));

        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut app)).unwrap();
        let help_text = buffer_text(&terminal);
        assert!(help_text.contains("Shortcuts & Metrics"));
        assert!(help_text.contains("Panes, Tabs, and Sessions"));

        let mut err_app = App::new(&Config::default());
        err_app.set_rex_state(RexState::Error("server offline".to_string()));
        terminal.draw(|f| render(f, &mut err_app)).unwrap();
        assert!(buffer_text(&terminal).contains("server offline"));
    }

    #[test]
    fn formats_units_and_truncates_utf8_safely() {
        assert_eq!(format_cpu(12.34), "12.3%");
        assert_eq!(format_cpu(142.8), "143%");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2 KiB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GiB");
        assert_eq!(truncate_chars("你好世界测试", 4), "你好世…");
    }
}
