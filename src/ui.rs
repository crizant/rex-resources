use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, RexState, RowKind};
use crate::config::{SortField, ViewMode};
use crate::resources::PaneStatus;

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

    let panes_style = if app.view == ViewMode::Panes {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
    } else {
        Style::default().add_modifier(Modifier::DIM)
    };
    let sessions_style = if app.view == ViewMode::Sessions {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
    } else {
        Style::default().add_modifier(Modifier::DIM)
    };

    let totals = &snap.rex_totals;
    let mut line2 = vec![
        Span::styled("Panes", panes_style),
        Span::styled("  ", Style::default()),
        Span::styled("Sessions", sessions_style),
    ];

    if area.width >= 68 {
        line2.push(Span::styled(
            "  │  ",
            Style::default().add_modifier(Modifier::DIM),
        ));
        line2.push(Span::styled(
            format!(
                "Rex: {}s · {}p · {} proc · CPU {} · RSS {}",
                totals.session_count,
                totals.pane_count,
                totals.process_count,
                format_cpu(totals.cpu_percent),
                format_bytes(totals.rss_bytes),
            ),
            Style::default().add_modifier(Modifier::DIM),
        ));
    } else {
        line2.push(Span::styled(
            "  │ ",
            Style::default().add_modifier(Modifier::DIM),
        ));
        line2.push(Span::styled(
            format!(
                "{}s {}p · {} · {}",
                totals.session_count,
                totals.pane_count,
                format_cpu(totals.cpu_percent),
                format_bytes_compact(totals.rss_bytes),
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
    session_w: usize,
    pane_w: usize,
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
            let fixed = 2 + cpu_bar_w + 1 + cpu_w + 2 + rss_bar_w + 1 + rss_w + 2 + procs_w + 6;
            let flex = w.saturating_sub(fixed);
            let (session_w, pane_w, proc_w) = if view == ViewMode::Sessions {
                let s = (flex * 38 / 100).max(16);
                let p = (flex * 28 / 100).max(10);
                (s, p, flex.saturating_sub(s + p).max(10))
            } else {
                let s = (flex * 24 / 100).clamp(12, 26);
                let p = (flex * 38 / 100).max(14);
                (s, p, flex.saturating_sub(s + p).max(12))
            };
            Columns {
                session_w,
                pane_w,
                proc_w,
                cpu_bar_w,
                cpu_w,
                rss_bar_w,
                rss_w,
                procs_w,
                show_procs: true,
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
            let pane_w = (flex * 62 / 100).max(16);
            let proc_w = flex.saturating_sub(pane_w).max(10);
            Columns {
                session_w: 0,
                pane_w,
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
            let pane_w = w.saturating_sub(fixed).max(8);
            Columns {
                session_w: 0,
                pane_w,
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

    let name_label = if app.sort_field == SortField::Name {
        match app.view {
            ViewMode::Panes => format!("PANE {}", app.sort_order.arrow()),
            ViewMode::Sessions => format!("SESSION {}", app.sort_order.arrow()),
        }
    } else {
        match app.view {
            ViewMode::Panes => "PANE".to_string(),
            ViewMode::Sessions => "SESSION".to_string(),
        }
    };
    let cpu_label = if app.sort_field == SortField::Cpu {
        format!("CPU {}", app.sort_order.arrow())
    } else {
        "CPU".to_string()
    };
    let rss_label = if app.sort_field == SortField::Memory {
        format!("RSS {}", app.sort_order.arrow())
    } else {
        "RSS".to_string()
    };

    let mut spans = vec![Span::styled("  ", dim)];
    match tier {
        WidthTier::Wide => {
            if app.view == ViewMode::Sessions {
                spans.push(Span::styled(
                    pad_right(&name_label, cols.session_w),
                    if app.sort_field == SortField::Name {
                        active
                    } else {
                        dim
                    },
                ));
                spans.push(Span::styled("  ", dim));
                spans.push(Span::styled(pad_right("PANES", cols.pane_w), dim));
            } else {
                spans.push(Span::styled(pad_right("SESSION", cols.session_w), dim));
                spans.push(Span::styled("  ", dim));
                spans.push(Span::styled(
                    pad_right(&name_label, cols.pane_w),
                    if app.sort_field == SortField::Name {
                        active
                    } else {
                        dim
                    },
                ));
            }
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(pad_right("PROCESS", cols.proc_w), dim));
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(
                pad_left(&cpu_label, cols.cpu_bar_w + 1 + cols.cpu_w),
                if app.sort_field == SortField::Cpu {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(
                pad_left(&rss_label, cols.rss_bar_w + 1 + cols.rss_w),
                if app.sort_field == SortField::Memory {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled("  ", dim));
            spans.push(Span::styled(pad_left("PROCS", cols.procs_w), dim));
        }
        WidthTier::Medium => {
            let label = if app.view == ViewMode::Sessions {
                if app.sort_field == SortField::Name {
                    format!("SESSION {}", app.sort_order.arrow())
                } else {
                    "SESSION / PANE".to_string()
                }
            } else if app.sort_field == SortField::Name {
                format!("SESSION / PANE {}", app.sort_order.arrow())
            } else {
                "SESSION / PANE".to_string()
            };
            spans.push(Span::styled(
                pad_right(&label, cols.pane_w),
                if app.sort_field == SortField::Name {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_right("PROCESS", cols.proc_w), dim));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(
                pad_left(&cpu_label, cols.cpu_bar_w + 1 + cols.cpu_w),
                if app.sort_field == SortField::Cpu {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(
                pad_left(&rss_label, cols.rss_w),
                if app.sort_field == SortField::Memory {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(pad_left("PROCS", cols.procs_w), dim));
        }
        WidthTier::Narrow => {
            spans.push(Span::styled(
                pad_right(&name_label, cols.pane_w),
                if app.sort_field == SortField::Name {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(
                pad_left(&cpu_label, cols.cpu_w),
                if app.sort_field == SortField::Cpu {
                    active
                } else {
                    dim
                },
            ));
            spans.push(Span::styled(" ", dim));
            spans.push(Span::styled(
                pad_left(&rss_label, cols.rss_w),
                if app.sort_field == SortField::Memory {
                    active
                } else {
                    dim
                },
            ));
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
    // Store clickable tab hit boxes derived from the known header line 2 layout.
    app.hits.tab_panes = Rect::new(0, 1, 5, 1);
    app.hits.tab_sessions = Rect::new(7, 1, 8, 1);

    if app.visible_rows.is_empty() {
        let msg = match &app.rex_state {
            RexState::Connecting => "Connecting to Rex…".to_string(),
            RexState::Error(err) => format!("Rex unavailable: {err}"),
            RexState::Connected if !app.filter.is_empty() => {
                format!("No rows match filter \"{}\"", app.filter)
            }
            RexState::Connected => "No local Rex terminal panes found.".to_string(),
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
        .map(|p| p.rss_bytes)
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

        let cpu_color = pane_cpu_color(row.cpu_percent);
        let rss_color = rss_color(row.rss_bytes);
        let cpu_ratio = (row.cpu_percent / 100.0).clamp(0.0, 1.0);
        let rss_ratio = (row.rss_bytes as f32 / max_rss_scale).clamp(0.0, 1.0);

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
                pane_count,
                top_process,
                expanded,
                expandable,
                ..
            } => {
                let twisty = twisty_char(*expanded, *expandable);
                let session_text = format!("{twisty} {label}");
                let panes_text = if *pane_count == 1 {
                    "1 pane".to_string()
                } else {
                    format!("{pane_count} panes")
                };
                match tier {
                    WidthTier::Wide => {
                        spans.push(Span::styled(
                            pad_right(&session_text, cols.session_w),
                            base_style.add_modifier(Modifier::BOLD),
                        ));
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(&panes_text, cols.pane_w),
                            base_style.add_modifier(Modifier::DIM),
                        ));
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(top_process, cols.proc_w),
                            base_style,
                        ));
                    }
                    WidthTier::Medium => {
                        let combined = format!("{session_text} ({pane_count}p)");
                        spans.push(Span::styled(
                            pad_right(&combined, cols.pane_w),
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
                            pad_right(&combined, cols.pane_w),
                            base_style.add_modifier(Modifier::BOLD),
                        ));
                    }
                }
            }
            RowKind::Pane {
                session_label,
                pane_label,
                foreground_process,
                status,
                is_focused,
                in_session_tree,
                expanded,
                expandable,
                ..
            } => {
                let twisty = twisty_char(*expanded, *expandable);
                let focus_dot = if *is_focused { "● " } else { "" };
                let badge = match status {
                    PaneStatus::Detached => " [det]",
                    PaneStatus::Exited => " [exit]",
                    PaneStatus::Running | PaneStatus::Idle => "",
                };
                let pane_text = if *in_session_tree {
                    format!("  {twisty} {focus_dot}{pane_label}{badge}")
                } else {
                    format!("{twisty} {focus_dot}{pane_label}{badge}")
                };
                let proc_style = match status {
                    PaneStatus::Exited | PaneStatus::Idle => base_style.add_modifier(Modifier::DIM),
                    PaneStatus::Detached => base_style.fg(Color::Yellow),
                    PaneStatus::Running => base_style,
                };
                match tier {
                    WidthTier::Wide => {
                        if app.view == ViewMode::Sessions {
                            spans.push(Span::styled(
                                pad_right(&pane_text, cols.session_w),
                                base_style,
                            ));
                            spans.push(Span::styled("  ", base_style));
                            spans.push(Span::styled(pad_right("", cols.pane_w), base_style));
                        } else {
                            spans.push(Span::styled(
                                pad_right(session_label, cols.session_w),
                                base_style.add_modifier(Modifier::DIM),
                            ));
                            spans.push(Span::styled("  ", base_style));
                            spans
                                .push(Span::styled(pad_right(&pane_text, cols.pane_w), base_style));
                        }
                        spans.push(Span::styled("  ", base_style));
                        spans.push(Span::styled(
                            pad_right(foreground_process, cols.proc_w),
                            proc_style,
                        ));
                    }
                    WidthTier::Medium => {
                        let combined = if *in_session_tree {
                            pane_text
                        } else {
                            format!("{session_label} / {pane_label}{badge}")
                        };
                        let prefixed = if *in_session_tree {
                            combined
                        } else {
                            format!("{twisty} {focus_dot}{combined}")
                        };
                        spans.push(Span::styled(pad_right(&prefixed, cols.pane_w), base_style));
                        spans.push(Span::styled(" ", base_style));
                        spans.push(Span::styled(
                            pad_right(foreground_process, cols.proc_w),
                            proc_style,
                        ));
                    }
                    WidthTier::Narrow => {
                        let label = if *in_session_tree {
                            format!("{twisty} {pane_label}{badge}")
                        } else {
                            format!("{twisty} {pane_label} · {foreground_process}")
                        };
                        spans.push(Span::styled(pad_right(&label, cols.pane_w), base_style));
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
                        let full = cols.session_w + 2 + cols.pane_w + 2 + cols.proc_w;
                        spans.push(Span::styled(pad_right(&label, full), text_style));
                    }
                    WidthTier::Medium => {
                        let full = cols.pane_w + 1 + cols.proc_w;
                        spans.push(Span::styled(pad_right(&label, full), text_style));
                    }
                    WidthTier::Narrow => {
                        spans.push(Span::styled(pad_right(&label, cols.pane_w), text_style));
                    }
                }
            }
        }

        let procs_str = row
            .process_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "—".to_string());

        match tier {
            WidthTier::Wide => {
                spans.push(Span::styled("  ", base_style));
                spans.push(bar_span_with_base(
                    cpu_ratio,
                    cols.cpu_bar_w,
                    cpu_color,
                    base_style,
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&format_cpu(row.cpu_percent), cols.cpu_w),
                    base_style.fg(cpu_color),
                ));
                spans.push(Span::styled("  ", base_style));
                spans.push(bar_span_with_base(
                    rss_ratio,
                    cols.rss_bar_w,
                    rss_color,
                    base_style,
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&format_bytes(row.rss_bytes), cols.rss_w),
                    base_style.fg(rss_color),
                ));
                spans.push(Span::styled("  ", base_style));
                spans.push(Span::styled(
                    pad_left(&procs_str, cols.procs_w),
                    base_style.add_modifier(Modifier::DIM),
                ));
            }
            WidthTier::Medium => {
                spans.push(Span::styled(" ", base_style));
                spans.push(bar_span_with_base(
                    cpu_ratio,
                    cols.cpu_bar_w,
                    cpu_color,
                    base_style,
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&format_cpu(row.cpu_percent), cols.cpu_w),
                    base_style.fg(cpu_color),
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&format_bytes(row.rss_bytes), cols.rss_w),
                    base_style.fg(rss_color),
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&procs_str, cols.procs_w),
                    base_style.add_modifier(Modifier::DIM),
                ));
            }
            WidthTier::Narrow => {
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&format_cpu(row.cpu_percent), cols.cpu_w),
                    base_style.fg(cpu_color),
                ));
                spans.push(Span::styled(" ", base_style));
                spans.push(Span::styled(
                    pad_left(&format_bytes_compact(row.rss_bytes), cols.rss_w),
                    base_style.fg(rss_color),
                ));
                if cols.show_procs {
                    spans.push(Span::styled(" ", base_style));
                    spans.push(Span::styled(
                        pad_left(&procs_str, cols.procs_w),
                        base_style.add_modifier(Modifier::DIM),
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
    let width = 62.min(area.width.saturating_sub(4)).max(24);
    let height = 20.min(area.height.saturating_sub(2)).max(10);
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
            Span::styled("Tab            ", Style::default().fg(Color::Cyan)),
            Span::raw("Switch between Panes and Sessions views"),
        ]),
        Line::from(vec![
            Span::styled("Enter          ", Style::default().fg(Color::Cyan)),
            Span::raw("Jump to the selected Rex pane"),
        ]),
        Line::from(vec![
            Span::styled("Space, h/l     ", Style::default().fg(Color::Cyan)),
            Span::raw("Expand or collapse process tree / session"),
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
            Span::raw("Filter rows (Enter keep, Esc clear)"),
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
            Span::raw("Scroll list, click tabs or rows"),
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
            "Detached daemons reparented away from a pane tree are not attributed.",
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
            window_index: Some(1),
            layer_kind: Some("tiled".to_string()),
            label: "backend".to_string(),
            foreground_process: "cargo test".to_string(),
            status: PaneStatus::Running,
            is_focused: true,
            cpu_percent: 142.5,
            rss_bytes: 1_200_000_000,
            process_count: 3,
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
                pane_count: 1,
                process_count: 3,
                cpu_percent: 142.5,
                rss_bytes: 1_200_000_000,
            },
            sessions: vec![SessionMetrics {
                session_id: "session:1".to_string(),
                label: "rex-app".to_string(),
                active_window_id: Some("window:1".to_string()),
                pane_count: 1,
                process_count: 3,
                cpu_percent: 142.5,
                rss_bytes: 1_200_000_000,
                top_process: "cargo test".to_string(),
                panes: vec![pane.clone()],
            }],
            panes: vec![pane],
            own_pane: None,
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
    fn renders_wide_medium_narrow_and_tiny_layouts_without_panicking() {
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
    fn renders_sessions_filter_help_empty_and_error_states() {
        let mut app = demo_app();
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        let mut terminal = Terminal::new(TestBackend::new(110, 28)).unwrap();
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
        assert!(help_text.contains("logical core"));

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
