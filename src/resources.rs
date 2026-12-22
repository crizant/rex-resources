use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;

use crate::process::{ProcessRecord, ProcessTable, SystemSnapshot};
use crate::rex::{RexBlock, RexProcessInfo, RexSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PaneStatus {
    Running,
    Detached,
    Exited,
    Idle,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessNode {
    pub pid: u32,
    pub name: String,
    pub start_time: u64,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub is_foreground: bool,
    pub children: Vec<ProcessNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PaneMetrics {
    pub block_id: String,
    pub session_id: String,
    pub session_label: String,
    pub window_id: Option<String>,
    pub window_label: String,
    pub window_index: Option<usize>,
    pub layer_kind: Option<String>,
    pub label: String,
    pub foreground_process: String,
    pub status: PaneStatus,
    pub is_focused: bool,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub process_count: usize,
    pub root_pid: Option<u32>,
    pub tree: Vec<ProcessNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionMetrics {
    pub session_id: String,
    pub label: String,
    pub active_window_id: Option<String>,
    pub pane_count: usize,
    pub process_count: usize,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub top_process: String,
    pub panes: Vec<PaneMetrics>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RexTotals {
    pub session_count: usize,
    pub pane_count: usize,
    pub process_count: usize,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnPaneInfo {
    pub block_id: String,
    pub session_id: String,
    pub window_id: Option<String>,
    pub layer_id: Option<String>,
    pub layer_kind: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct MonitorSnapshot {
    pub host_name: String,
    pub logical_cores: usize,
    pub system_cpu_percent: f32,
    pub system_used_memory_bytes: u64,
    pub system_total_memory_bytes: u64,
    pub rex_totals: RexTotals,
    pub sessions: Vec<SessionMetrics>,
    pub panes: Vec<PaneMetrics>,
    pub own_pane: Option<OwnPaneInfo>,
}

#[derive(Debug, Clone)]
struct TrackedRoot {
    pid: u32,
    start_time: u64,
}

#[derive(Debug, Default)]
pub struct PidIdentityTracker {
    tracked: HashMap<String, TrackedRoot>,
}

impl PidIdentityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn validate_candidate(
        &self,
        block_id: &str,
        info: &RexProcessInfo,
        record: &ProcessRecord,
    ) -> bool {
        if let Some(prev) = self.tracked.get(block_id) {
            if prev.pid == info.pid && prev.start_time != record.start_time {
                // Same PID number restarted at a different time: reject PID reuse.
                return false;
            }
        }
        names_match(info, &record.name)
    }

    fn resolve_root(&mut self, block: &RexBlock, table: &ProcessTable<'_>) -> Option<u32> {
        let proc_meta = block.process.as_ref()?;
        if proc_meta.last_exit.is_some() {
            self.tracked.remove(&block.block_id);
            return None;
        }

        // Primary root: terminal's direct child process (e.g. login or shell).
        if let Some(child) = proc_meta.child.as_ref() {
            if let Some(record) = table.get(child.pid) {
                return if self.validate_candidate(&block.block_id, child, record) {
                    self.tracked.insert(
                        block.block_id.clone(),
                        TrackedRoot {
                            pid: record.pid,
                            start_time: record.start_time,
                        },
                    );
                    Some(record.pid)
                } else {
                    self.tracked.remove(&block.block_id);
                    None
                };
            }
        }

        // Fallback when `child` is absent from sysinfo (e.g. macOS root-owned
        // `/usr/bin/login` unreadable by unprivileged user): pick the oldest
        // validated Rex-reported ancestor, then foreground process.
        for ancestor in proc_meta.ancestors.iter().rev() {
            if let Some(record) = table.get(ancestor.pid) {
                if self.validate_candidate(&block.block_id, ancestor, record) {
                    self.tracked.insert(
                        block.block_id.clone(),
                        TrackedRoot {
                            pid: record.pid,
                            start_time: record.start_time,
                        },
                    );
                    return Some(record.pid);
                }
            }
        }

        if let Some(fg) = proc_meta.foreground.as_ref() {
            if let Some(record) = table.get(fg.pid) {
                if self.validate_candidate(&block.block_id, fg, record) {
                    self.tracked.insert(
                        block.block_id.clone(),
                        TrackedRoot {
                            pid: record.pid,
                            start_time: record.start_time,
                        },
                    );
                    return Some(record.pid);
                }
            }
        }

        self.tracked.remove(&block.block_id);
        None
    }

    fn retain_blocks(&mut self, live_blocks: &HashSet<&str>) {
        self.tracked
            .retain(|block_id, _| live_blocks.contains(block_id.as_str()));
    }
}

struct PaneCandidate<'a> {
    session_id: &'a str,
    session_label: String,
    block: &'a RexBlock,
    root_pid: Option<u32>,
    reachable: HashMap<u32, usize>,
    foreground_pid: Option<u32>,
}

pub fn aggregate(
    rex_snapshot: Option<&RexSnapshot>,
    system: &SystemSnapshot,
    self_block_id: Option<&str>,
    self_pid: u32,
    tracker: &mut PidIdentityTracker,
) -> MonitorSnapshot {
    let table = ProcessTable::build(&system.processes);
    let excluded_pids = table.subtree_pids(self_pid);

    let Some(rex) = rex_snapshot else {
        tracker.tracked.clear();
        return MonitorSnapshot {
            host_name: system.host_name.clone(),
            logical_cores: system.logical_cores,
            system_cpu_percent: system.total_cpu_percent,
            system_used_memory_bytes: system.used_memory_bytes,
            system_total_memory_bytes: system.total_memory_bytes,
            ..MonitorSnapshot::default()
        };
    };

    let mut own_pane: Option<OwnPaneInfo> = None;
    let mut live_block_ids: HashSet<&str> = HashSet::new();
    let mut candidates: Vec<PaneCandidate<'_>> = Vec::new();
    let mut session_order: Vec<(String, String, Option<String>)> = Vec::new();

    for session in &rex.sessions {
        let session_label = format_session_label(&session.label, &session.session_id);
        session_order.push((
            session.session_id.clone(),
            session_label.clone(),
            session.active_window_id.clone(),
        ));

        for block in &session.blocks {
            if !block.is_local || block.creator_name != "com.superlogical.terminal" {
                continue;
            }
            if self_block_id == Some(block.block_id.as_str()) {
                own_pane = Some(OwnPaneInfo {
                    block_id: block.block_id.clone(),
                    session_id: session.session_id.clone(),
                    window_id: block.window_id.clone(),
                    layer_id: block.layer_id.clone(),
                    layer_kind: block.layer_kind.clone(),
                });
                continue;
            }

            live_block_ids.insert(block.block_id.as_str());
            let root_pid = tracker.resolve_root(block, &table);
            let reachable = match root_pid {
                Some(root) => table.reachable_with_depth(&[root], &excluded_pids),
                None => HashMap::new(),
            };
            let foreground_pid = block
                .process
                .as_ref()
                .and_then(|p| p.foreground.as_ref())
                .filter(|fg| {
                    table
                        .get(fg.pid)
                        .is_some_and(|rec| names_match(fg, &rec.name))
                })
                .map(|fg| fg.pid);

            candidates.push(PaneCandidate {
                session_id: &session.session_id,
                session_label: session_label.clone(),
                block,
                root_pid,
                reachable,
                foreground_pid,
            });
        }
    }

    tracker.retain_blocks(&live_block_ids);

    // Assign every reachable PID to at most one owning pane to prevent double counting.
    // Smallest depth from a pane root wins (deepest/most specific pane claims its subtree),
    // with deterministic tie-breaking by lexicographically smallest block_id.
    let mut pid_owner: HashMap<u32, (&str, usize)> = HashMap::new();
    for cand in &candidates {
        for (&pid, &depth) in &cand.reachable {
            match pid_owner.get(&pid) {
                None => {
                    pid_owner.insert(pid, (cand.block.block_id.as_str(), depth));
                }
                Some(&(owner_id, owner_depth)) => {
                    if depth < owner_depth
                        || (depth == owner_depth && cand.block.block_id.as_str() < owner_id)
                    {
                        pid_owner.insert(pid, (cand.block.block_id.as_str(), depth));
                    }
                }
            }
        }
    }

    let mut owned_by_block: HashMap<&str, HashSet<u32>> = HashMap::new();
    for (&pid, &(owner_id, _)) in &pid_owner {
        owned_by_block.entry(owner_id).or_default().insert(pid);
    }

    let mut panes_by_session: HashMap<&str, Vec<PaneMetrics>> = HashMap::new();
    let mut all_panes: Vec<PaneMetrics> = Vec::with_capacity(candidates.len());

    for cand in candidates {
        let owned = owned_by_block
            .remove(cand.block.block_id.as_str())
            .unwrap_or_default();

        let mut cpu_sum = 0.0f32;
        let mut rss_sum = 0u64;
        for &pid in &owned {
            if let Some(rec) = table.get(pid) {
                cpu_sum += rec.cpu_percent;
                rss_sum = rss_sum.saturating_add(rec.rss_bytes);
            }
        }

        let tree = match cand.root_pid {
            Some(root) if owned.contains(&root) => build_process_node(
                root,
                &table,
                &owned,
                cand.foreground_pid,
                &mut HashSet::new(),
            )
            .into_iter()
            .collect(),
            _ => Vec::new(),
        };

        let is_exited = cand
            .block
            .process
            .as_ref()
            .and_then(|p| p.last_exit.as_ref())
            .is_some();
        let is_detached = cand.block.placement == "detached";

        let status = if is_exited {
            PaneStatus::Exited
        } else if is_detached {
            PaneStatus::Detached
        } else if !owned.is_empty() {
            PaneStatus::Running
        } else {
            PaneStatus::Idle
        };

        let foreground_process =
            resolve_foreground_label(cand.block, &owned, &table, status, cand.foreground_pid);
        let label = format_pane_label(cand.block);

        let pane = PaneMetrics {
            block_id: cand.block.block_id.clone(),
            session_id: cand.session_id.to_string(),
            session_label: cand.session_label,
            window_id: cand.block.window_id.clone(),
            window_label: cand.block.window_label.clone(),
            window_index: cand.block.window_index,
            layer_kind: cand.block.layer_kind.clone(),
            label,
            foreground_process,
            status,
            is_focused: cand.block.is_focused && cand.block.is_active_window,
            cpu_percent: cpu_sum,
            rss_bytes: rss_sum,
            process_count: owned.len(),
            root_pid: cand.root_pid,
            tree,
        };

        panes_by_session
            .entry(cand.session_id)
            .or_default()
            .push(pane.clone());
        all_panes.push(pane);
    }

    let mut sessions = Vec::with_capacity(session_order.len());
    let mut total_panes = 0usize;
    let mut total_procs = 0usize;
    let mut total_cpu = 0.0f32;
    let mut total_rss = 0u64;

    for (session_id, label, active_window_id) in session_order {
        let panes = panes_by_session
            .remove(session_id.as_str())
            .unwrap_or_default();
        let pane_count = panes.len();
        let process_count: usize = panes.iter().map(|p| p.process_count).sum();
        let cpu_percent: f32 = panes.iter().map(|p| p.cpu_percent).sum();
        let rss_bytes: u64 = panes
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.rss_bytes));

        let top_process = panes
            .iter()
            .max_by(|a, b| {
                a.cpu_percent
                    .total_cmp(&b.cpu_percent)
                    .then_with(|| a.rss_bytes.cmp(&b.rss_bytes))
            })
            .map(|p| p.foreground_process.clone())
            .unwrap_or_else(|| "—".to_string());

        total_panes += pane_count;
        total_procs += process_count;
        total_cpu += cpu_percent;
        total_rss = total_rss.saturating_add(rss_bytes);

        sessions.push(SessionMetrics {
            session_id,
            label,
            active_window_id,
            pane_count,
            process_count,
            cpu_percent,
            rss_bytes,
            top_process,
            panes,
        });
    }

    MonitorSnapshot {
        host_name: system.host_name.clone(),
        logical_cores: system.logical_cores,
        system_cpu_percent: system.total_cpu_percent,
        system_used_memory_bytes: system.used_memory_bytes,
        system_total_memory_bytes: system.total_memory_bytes,
        rex_totals: RexTotals {
            session_count: sessions.len(),
            pane_count: total_panes,
            process_count: total_procs,
            cpu_percent: total_cpu,
            rss_bytes: total_rss,
        },
        sessions,
        panes: all_panes,
        own_pane,
    }
}

fn build_process_node(
    pid: u32,
    table: &ProcessTable<'_>,
    owned: &HashSet<u32>,
    foreground_pid: Option<u32>,
    visited: &mut HashSet<u32>,
) -> Option<ProcessNode> {
    if !owned.contains(&pid) || !visited.insert(pid) {
        return None;
    }
    let rec = table.get(pid)?;
    let mut children = Vec::new();
    for &child_pid in table.children_of(pid) {
        if let Some(child_node) =
            build_process_node(child_pid, table, owned, foreground_pid, visited)
        {
            children.push(child_node);
        }
    }
    children.sort_by(|a, b| {
        b.cpu_percent
            .total_cmp(&a.cpu_percent)
            .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    Some(ProcessNode {
        pid: rec.pid,
        name: rec.name.clone(),
        start_time: rec.start_time,
        cpu_percent: rec.cpu_percent,
        rss_bytes: rec.rss_bytes,
        is_foreground: foreground_pid == Some(rec.pid),
        children,
    })
}

fn expected_names(info: &RexProcessInfo) -> Vec<String> {
    let mut names = Vec::with_capacity(4);
    if !info.name.is_empty() {
        names.push(info.name.to_ascii_lowercase());
    }
    if let Some(argv0) = info.argv0.as_deref() {
        let trimmed = argv0.trim_start_matches('-');
        if let Some(base) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) {
            let low = base.to_ascii_lowercase();
            if !low.is_empty() && !names.contains(&low) {
                names.push(low);
            }
        }
    }
    for p in [info.path.as_deref(), info.invoked_path.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some(base) = Path::new(p).file_name().and_then(|s| s.to_str()) {
            let low = base.to_ascii_lowercase();
            if !low.is_empty() && !names.contains(&low) {
                names.push(low);
            }
        }
    }
    names
}

fn names_match(info: &RexProcessInfo, os_name: &str) -> bool {
    let expected = expected_names(info);
    if expected.is_empty() {
        return true;
    }
    let live = os_name.trim_start_matches('-').to_ascii_lowercase();
    let live_base = Path::new(&live)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&live);
    expected
        .iter()
        .any(|cand| cand == live_base || cand == &live)
}

fn short_id(id: &str) -> &str {
    let raw = id.split(':').next_back().unwrap_or(id);
    if raw.len() > 6 {
        &raw[raw.len() - 6..]
    } else {
        raw
    }
}

fn format_session_label(label: &str, session_id: &str) -> String {
    let trimmed = label.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        format!("…{}", short_id(session_id))
    }
}

fn format_pane_label(block: &RexBlock) -> String {
    let label = block.label.trim();
    if !label.is_empty() && label != "shell" {
        return label.to_string();
    }
    if let Some(title) = block.terminal_title.as_deref() {
        let cleaned: String = title
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if !label.is_empty() {
        label.to_string()
    } else {
        format!("pane …{}", short_id(&block.block_id))
    }
}

fn resolve_foreground_label(
    block: &RexBlock,
    owned: &HashSet<u32>,
    table: &ProcessTable<'_>,
    status: PaneStatus,
    validated_fg_pid: Option<u32>,
) -> String {
    if status == PaneStatus::Exited {
        return "(exited)".to_string();
    }

    if let Some(fg_info) = block.process.as_ref().and_then(|p| p.foreground.as_ref()) {
        if validated_fg_pid == Some(fg_info.pid) && owned.contains(&fg_info.pid) {
            return format_rex_process_name(fg_info);
        }
    }

    if let Some(best) = owned
        .iter()
        .filter_map(|pid| table.get(*pid))
        .max_by(|a, b| {
            a.cpu_percent
                .total_cmp(&b.cpu_percent)
                .then_with(|| a.rss_bytes.cmp(&b.rss_bytes))
                .then_with(|| b.pid.cmp(&a.pid))
        })
    {
        return best.name.clone();
    }

    "(idle)".to_string()
}

fn format_rex_process_name(info: &RexProcessInfo) -> String {
    let base = if !info.name.is_empty() {
        info.name.as_str()
    } else if let Some(argv0) = info.argv0.as_deref() {
        argv0.trim_start_matches('-')
    } else {
        return "(unknown)".to_string();
    };
    if let Some(script) = info.script.as_deref() {
        if let Some(file) = Path::new(script).file_name().and_then(|s| s.to_str()) {
            if !file.is_empty() {
                return format!("{base} {file}");
            }
        }
    }
    base.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rex::{RexExitInfo, RexSession, RexTerminalProcess};

    fn sys_proc(
        pid: u32,
        ppid: Option<u32>,
        name: &str,
        start_time: u64,
        cpu: f32,
        rss: u64,
    ) -> ProcessRecord {
        ProcessRecord {
            pid,
            ppid,
            name: name.to_string(),
            start_time,
            cpu_percent: cpu,
            rss_bytes: rss,
        }
    }

    fn sys_snapshot(procs: Vec<ProcessRecord>) -> SystemSnapshot {
        SystemSnapshot {
            host_name: "macbook".to_string(),
            logical_cores: 10,
            total_cpu_percent: 25.0,
            total_memory_bytes: 32 * 1024 * 1024 * 1024,
            used_memory_bytes: 12 * 1024 * 1024 * 1024,
            processes: procs.into_iter().map(|p| (p.pid, p)).collect(),
        }
    }

    fn term_block(id: &str, label: &str, child: Option<RexProcessInfo>) -> RexBlock {
        RexBlock {
            block_id: id.to_string(),
            label: label.to_string(),
            creator_name: "com.superlogical.terminal".to_string(),
            flavor: "com.superlogical.terminal.shell".to_string(),
            host_id: "h1".to_string(),
            is_local: true,
            placement: "placed".to_string(),
            process: Some(RexTerminalProcess {
                child,
                foreground: None,
                ancestors: Vec::new(),
                home: None,
                last_exit: None,
            }),
            ..RexBlock::default()
        }
    }

    fn rex_proc(pid: u32, name: &str) -> RexProcessInfo {
        RexProcessInfo {
            pid,
            user_id: 501,
            name: name.to_string(),
            argv0: Some(name.to_string()),
            ..RexProcessInfo::default()
        }
    }

    #[test]
    fn aggregates_recursive_tree_cpu_and_rss() {
        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "api".to_string(),
                blocks: vec![RexBlock {
                    process: Some(RexTerminalProcess {
                        child: Some(rex_proc(100, "zsh")),
                        foreground: Some(RexProcessInfo {
                            pid: 102,
                            name: "python3".to_string(),
                            script: Some("/app/server.py".to_string()),
                            ..RexProcessInfo::default()
                        }),
                        ancestors: vec![rex_proc(100, "zsh")],
                        ..RexTerminalProcess::default()
                    }),
                    ..term_block("block:1", "server", None)
                }],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };

        let sys = sys_snapshot(vec![
            sys_proc(100, Some(1), "zsh", 10, 1.5, 1000),
            sys_proc(101, Some(100), "uv", 11, 2.5, 2000),
            sys_proc(102, Some(101), "python3", 12, 120.0, 50_000),
            sys_proc(999, Some(1), "Finder", 1, 5.0, 999_999),
        ]);

        let mut tracker = PidIdentityTracker::new();
        let snap = aggregate(Some(&rex), &sys, None, 800, &mut tracker);

        assert_eq!(snap.panes.len(), 1);
        let pane = &snap.panes[0];
        assert_eq!(pane.process_count, 3);
        assert!((pane.cpu_percent - 124.0).abs() < 0.01);
        assert_eq!(pane.rss_bytes, 53_000);
        assert_eq!(pane.foreground_process, "python3 server.py");
        assert_eq!(pane.tree.len(), 1);
        assert!(pane.tree[0].children[0].children[0].is_foreground);
        assert_eq!(snap.rex_totals.process_count, 3);
    }

    #[test]
    fn prevents_double_counting_on_overlapping_process_trees() {
        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                blocks: vec![
                    term_block("block:a", "outer", Some(rex_proc(100, "zsh"))),
                    term_block("block:b", "inner", Some(rex_proc(200, "zsh"))),
                ],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };

        let sys = sys_snapshot(vec![
            sys_proc(100, Some(1), "zsh", 10, 1.0, 100),
            sys_proc(200, Some(100), "zsh", 11, 2.0, 200),
            sys_proc(300, Some(200), "cargo", 12, 80.0, 5000),
        ]);

        let mut tracker = PidIdentityTracker::new();
        let snap = aggregate(Some(&rex), &sys, None, 999, &mut tracker);

        let outer = snap.panes.iter().find(|p| p.block_id == "block:a").unwrap();
        let inner = snap.panes.iter().find(|p| p.block_id == "block:b").unwrap();

        assert_eq!(outer.process_count, 1);
        assert_eq!(outer.rss_bytes, 100);
        assert_eq!(outer.tree[0].children.len(), 0);
        assert_eq!(inner.process_count, 2);
        assert_eq!(inner.rss_bytes, 5200);
        assert_eq!(snap.rex_totals.process_count, 3);
        assert_eq!(snap.rex_totals.rss_bytes, 5300);
        assert!((snap.rex_totals.cpu_percent - 83.0).abs() < 0.01);
    }

    #[test]
    fn rejects_pid_reuse_by_start_time_and_name_and_exit() {
        let mut tracker = PidIdentityTracker::new();
        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                blocks: vec![term_block("block:1", "sh", Some(rex_proc(100, "zsh")))],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };

        // Initial valid sample establishes (pid=100, start_time=10).
        let sys1 = sys_snapshot(vec![sys_proc(100, Some(1), "zsh", 10, 1.0, 1000)]);
        let snap1 = aggregate(Some(&rex), &sys1, None, 999, &mut tracker);
        assert_eq!(snap1.panes[0].process_count, 1);

        // Same PID, same name, different start_time => reused PID rejected.
        let sys2 = sys_snapshot(vec![sys_proc(100, Some(1), "zsh", 999, 50.0, 99999)]);
        let snap2 = aggregate(Some(&rex), &sys2, None, 999, &mut tracker);
        assert_eq!(snap2.panes[0].process_count, 0);
        assert_eq!(snap2.panes[0].status, PaneStatus::Idle);

        // Fresh tracker with different executable name => rejected immediately.
        let mut tracker2 = PidIdentityTracker::new();
        let sys3 = sys_snapshot(vec![sys_proc(100, Some(1), "nginx", 500, 10.0, 20000)]);
        let snap3 = aggregate(Some(&rex), &sys3, None, 999, &mut tracker2);
        assert_eq!(snap3.panes[0].process_count, 0);

        // Exited terminal with last_exit set => never attributes reused PID.
        let rex_exited = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                blocks: vec![RexBlock {
                    process: Some(RexTerminalProcess {
                        child: Some(rex_proc(100, "zsh")),
                        last_exit: Some(RexExitInfo {
                            exit_code: 0,
                            error: None,
                        }),
                        ..RexTerminalProcess::default()
                    }),
                    ..term_block("block:1", "sh", None)
                }],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };
        let mut tracker3 = PidIdentityTracker::new();
        let snap4 = aggregate(Some(&rex_exited), &sys1, None, 999, &mut tracker3);
        assert_eq!(snap4.panes[0].status, PaneStatus::Exited);
        assert_eq!(snap4.panes[0].foreground_process, "(exited)");
        assert_eq!(snap4.panes[0].process_count, 0);
    }

    #[test]
    fn falls_back_to_ancestor_when_macos_login_child_is_missing() {
        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "mac".to_string(),
                blocks: vec![RexBlock {
                    process: Some(RexTerminalProcess {
                        child: Some(rex_proc(500, "login")),
                        ancestors: vec![
                            rex_proc(502, "cargo"),
                            RexProcessInfo {
                                pid: 501,
                                name: "zsh".to_string(),
                                argv0: Some("-zsh".to_string()),
                                ..RexProcessInfo::default()
                            },
                        ],
                        foreground: Some(rex_proc(502, "cargo")),
                        ..RexTerminalProcess::default()
                    }),
                    ..term_block("block:1", "build", None)
                }],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };

        // pid 500 (login) omitted, simulating unreadable root-owned login process.
        let sys = sys_snapshot(vec![
            sys_proc(501, Some(500), "zsh", 20, 0.5, 4000),
            sys_proc(502, Some(501), "cargo", 21, 55.0, 80_000),
        ]);

        let mut tracker = PidIdentityTracker::new();
        let snap = aggregate(Some(&rex), &sys, None, 999, &mut tracker);
        assert_eq!(snap.panes[0].root_pid, Some(501));
        assert_eq!(snap.panes[0].process_count, 2);
        assert_eq!(snap.panes[0].rss_bytes, 84_000);
    }

    #[test]
    fn excludes_own_pane_own_pid_subtree_and_remote_blocks() {
        let mut remote = term_block("block:remote", "ssh", Some(rex_proc(300, "zsh")));
        remote.is_local = false;

        let mut detached = term_block("block:det", "bg", Some(rex_proc(400, "zsh")));
        detached.placement = "detached".to_string();

        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![
                RexSession {
                    session_id: "session:1".to_string(),
                    label: "main".to_string(),
                    blocks: vec![
                        term_block("block:self", "rex-resources", Some(rex_proc(100, "zsh"))),
                        term_block("block:app", "app", Some(rex_proc(200, "zsh"))),
                        remote,
                        detached,
                    ],
                    ..RexSession::default()
                },
                RexSession {
                    session_id: "session:empty".to_string(),
                    label: "empty".to_string(),
                    ..RexSession::default()
                },
            ],
            ..RexSnapshot::default()
        };

        let sys = sys_snapshot(vec![
            sys_proc(100, Some(1), "zsh", 1, 1.0, 100),
            sys_proc(200, Some(1), "zsh", 2, 1.0, 200),
            sys_proc(250, Some(200), "rex-resources", 3, 5.0, 5000),
            sys_proc(251, Some(250), "rex", 4, 2.0, 3000),
            sys_proc(260, Some(200), "node", 5, 12.0, 20_000),
            sys_proc(300, Some(1), "zsh", 6, 99.0, 99_000),
            sys_proc(400, Some(1), "zsh", 7, 3.0, 3000),
        ]);

        let mut tracker = PidIdentityTracker::new();
        let snap = aggregate(Some(&rex), &sys, Some("block:self"), 250, &mut tracker);

        assert_eq!(snap.own_pane.as_ref().unwrap().block_id, "block:self");
        assert_eq!(snap.sessions.len(), 2);
        assert_eq!(snap.sessions[1].label, "empty");
        assert_eq!(snap.sessions[1].pane_count, 0);
        assert_eq!(snap.panes.len(), 2);

        let app = snap
            .panes
            .iter()
            .find(|p| p.block_id == "block:app")
            .unwrap();
        assert_eq!(app.process_count, 2); // 200 + 260; 250 (self) and 251 (child) excluded
        assert_eq!(app.rss_bytes, 20_200);

        let det = snap
            .panes
            .iter()
            .find(|p| p.block_id == "block:det")
            .unwrap();
        assert_eq!(det.status, PaneStatus::Detached);
        assert_eq!(det.process_count, 1);
    }
}
