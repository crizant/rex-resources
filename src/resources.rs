use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;

use crate::process::{ProcessRecord, ProcessTable, SystemSnapshot};
use crate::rex::{RexBlock, RexProcessInfo, RexSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PaneStatus {
    Running,
    Exited,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MetricsStatus {
    Verified,
    Partial,
    Unavailable,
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
    pub tab_label: String,
    pub window_index: Option<usize>,
    pub layer_kind: Option<String>,
    pub owner: Option<String>,
    pub label: String,
    pub foreground_process: String,
    pub status: PaneStatus,
    pub is_detached: bool,
    pub is_focused: bool,
    pub metrics_status: MetricsStatus,
    pub attribution_note: Option<String>,
    pub cpu_percent: Option<f32>,
    pub rss_bytes: Option<u64>,
    pub process_count: Option<usize>,
    pub root_pid: Option<u32>,
    pub tree: Vec<ProcessNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TabMetrics {
    pub tab_key: String,
    pub session_id: String,
    pub session_label: String,
    pub window_id: Option<String>,
    pub window_index: Option<usize>,
    pub label: String,
    pub is_active: bool,
    pub is_detached_group: bool,
    pub pane_count: usize,
    pub unavailable_pane_count: usize,
    pub process_count: Option<usize>,
    pub cpu_percent: Option<f32>,
    pub rss_bytes: Option<u64>,
    pub metrics_status: MetricsStatus,
    pub top_process: String,
    pub pane_ids: Vec<String>,
    #[serde(skip)]
    pub pane_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionMetrics {
    pub session_id: String,
    pub label: String,
    pub active_window_id: Option<String>,
    pub partial: bool,
    pub tab_count: usize,
    pub pane_count: usize,
    pub unavailable_pane_count: usize,
    pub process_count: Option<usize>,
    pub cpu_percent: Option<f32>,
    pub rss_bytes: Option<u64>,
    pub metrics_status: MetricsStatus,
    pub top_process: String,
    pub pane_ids: Vec<String>,
    #[serde(skip)]
    pub pane_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RexTotals {
    pub session_count: usize,
    pub tab_count: usize,
    pub pane_count: usize,
    pub unavailable_pane_count: usize,
    pub process_count: Option<usize>,
    pub cpu_percent: Option<f32>,
    pub rss_bytes: Option<u64>,
    pub metrics_status: MetricsStatus,
}

impl Default for RexTotals {
    fn default() -> Self {
        Self {
            session_count: 0,
            tab_count: 0,
            pane_count: 0,
            unavailable_pane_count: 0,
            process_count: Some(0),
            cpu_percent: Some(0.0),
            rss_bytes: Some(0),
            metrics_status: MetricsStatus::Verified,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnPaneInfo {
    pub block_id: String,
    pub session_id: String,
    pub window_id: Option<String>,
    pub layer_id: Option<String>,
    pub layer_kind: Option<String>,
    pub layer_state: Option<String>,
    pub owner: Option<String>,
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
    pub tabs: Vec<TabMetrics>,
    pub panes: Vec<PaneMetrics>,
    pub own_pane: Option<OwnPaneInfo>,
    pub warnings: Vec<String>,
    pub partial_discovery: bool,
}

#[derive(Debug, Default)]
struct BlockPidState {
    session_id: String,
    verified: HashMap<u32, u64>,
    invalidated: HashSet<u32>,
}

enum RootResolution {
    Resolved(u32),
    Exited,
    Unavailable(String),
}

#[derive(Debug, Default)]
pub struct PidIdentityTracker {
    states: HashMap<String, BlockPidState>,
}

impl PidIdentityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn evaluate_candidate(
        state: &mut BlockPidState,
        info: &RexProcessInfo,
        record: &ProcessRecord,
    ) -> Result<u32, String> {
        if state.invalidated.contains(&info.pid) {
            return Err(format!("PID {} rejected as reused", info.pid));
        }
        if let Some(&prev_start) = state.verified.get(&info.pid) {
            if prev_start != record.start_time {
                state.verified.remove(&info.pid);
                state.invalidated.insert(info.pid);
                return Err(format!("PID {} reused (start time changed)", info.pid));
            }
        }
        if !names_match(info, &record.name) {
            state.verified.remove(&info.pid);
            state.invalidated.insert(info.pid);
            return Err(format!(
                "PID {} name mismatch (expected {}, got {})",
                info.pid, info.name, record.name
            ));
        }
        state.verified.insert(info.pid, record.start_time);
        Ok(record.pid)
    }

    fn resolve_root(
        &mut self,
        session_id: &str,
        block: &RexBlock,
        table: &ProcessTable<'_>,
    ) -> RootResolution {
        let state = self.states.entry(block.block_id.clone()).or_default();
        state.session_id.clear();
        state.session_id.push_str(session_id);

        let Some(proc_meta) = block.process.as_ref() else {
            // Preserve existing identity state across transient RPC failures.
            let reason = block
                .process_error
                .clone()
                .unwrap_or_else(|| "process metadata unavailable".to_string());
            return RootResolution::Unavailable(reason);
        };

        let mut reported_pids = HashSet::new();
        if let Some(child) = proc_meta.child.as_ref() {
            reported_pids.insert(child.pid);
        }
        for anc in &proc_meta.ancestors {
            reported_pids.insert(anc.pid);
        }
        if let Some(fg) = proc_meta.foreground.as_ref() {
            reported_pids.insert(fg.pid);
        }

        if proc_meta.last_exit.is_some() {
            state.verified.clear();
            state.invalidated.extend(reported_pids);
            return RootResolution::Exited;
        }

        // Only forget verified/invalidated identities once Rex stops reporting that PID,
        // so a rejected reused PID stays rejected across consecutive refreshes.
        state.verified.retain(|pid, _| reported_pids.contains(pid));
        state.invalidated.retain(|pid| reported_pids.contains(pid));

        let mut last_reason: Option<String> = None;

        // Primary root: terminal's direct child process (e.g. login or shell).
        if let Some(child) = proc_meta.child.as_ref() {
            if state.invalidated.contains(&child.pid) {
                return RootResolution::Unavailable(format!(
                    "PID {} rejected as reused",
                    child.pid
                ));
            }
            if let Some(record) = table.get(child.pid) {
                return match Self::evaluate_candidate(state, child, record) {
                    Ok(pid) => RootResolution::Resolved(pid),
                    Err(reason) => RootResolution::Unavailable(reason),
                };
            }
            if state.verified.remove(&child.pid).is_some() {
                state.invalidated.insert(child.pid);
                return RootResolution::Unavailable(format!(
                    "root PID {} exited or disappeared",
                    child.pid
                ));
            }
            last_reason = Some(format!("root PID {} not found in OS table", child.pid));
        }

        // Fallback when `child` is absent from sysinfo (e.g. macOS root-owned
        // `/usr/bin/login` unreadable by unprivileged user): pick the oldest
        // validated Rex-reported ancestor, then foreground process.
        for ancestor in proc_meta.ancestors.iter().rev() {
            if state.invalidated.contains(&ancestor.pid) {
                last_reason = Some(format!("PID {} rejected as reused", ancestor.pid));
                continue;
            }
            if let Some(record) = table.get(ancestor.pid) {
                match Self::evaluate_candidate(state, ancestor, record) {
                    Ok(pid) => return RootResolution::Resolved(pid),
                    Err(reason) => last_reason = Some(reason),
                }
            } else if state.verified.remove(&ancestor.pid).is_some() {
                state.invalidated.insert(ancestor.pid);
                last_reason = Some(format!("ancestor PID {} disappeared", ancestor.pid));
            }
        }

        if let Some(fg) = proc_meta.foreground.as_ref() {
            if state.invalidated.contains(&fg.pid) {
                last_reason = Some(format!("PID {} rejected as reused", fg.pid));
            } else if let Some(record) = table.get(fg.pid) {
                match Self::evaluate_candidate(state, fg, record) {
                    Ok(pid) => return RootResolution::Resolved(pid),
                    Err(reason) => last_reason = Some(reason),
                }
            } else if state.verified.remove(&fg.pid).is_some() {
                state.invalidated.insert(fg.pid);
                last_reason = Some(format!("foreground PID {} disappeared", fg.pid));
            }
        }

        RootResolution::Unavailable(
            last_reason.unwrap_or_else(|| "no root process reported by Rex".to_string()),
        )
    }

    fn retain_authoritative(
        &mut self,
        present_sessions: &HashSet<&str>,
        complete_sessions: &HashSet<&str>,
        live_blocks: &HashSet<&str>,
    ) {
        self.states.retain(|block_id, state| {
            // Keep identities for sessions still present whose block list was incomplete;
            // only drop state once an authoritative snapshot confirms session or block removal.
            present_sessions.contains(state.session_id.as_str())
                && (!complete_sessions.contains(state.session_id.as_str())
                    || live_blocks.contains(block_id.as_str()))
        });
    }

    #[cfg(test)]
    fn tracked_block_count(&self) -> usize {
        self.states.len()
    }
}

struct PaneCandidate<'a> {
    session_id: &'a str,
    session_label: String,
    block: &'a RexBlock,
    resolution: RootResolution,
    reachable: HashMap<u32, usize>,
    foreground_pid: Option<u32>,
}

struct SessionOrderEntry<'a> {
    session_id: &'a str,
    label: String,
    active_window_id: Option<String>,
    partial: bool,
    blocks_complete: bool,
    windows: &'a [crate::rex::RexWindow],
}

pub fn aggregate(
    rex_snapshot: Option<&RexSnapshot>,
    system: &SystemSnapshot,
    self_block_id: Option<&str>,
    self_pid: u32,
    topology_stale: bool,
    tracker: &mut PidIdentityTracker,
) -> MonitorSnapshot {
    let table = ProcessTable::build(&system.processes);
    let excluded_pids = table.subtree_pids(self_pid);

    let Some(rex) = rex_snapshot else {
        // Never discard PID reuse state when Rex is temporarily unreachable.
        return MonitorSnapshot {
            host_name: system.host_name.clone(),
            logical_cores: system.logical_cores,
            system_cpu_percent: system.total_cpu_percent,
            system_used_memory_bytes: system.used_memory_bytes,
            system_total_memory_bytes: system.total_memory_bytes,
            rex_totals: RexTotals {
                session_count: 0,
                tab_count: 0,
                pane_count: 0,
                unavailable_pane_count: 0,
                process_count: None,
                cpu_percent: None,
                rss_bytes: None,
                metrics_status: MetricsStatus::Unavailable,
            },
            partial_discovery: true,
            ..MonitorSnapshot::default()
        };
    };

    let topology_complete = rex.is_topology_complete();
    let mut own_pane: Option<OwnPaneInfo> = None;
    let mut present_sessions: HashSet<&str> = HashSet::new();
    let mut complete_sessions: HashSet<&str> = HashSet::new();
    let mut live_block_ids: HashSet<&str> = HashSet::new();
    let mut candidates: Vec<PaneCandidate<'_>> = Vec::new();
    let mut session_order: Vec<SessionOrderEntry<'_>> = Vec::new();

    for session in &rex.sessions {
        let sid = session.session_id.as_str();
        let blocks_complete = session.is_blocks_complete();
        present_sessions.insert(sid);
        if blocks_complete {
            complete_sessions.insert(sid);
        }

        let session_label = format_session_label(&session.label, &session.session_id);
        session_order.push(SessionOrderEntry {
            session_id: sid,
            label: session_label.clone(),
            active_window_id: session.active_window_id.clone(),
            partial: session.partial,
            blocks_complete,
            windows: &session.windows,
        });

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
                    layer_state: block.layer_state.clone(),
                    owner: block.owner.clone(),
                });
                continue;
            }

            live_block_ids.insert(block.block_id.as_str());
            let resolution = tracker.resolve_root(sid, block, &table);
            let reachable = match resolution {
                RootResolution::Resolved(root) => {
                    table.reachable_with_depth(&[root], &excluded_pids)
                }
                RootResolution::Exited | RootResolution::Unavailable(_) => HashMap::new(),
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
                session_id: sid,
                session_label: session_label.clone(),
                block,
                resolution,
                reachable,
                foreground_pid,
            });
        }
    }

    if topology_complete && !topology_stale {
        tracker.retain_authoritative(&present_sessions, &complete_sessions, &live_block_ids);
    }

    let mut owned_by_block = assign_pid_owners(&candidates);
    let mut pane_indices_by_session: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut all_panes: Vec<PaneMetrics> = Vec::with_capacity(candidates.len());

    for cand in candidates {
        let owned = owned_by_block
            .remove(cand.block.block_id.as_str())
            .unwrap_or_default();
        let pane_idx = all_panes.len();
        pane_indices_by_session
            .entry(cand.session_id)
            .or_default()
            .push(pane_idx);
        all_panes.push(build_pane_metrics(cand, owned, &table, topology_stale));
    }

    let mut sessions = Vec::with_capacity(session_order.len());
    let mut tabs = Vec::new();
    let any_session_incomplete = session_order.iter().any(|e| !e.blocks_complete);

    for entry in session_order {
        let pane_indices = pane_indices_by_session
            .remove(entry.session_id)
            .unwrap_or_default();
        let session_incomplete = topology_stale || !topology_complete || !entry.blocks_complete;
        let session_tabs = build_session_tabs(
            entry.session_id,
            &entry.label,
            entry.windows,
            entry.active_window_id.as_deref(),
            &all_panes,
            &pane_indices,
            own_pane.as_ref(),
            session_incomplete,
        );
        let tab_count = session_tabs.len();
        tabs.extend(session_tabs);

        let agg = summarize_panes(&all_panes, &pane_indices, session_incomplete);
        let top_process = pick_top_process(&all_panes, &pane_indices);
        let pane_ids = collect_pane_ids(&all_panes, &pane_indices);
        let session_partial =
            entry.partial || session_incomplete || agg.metrics_status != MetricsStatus::Verified;

        sessions.push(SessionMetrics {
            session_id: entry.session_id.to_string(),
            label: entry.label,
            active_window_id: entry.active_window_id,
            partial: session_partial,
            tab_count,
            pane_count: pane_indices.len(),
            unavailable_pane_count: agg.unavailable_pane_count,
            process_count: agg.process_count,
            cpu_percent: agg.cpu_percent,
            rss_bytes: agg.rss_bytes,
            metrics_status: agg.metrics_status,
            top_process,
            pane_ids,
            pane_indices,
        });
    }

    let all_indices: Vec<usize> = (0..all_panes.len()).collect();
    let totals_incomplete = topology_stale || !topology_complete || any_session_incomplete;
    let total_agg = summarize_panes(&all_panes, &all_indices, totals_incomplete);
    let warnings = bound_warnings(rex.warnings.clone());
    let partial_discovery = topology_stale
        || !topology_complete
        || !warnings.is_empty()
        || sessions.iter().any(|s| s.partial)
        || total_agg.metrics_status != MetricsStatus::Verified;

    MonitorSnapshot {
        host_name: system.host_name.clone(),
        logical_cores: system.logical_cores,
        system_cpu_percent: system.total_cpu_percent,
        system_used_memory_bytes: system.used_memory_bytes,
        system_total_memory_bytes: system.total_memory_bytes,
        rex_totals: RexTotals {
            session_count: sessions.len(),
            tab_count: tabs.len(),
            pane_count: all_panes.len(),
            unavailable_pane_count: total_agg.unavailable_pane_count,
            process_count: total_agg.process_count,
            cpu_percent: total_agg.cpu_percent,
            rss_bytes: total_agg.rss_bytes,
            metrics_status: total_agg.metrics_status,
        },
        sessions,
        tabs,
        panes: all_panes,
        own_pane,
        warnings,
        partial_discovery,
    }
}

/// Assigns every reachable PID to at most one owning pane to prevent double counting.
/// Smallest depth from a pane root wins (deepest/most specific pane claims its subtree),
/// with deterministic tie-breaking by lexicographically smallest block_id.
fn assign_pid_owners<'a>(candidates: &[PaneCandidate<'a>]) -> HashMap<&'a str, HashSet<u32>> {
    let mut pid_owner: HashMap<u32, (&'a str, usize)> = HashMap::new();
    for cand in candidates {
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

    let mut owned_by_block: HashMap<&'a str, HashSet<u32>> = HashMap::new();
    for (&pid, &(owner_id, _)) in &pid_owner {
        owned_by_block.entry(owner_id).or_default().insert(pid);
    }
    owned_by_block
}

fn build_pane_metrics(
    cand: PaneCandidate<'_>,
    owned: HashSet<u32>,
    table: &ProcessTable<'_>,
    topology_stale: bool,
) -> PaneMetrics {
    let is_detached = cand.block.placement == "detached";
    let (status, mut metrics_status, attribution_note, root_pid, cpu_opt, rss_opt, procs_opt, tree) =
        match cand.resolution {
            RootResolution::Exited => (
                PaneStatus::Exited,
                MetricsStatus::Verified,
                None,
                None,
                Some(0.0),
                Some(0),
                Some(0),
                Vec::new(),
            ),
            RootResolution::Unavailable(reason) => (
                PaneStatus::Unavailable,
                MetricsStatus::Unavailable,
                Some(reason),
                None,
                None,
                None,
                None,
                Vec::new(),
            ),
            RootResolution::Resolved(root) => {
                if owned.is_empty() {
                    (
                        PaneStatus::Unavailable,
                        MetricsStatus::Unavailable,
                        Some("process subtree excluded or owned by another pane".to_string()),
                        Some(root),
                        None,
                        None,
                        None,
                        Vec::new(),
                    )
                } else {
                    let mut cpu_sum = 0.0f32;
                    let mut rss_sum = 0u64;
                    for &pid in &owned {
                        if let Some(rec) = table.get(pid) {
                            cpu_sum += rec.cpu_percent;
                            rss_sum = rss_sum.saturating_add(rec.rss_bytes);
                        }
                    }
                    let tree = if owned.contains(&root) {
                        build_process_node(
                            root,
                            table,
                            &owned,
                            cand.foreground_pid,
                            &mut HashSet::new(),
                        )
                        .into_iter()
                        .collect()
                    } else {
                        Vec::new()
                    };
                    (
                        PaneStatus::Running,
                        MetricsStatus::Verified,
                        None,
                        Some(root),
                        Some(cpu_sum),
                        Some(rss_sum),
                        Some(owned.len()),
                        tree,
                    )
                }
            }
        };

    if topology_stale && metrics_status == MetricsStatus::Verified {
        metrics_status = MetricsStatus::Partial;
    }

    let foreground_process =
        resolve_foreground_label(cand.block, &owned, table, status, cand.foreground_pid);
    let label = format_pane_label(cand.block);
    let tab_label = format_tab_label(
        &cand.block.window_label,
        cand.block.window_index,
        cand.block.window_id.as_deref(),
        is_detached,
    );

    PaneMetrics {
        block_id: cand.block.block_id.clone(),
        session_id: cand.session_id.to_string(),
        session_label: cand.session_label,
        window_id: cand.block.window_id.clone(),
        window_label: cand.block.window_label.clone(),
        tab_label,
        window_index: cand.block.window_index,
        layer_kind: cand.block.layer_kind.clone(),
        owner: cand.block.owner.clone(),
        label,
        foreground_process,
        status,
        is_detached,
        is_focused: cand.block.is_focused && cand.block.is_active_window,
        metrics_status,
        attribution_note,
        cpu_percent: cpu_opt,
        rss_bytes: rss_opt,
        process_count: procs_opt,
        root_pid,
        tree,
    }
}

fn bound_warnings(mut warnings: Vec<String>) -> Vec<String> {
    let limit = crate::rex::MAX_WARNINGS;
    if warnings.len() > limit {
        let extra = warnings.len() - limit;
        warnings.truncate(limit);
        warnings.push(format!("... and {extra} more warnings"));
    }
    warnings
}

fn collect_pane_ids(all_panes: &[PaneMetrics], indices: &[usize]) -> Vec<String> {
    indices
        .iter()
        .filter_map(|&idx| all_panes.get(idx).map(|p| p.block_id.clone()))
        .collect()
}

struct AggregateSummary {
    unavailable_pane_count: usize,
    process_count: Option<usize>,
    cpu_percent: Option<f32>,
    rss_bytes: Option<u64>,
    metrics_status: MetricsStatus,
}

fn summarize_panes(
    all_panes: &[PaneMetrics],
    indices: &[usize],
    incomplete: bool,
) -> AggregateSummary {
    if indices.is_empty() {
        return if incomplete {
            AggregateSummary {
                unavailable_pane_count: 0,
                process_count: None,
                cpu_percent: None,
                rss_bytes: None,
                metrics_status: MetricsStatus::Unavailable,
            }
        } else {
            AggregateSummary {
                unavailable_pane_count: 0,
                process_count: Some(0),
                cpu_percent: Some(0.0),
                rss_bytes: Some(0),
                metrics_status: MetricsStatus::Verified,
            }
        };
    }

    let mut unavailable = 0usize;
    let mut any_partial = false;
    let mut cpu_sum = 0.0f32;
    let mut rss_sum = 0u64;
    let mut proc_sum = 0usize;

    for &idx in indices {
        let Some(p) = all_panes.get(idx) else {
            unavailable += 1;
            continue;
        };
        if p.metrics_status == MetricsStatus::Unavailable {
            unavailable += 1;
            continue;
        }
        if p.metrics_status == MetricsStatus::Partial {
            any_partial = true;
        }
        if let Some(c) = p.cpu_percent {
            cpu_sum += c;
        }
        if let Some(r) = p.rss_bytes {
            rss_sum = rss_sum.saturating_add(r);
        }
        if let Some(n) = p.process_count {
            proc_sum += n;
        }
    }

    if unavailable == indices.len() {
        AggregateSummary {
            unavailable_pane_count: unavailable,
            process_count: None,
            cpu_percent: None,
            rss_bytes: None,
            metrics_status: MetricsStatus::Unavailable,
        }
    } else if unavailable > 0 || any_partial || incomplete {
        AggregateSummary {
            unavailable_pane_count: unavailable,
            process_count: Some(proc_sum),
            cpu_percent: Some(cpu_sum),
            rss_bytes: Some(rss_sum),
            metrics_status: MetricsStatus::Partial,
        }
    } else {
        AggregateSummary {
            unavailable_pane_count: 0,
            process_count: Some(proc_sum),
            cpu_percent: Some(cpu_sum),
            rss_bytes: Some(rss_sum),
            metrics_status: MetricsStatus::Verified,
        }
    }
}

fn pick_top_process(all_panes: &[PaneMetrics], indices: &[usize]) -> String {
    indices
        .iter()
        .filter_map(|&idx| all_panes.get(idx))
        .max_by(|a, b| {
            let a_avail = a.metrics_status != MetricsStatus::Unavailable;
            let b_avail = b.metrics_status != MetricsStatus::Unavailable;
            a_avail
                .cmp(&b_avail)
                .then_with(|| {
                    a.cpu_percent
                        .unwrap_or(0.0)
                        .total_cmp(&b.cpu_percent.unwrap_or(0.0))
                })
                .then_with(|| a.rss_bytes.unwrap_or(0).cmp(&b.rss_bytes.unwrap_or(0)))
        })
        .map(|p| p.foreground_process.clone())
        .unwrap_or_else(|| "—".to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_session_tabs(
    session_id: &str,
    session_label: &str,
    windows: &[crate::rex::RexWindow],
    active_window_id: Option<&str>,
    all_panes: &[PaneMetrics],
    session_pane_indices: &[usize],
    own_pane: Option<&OwnPaneInfo>,
    session_incomplete: bool,
) -> Vec<TabMetrics> {
    let mut panes_by_window: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut detached_panes: Vec<usize> = Vec::new();
    let mut unplaced_panes: Vec<usize> = Vec::new();

    for &idx in session_pane_indices {
        let pane = &all_panes[idx];
        if pane.is_detached {
            detached_panes.push(idx);
        } else if let Some(wid) = pane.window_id.as_deref() {
            panes_by_window.entry(wid).or_default().push(idx);
        } else {
            unplaced_panes.push(idx);
        }
    }

    let own_window_in_session = own_pane
        .filter(|o| o.session_id == session_id)
        .and_then(|o| o.window_id.as_deref());

    let mut seen_windows: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for win in windows {
        seen_windows.insert(win.window_id.clone());
        let win_panes = panes_by_window
            .remove(win.window_id.as_str())
            .unwrap_or_default();
        // Omit a tab whose only block was the excluded monitor pane itself.
        if win_panes.is_empty() && own_window_in_session == Some(win.window_id.as_str()) {
            continue;
        }
        let agg = summarize_panes(all_panes, &win_panes, session_incomplete);
        let top_process = pick_top_process(all_panes, &win_panes);
        let pane_ids = collect_pane_ids(all_panes, &win_panes);
        let label = format_tab_label(
            &win.label,
            if win.index > 0 { Some(win.index) } else { None },
            Some(&win.window_id),
            false,
        );
        out.push(TabMetrics {
            tab_key: win.window_id.clone(),
            session_id: session_id.to_string(),
            session_label: session_label.to_string(),
            window_id: Some(win.window_id.clone()),
            window_index: if win.index > 0 { Some(win.index) } else { None },
            label,
            is_active: win.is_active || active_window_id == Some(win.window_id.as_str()),
            is_detached_group: false,
            pane_count: win_panes.len(),
            unavailable_pane_count: agg.unavailable_pane_count,
            process_count: agg.process_count,
            cpu_percent: agg.cpu_percent,
            rss_bytes: agg.rss_bytes,
            metrics_status: agg.metrics_status,
            top_process,
            pane_ids,
            pane_indices: win_panes,
        });
    }

    // Preserve windows discovered only via blocks (e.g., when session.view failed).
    let mut extra_wids: Vec<&str> = panes_by_window.keys().copied().collect();
    extra_wids.sort_unstable();
    for wid in extra_wids {
        if seen_windows.contains(wid) {
            continue;
        }
        let win_panes = panes_by_window.remove(wid).unwrap_or_default();
        let agg = summarize_panes(all_panes, &win_panes, session_incomplete);
        let top_process = pick_top_process(all_panes, &win_panes);
        let pane_ids = collect_pane_ids(all_panes, &win_panes);
        let first_pane = win_panes.first().and_then(|&idx| all_panes.get(idx));
        let win_index = first_pane.and_then(|p| p.window_index);
        let win_label = first_pane.map(|p| p.window_label.as_str()).unwrap_or("");
        let label = format_tab_label(win_label, win_index, Some(wid), false);
        out.push(TabMetrics {
            tab_key: wid.to_string(),
            session_id: session_id.to_string(),
            session_label: session_label.to_string(),
            window_id: Some(wid.to_string()),
            window_index: win_index,
            label,
            is_active: active_window_id == Some(wid),
            is_detached_group: false,
            pane_count: win_panes.len(),
            unavailable_pane_count: agg.unavailable_pane_count,
            process_count: agg.process_count,
            cpu_percent: agg.cpu_percent,
            rss_bytes: agg.rss_bytes,
            metrics_status: agg.metrics_status,
            top_process,
            pane_ids,
            pane_indices: win_panes,
        });
    }

    if !detached_panes.is_empty() {
        let agg = summarize_panes(all_panes, &detached_panes, session_incomplete);
        let top_process = pick_top_process(all_panes, &detached_panes);
        let pane_ids = collect_pane_ids(all_panes, &detached_panes);
        out.push(TabMetrics {
            tab_key: format!("detached:{session_id}"),
            session_id: session_id.to_string(),
            session_label: session_label.to_string(),
            window_id: None,
            window_index: None,
            label: "(detached)".to_string(),
            is_active: false,
            is_detached_group: true,
            pane_count: detached_panes.len(),
            unavailable_pane_count: agg.unavailable_pane_count,
            process_count: agg.process_count,
            cpu_percent: agg.cpu_percent,
            rss_bytes: agg.rss_bytes,
            metrics_status: agg.metrics_status,
            top_process,
            pane_ids,
            pane_indices: detached_panes,
        });
    }

    if !unplaced_panes.is_empty() {
        let agg = summarize_panes(all_panes, &unplaced_panes, session_incomplete);
        let top_process = pick_top_process(all_panes, &unplaced_panes);
        let pane_ids = collect_pane_ids(all_panes, &unplaced_panes);
        out.push(TabMetrics {
            tab_key: format!("unplaced:{session_id}"),
            session_id: session_id.to_string(),
            session_label: session_label.to_string(),
            window_id: None,
            window_index: None,
            label: "(no tab)".to_string(),
            is_active: false,
            is_detached_group: false,
            pane_count: unplaced_panes.len(),
            unavailable_pane_count: agg.unavailable_pane_count,
            process_count: agg.process_count,
            cpu_percent: agg.cpu_percent,
            rss_bytes: agg.rss_bytes,
            metrics_status: agg.metrics_status,
            top_process,
            pane_ids,
            pane_indices: unplaced_panes,
        });
    }

    out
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

pub fn short_id(id: &str) -> &str {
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

pub fn format_tab_label(
    window_label: &str,
    window_index: Option<usize>,
    window_id: Option<&str>,
    is_detached: bool,
) -> String {
    if is_detached {
        return "(detached)".to_string();
    }
    let trimmed = window_label.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    let clean_wid = window_id.filter(|s| !s.is_empty());
    match (window_index, clean_wid) {
        (Some(idx), Some(wid)) => format!("Tab {idx} (…{})", short_id(wid)),
        (Some(idx), None) => format!("Tab {idx}"),
        (None, Some(wid)) => format!("Tab …{}", short_id(wid)),
        (None, None) => "(no tab)".to_string(),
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
    match status {
        PaneStatus::Exited => return "(exited)".to_string(),
        PaneStatus::Unavailable => return "(unavailable)".to_string(),
        PaneStatus::Running => {}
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
    use crate::rex::{RexExitInfo, RexSession, RexTerminalProcess, RexWindow};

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
        let snap = aggregate(Some(&rex), &sys, None, 800, false, &mut tracker);

        assert_eq!(snap.panes.len(), 1);
        let pane = &snap.panes[0];
        assert_eq!(pane.process_count, Some(3));
        assert!((pane.cpu_percent.unwrap() - 124.0).abs() < 0.01);
        assert_eq!(pane.rss_bytes, Some(53_000));
        assert_eq!(pane.metrics_status, MetricsStatus::Verified);
        assert_eq!(pane.foreground_process, "python3 server.py");
        assert_eq!(pane.tree.len(), 1);
        assert!(pane.tree[0].children[0].children[0].is_foreground);
        assert_eq!(snap.rex_totals.process_count, Some(3));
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
        let snap = aggregate(Some(&rex), &sys, None, 999, false, &mut tracker);

        let outer = snap.panes.iter().find(|p| p.block_id == "block:a").unwrap();
        let inner = snap.panes.iter().find(|p| p.block_id == "block:b").unwrap();

        assert_eq!(outer.process_count, Some(1));
        assert_eq!(outer.rss_bytes, Some(100));
        assert_eq!(outer.tree[0].children.len(), 0);
        assert_eq!(inner.process_count, Some(2));
        assert_eq!(inner.rss_bytes, Some(5200));
        assert_eq!(snap.rex_totals.process_count, Some(3));
        assert_eq!(snap.rex_totals.rss_bytes, Some(5300));
        assert!((snap.rex_totals.cpu_percent.unwrap() - 83.0).abs() < 0.01);
    }

    #[test]
    fn rejects_pid_reuse_across_consecutive_refreshes_and_exit() {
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

        // Refresh 1: valid (pid=100, start_time=10).
        let sys1 = sys_snapshot(vec![sys_proc(100, Some(1), "zsh", 10, 1.0, 1000)]);
        let snap1 = aggregate(Some(&rex), &sys1, None, 999, false, &mut tracker);
        assert_eq!(snap1.panes[0].process_count, Some(1));
        assert_eq!(snap1.panes[0].status, PaneStatus::Running);

        // Refresh 2: same PID, same name, different start_time => rejected & invalidated.
        let sys2 = sys_snapshot(vec![sys_proc(100, Some(1), "zsh", 999, 50.0, 99999)]);
        let snap2 = aggregate(Some(&rex), &sys2, None, 999, false, &mut tracker);
        assert_eq!(snap2.panes[0].status, PaneStatus::Unavailable);
        assert_eq!(snap2.panes[0].metrics_status, MetricsStatus::Unavailable);
        assert_eq!(snap2.panes[0].process_count, None);
        assert_eq!(snap2.panes[0].cpu_percent, None);
        assert_eq!(snap2.panes[0].rss_bytes, None);
        assert_eq!(snap2.panes[0].foreground_process, "(unavailable)");

        // Refresh 3 & 4: unchanged Rex metadata => MUST stay rejected, never re-accepted.
        let snap3 = aggregate(Some(&rex), &sys2, None, 999, false, &mut tracker);
        assert_eq!(snap3.panes[0].status, PaneStatus::Unavailable);
        assert_eq!(snap3.panes[0].process_count, None);
        let snap4 = aggregate(Some(&rex), &sys1, None, 999, false, &mut tracker);
        assert_eq!(snap4.panes[0].status, PaneStatus::Unavailable);
        assert_eq!(snap4.panes[0].process_count, None);

        // Refresh 5: once Rex reports a brand-new PID, tracking recovers cleanly.
        let rex_new = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                blocks: vec![term_block("block:1", "sh", Some(rex_proc(200, "zsh")))],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };
        let sys_new = sys_snapshot(vec![sys_proc(200, Some(1), "zsh", 1200, 0.0, 5000)]);
        let snap5 = aggregate(Some(&rex_new), &sys_new, None, 999, false, &mut tracker);
        assert_eq!(snap5.panes[0].status, PaneStatus::Running);
        assert_eq!(snap5.panes[0].cpu_percent, Some(0.0));
        assert_eq!(snap5.panes[0].rss_bytes, Some(5000));

        // Transient disappearance followed by reused PID with same name stays rejected.
        let mut tracker_vanish = PidIdentityTracker::new();
        let _ = aggregate(Some(&rex), &sys1, None, 999, false, &mut tracker_vanish);
        let sys_empty = sys_snapshot(vec![]);
        let snap_gone = aggregate(
            Some(&rex),
            &sys_empty,
            None,
            999,
            false,
            &mut tracker_vanish,
        );
        assert_eq!(snap_gone.panes[0].status, PaneStatus::Unavailable);
        let snap_reused = aggregate(Some(&rex), &sys2, None, 999, false, &mut tracker_vanish);
        assert_eq!(snap_reused.panes[0].status, PaneStatus::Unavailable);
        assert_eq!(snap_reused.panes[0].process_count, None);

        // Fresh tracker with different executable name => rejected immediately and persistently.
        let mut tracker2 = PidIdentityTracker::new();
        let sys3 = sys_snapshot(vec![sys_proc(100, Some(1), "nginx", 500, 10.0, 20000)]);
        assert_eq!(
            aggregate(Some(&rex), &sys3, None, 999, false, &mut tracker2).panes[0].status,
            PaneStatus::Unavailable
        );
        assert_eq!(
            aggregate(Some(&rex), &sys1, None, 999, false, &mut tracker2).panes[0].status,
            PaneStatus::Unavailable
        );

        // Exited terminal with last_exit set => verified exited (0), never attributes reused PID.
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
        let snap_exit = aggregate(Some(&rex_exited), &sys1, None, 999, false, &mut tracker3);
        assert_eq!(snap_exit.panes[0].status, PaneStatus::Exited);
        assert_eq!(snap_exit.panes[0].metrics_status, MetricsStatus::Verified);
        assert_eq!(snap_exit.panes[0].foreground_process, "(exited)");
        assert_eq!(snap_exit.panes[0].process_count, Some(0));
    }

    #[test]
    fn distinguishes_missing_process_metadata_from_genuinely_idle_shell() {
        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            warnings: vec!["terminal.process failed for block:missing: denied".to_string()],
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                partial: true,
                blocks: vec![
                    RexBlock {
                        block_id: "block:missing".to_string(),
                        label: "broken".to_string(),
                        creator_name: "com.superlogical.terminal".to_string(),
                        is_local: true,
                        placement: "placed".to_string(),
                        window_id: Some("window:1".to_string()),
                        process: None,
                        process_error: Some("denied".to_string()),
                        ..RexBlock::default()
                    },
                    RexBlock {
                        window_id: Some("window:1".to_string()),
                        ..term_block("block:idle", "shell", Some(rex_proc(200, "fish")))
                    },
                ],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };

        let sys = sys_snapshot(vec![sys_proc(200, Some(1), "fish", 50, 0.0, 8_000_000)]);
        let mut tracker = PidIdentityTracker::new();
        let snap = aggregate(Some(&rex), &sys, None, 999, false, &mut tracker);

        assert!(snap.partial_discovery);
        assert_eq!(snap.warnings.len(), 1);
        let missing = snap
            .panes
            .iter()
            .find(|p| p.block_id == "block:missing")
            .unwrap();
        assert_eq!(missing.status, PaneStatus::Unavailable);
        assert_eq!(missing.metrics_status, MetricsStatus::Unavailable);
        assert_eq!(missing.cpu_percent, None);
        assert_eq!(missing.rss_bytes, None);
        assert_eq!(missing.process_count, None);
        assert_eq!(missing.foreground_process, "(unavailable)");
        assert_eq!(missing.attribution_note.as_deref(), Some("denied"));

        let idle = snap
            .panes
            .iter()
            .find(|p| p.block_id == "block:idle")
            .unwrap();
        assert_eq!(idle.status, PaneStatus::Running);
        assert_eq!(idle.metrics_status, MetricsStatus::Verified);
        assert_eq!(idle.cpu_percent, Some(0.0));
        assert_eq!(idle.rss_bytes, Some(8_000_000));
        assert_eq!(idle.process_count, Some(1));

        // Session and totals reflect partial availability honestly.
        assert_eq!(snap.sessions[0].metrics_status, MetricsStatus::Partial);
        assert_eq!(snap.sessions[0].unavailable_pane_count, 1);
        assert_eq!(snap.rex_totals.metrics_status, MetricsStatus::Partial);
        assert_eq!(snap.rex_totals.rss_bytes, Some(8_000_000));
    }

    #[test]
    fn aggregates_multiple_sessions_tabs_and_unnamed_tab_fallbacks() {
        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            sessions: vec![
                RexSession {
                    session_id: "session:s1".to_string(),
                    label: "frontend".to_string(),
                    active_window_id: Some("window:aaa111".to_string()),
                    windows: vec![
                        RexWindow {
                            window_id: "window:aaa111".to_string(),
                            label: "editor".to_string(),
                            index: 1,
                            is_active: true,
                            ..RexWindow::default()
                        },
                        RexWindow {
                            window_id: "window:bbb222".to_string(),
                            label: "".to_string(),
                            index: 2,
                            is_active: false,
                            ..RexWindow::default()
                        },
                    ],
                    blocks: vec![
                        RexBlock {
                            window_id: Some("window:aaa111".to_string()),
                            window_label: "editor".to_string(),
                            window_index: Some(1),
                            is_active_window: true,
                            ..term_block("block:1", "left", Some(rex_proc(10, "zsh")))
                        },
                        RexBlock {
                            window_id: Some("window:aaa111".to_string()),
                            window_label: "editor".to_string(),
                            window_index: Some(1),
                            is_active_window: true,
                            ..term_block("block:2", "right", Some(rex_proc(20, "node")))
                        },
                        RexBlock {
                            window_id: Some("window:bbb222".to_string()),
                            window_label: "".to_string(),
                            window_index: Some(2),
                            is_active_window: false,
                            ..term_block("block:3", "tests", Some(rex_proc(30, "cargo")))
                        },
                    ],
                    ..RexSession::default()
                },
                RexSession {
                    session_id: "session:s2".to_string(),
                    label: "backend".to_string(),
                    active_window_id: Some("window:ccc333".to_string()),
                    windows: vec![
                        RexWindow {
                            window_id: "window:ccc333".to_string(),
                            label: "api".to_string(),
                            index: 1,
                            is_active: true,
                            ..RexWindow::default()
                        },
                        RexWindow {
                            window_id: "window:ddd444".to_string(),
                            label: "worker".to_string(),
                            index: 2,
                            is_active: false,
                            ..RexWindow::default()
                        },
                    ],
                    blocks: vec![
                        RexBlock {
                            window_id: Some("window:ccc333".to_string()),
                            window_label: "api".to_string(),
                            window_index: Some(1),
                            is_active_window: true,
                            ..term_block("block:4", "srv", Some(rex_proc(40, "python3")))
                        },
                        RexBlock {
                            window_id: Some("window:ddd444".to_string()),
                            window_label: "worker".to_string(),
                            window_index: Some(2),
                            is_active_window: false,
                            ..term_block("block:5", "jobs", Some(rex_proc(50, "ruby")))
                        },
                    ],
                    ..RexSession::default()
                },
            ],
            ..RexSnapshot::default()
        };

        let sys = sys_snapshot(vec![
            sys_proc(10, Some(1), "zsh", 1, 1.0, 100),
            sys_proc(20, Some(1), "node", 2, 10.0, 2000),
            sys_proc(30, Some(1), "cargo", 3, 50.0, 5000),
            sys_proc(40, Some(1), "python3", 4, 20.0, 3000),
            sys_proc(50, Some(1), "ruby", 5, 5.0, 1000),
        ]);

        let mut tracker = PidIdentityTracker::new();
        let snap = aggregate(Some(&rex), &sys, None, 999, false, &mut tracker);

        assert_eq!(snap.rex_totals.session_count, 2);
        assert_eq!(snap.rex_totals.tab_count, 4);
        assert_eq!(snap.rex_totals.pane_count, 5);
        assert_eq!(snap.tabs.len(), 4);

        let tab1 = snap
            .tabs
            .iter()
            .find(|t| t.tab_key == "window:aaa111")
            .unwrap();
        assert_eq!(tab1.label, "editor");
        assert_eq!(tab1.pane_count, 2);
        assert_eq!(tab1.rss_bytes, Some(2100));
        assert!((tab1.cpu_percent.unwrap() - 11.0).abs() < 0.01);

        let tab2 = snap
            .tabs
            .iter()
            .find(|t| t.tab_key == "window:bbb222")
            .unwrap();
        assert_eq!(tab2.label, "Tab 2 (…bbb222)");
        assert!(!tab2.is_active);
        assert_eq!(tab2.rss_bytes, Some(5000));

        let bg_inactive = snap
            .tabs
            .iter()
            .find(|t| t.tab_key == "window:ddd444")
            .unwrap();
        assert_eq!(bg_inactive.session_label, "backend");
        assert_eq!(bg_inactive.pane_count, 1);
        assert_eq!(bg_inactive.rss_bytes, Some(1000));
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
        let snap = aggregate(Some(&rex), &sys, None, 999, false, &mut tracker);
        assert_eq!(snap.panes[0].root_pid, Some(501));
        assert_eq!(snap.panes[0].process_count, Some(2));
        assert_eq!(snap.panes[0].rss_bytes, Some(84_000));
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
        let snap = aggregate(
            Some(&rex),
            &sys,
            Some("block:self"),
            250,
            false,
            &mut tracker,
        );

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
        assert_eq!(app.process_count, Some(2)); // 200 + 260; 250 (self) and 251 (child) excluded
        assert_eq!(app.rss_bytes, Some(20_200));

        let det = snap
            .panes
            .iter()
            .find(|p| p.block_id == "block:det")
            .unwrap();
        assert!(det.is_detached);
        assert_eq!(det.status, PaneStatus::Running);
        assert_eq!(det.process_count, Some(1));
    }

    #[test]
    fn preserves_pid_identities_across_none_and_partial_snapshots_and_prunes_after_removal() {
        let mut tracker = PidIdentityTracker::new();
        let full_rex = RexSnapshot {
            host_id: "h1".to_string(),
            topology_complete: Some(true),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                blocks_complete: Some(true),
                blocks: vec![term_block("block:1", "sh", Some(rex_proc(100, "zsh")))],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };
        let sys_ok = sys_snapshot(vec![sys_proc(100, Some(1), "zsh", 10, 1.0, 1000)]);
        let sys_reused = sys_snapshot(vec![sys_proc(100, Some(1), "zsh", 999, 80.0, 50_000)]);

        // Establish verified identity, then trigger PID reuse rejection.
        assert_eq!(
            aggregate(Some(&full_rex), &sys_ok, None, 999, false, &mut tracker).panes[0].status,
            PaneStatus::Running
        );
        assert_eq!(
            aggregate(Some(&full_rex), &sys_reused, None, 999, false, &mut tracker).panes[0].status,
            PaneStatus::Unavailable
        );
        assert_eq!(tracker.tracked_block_count(), 1);

        // 1. Rex unreachable (None) must preserve invalidated state and report Unavailable totals.
        let snap_none = aggregate(None, &sys_reused, None, 999, true, &mut tracker);
        assert!(snap_none.partial_discovery);
        assert_eq!(
            snap_none.rex_totals.metrics_status,
            MetricsStatus::Unavailable
        );
        assert_eq!(snap_none.rex_totals.cpu_percent, None);
        assert_eq!(tracker.tracked_block_count(), 1);

        // 2. Incomplete server topology omitting session:1 must NOT prune block:1.
        let incomplete_top = RexSnapshot {
            host_id: "h1".to_string(),
            topology_complete: Some(false),
            sessions: vec![],
            ..RexSnapshot::default()
        };
        let _ = aggregate(
            Some(&incomplete_top),
            &sys_reused,
            None,
            999,
            false,
            &mut tracker,
        );
        assert_eq!(tracker.tracked_block_count(), 1);

        // 3. Session present with incomplete block list omitting block:1 must NOT prune block:1.
        let incomplete_blocks = RexSnapshot {
            host_id: "h1".to_string(),
            topology_complete: Some(true),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                partial: true,
                blocks_complete: Some(false),
                blocks: vec![],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };
        let snap_inc = aggregate(
            Some(&incomplete_blocks),
            &sys_reused,
            None,
            999,
            false,
            &mut tracker,
        );
        assert_eq!(tracker.tracked_block_count(), 1);
        assert_eq!(
            snap_inc.sessions[0].metrics_status,
            MetricsStatus::Unavailable
        );
        assert_eq!(snap_inc.sessions[0].cpu_percent, None);

        // 4. Stale topology snapshot must NOT prune block:1 even if omitted.
        let empty_complete = RexSnapshot {
            host_id: "h1".to_string(),
            topology_complete: Some(true),
            sessions: vec![RexSession {
                session_id: "session:1".to_string(),
                label: "work".to_string(),
                blocks_complete: Some(true),
                blocks: vec![],
                ..RexSession::default()
            }],
            ..RexSnapshot::default()
        };
        let _ = aggregate(
            Some(&empty_complete),
            &sys_reused,
            None,
            999,
            true,
            &mut tracker,
        );
        assert_eq!(tracker.tracked_block_count(), 1);

        // 5. After recovery with unchanged Rex metadata, reused PID must STILL be rejected.
        let snap_recovered =
            aggregate(Some(&full_rex), &sys_reused, None, 999, false, &mut tracker);
        assert_eq!(snap_recovered.panes[0].status, PaneStatus::Unavailable);
        assert_eq!(
            snap_recovered.panes[0].metrics_status,
            MetricsStatus::Unavailable
        );

        // 6. Authoritative complete snapshot confirming block removal prunes tracker state.
        let snap_removed = aggregate(
            Some(&empty_complete),
            &sys_ok,
            None,
            999,
            false,
            &mut tracker,
        );
        assert_eq!(tracker.tracked_block_count(), 0);
        assert_eq!(
            snap_removed.sessions[0].metrics_status,
            MetricsStatus::Verified
        );
        assert_eq!(snap_removed.sessions[0].cpu_percent, Some(0.0));
        assert_eq!(
            snap_removed.rex_totals.metrics_status,
            MetricsStatus::Verified
        );
    }

    #[test]
    fn propagates_completeness_for_empty_incomplete_stale_and_bounded_warnings() {
        let mut tracker = PidIdentityTracker::new();
        let sys = sys_snapshot(vec![sys_proc(10, Some(1), "zsh", 1, 2.5, 1024)]);

        let mut warnings = Vec::new();
        for i in 0..45 {
            warnings.push(format!("warn-{i}"));
        }

        let rex = RexSnapshot {
            host_id: "h1".to_string(),
            topology_complete: Some(true),
            warnings,
            sessions: vec![
                RexSession {
                    session_id: "session:ok".to_string(),
                    label: "ok".to_string(),
                    blocks_complete: Some(true),
                    windows: vec![RexWindow {
                        window_id: "window:ok1".to_string(),
                        label: "main".to_string(),
                        index: 1,
                        is_active: true,
                        ..RexWindow::default()
                    }],
                    blocks: vec![RexBlock {
                        window_id: Some("window:ok1".to_string()),
                        ..term_block("block:ok", "sh", Some(rex_proc(10, "zsh")))
                    }],
                    ..RexSession::default()
                },
                RexSession {
                    session_id: "session:partial".to_string(),
                    label: "partial".to_string(),
                    partial: true,
                    blocks_complete: Some(false),
                    windows: vec![RexWindow {
                        window_id: "window:empty-inc".to_string(),
                        label: "lost-tab".to_string(),
                        index: 1,
                        ..RexWindow::default()
                    }],
                    blocks: vec![],
                    ..RexSession::default()
                },
            ],
            ..RexSnapshot::default()
        };

        let snap = aggregate(Some(&rex), &sys, None, 999, false, &mut tracker);
        assert!(snap.partial_discovery);
        assert_eq!(snap.warnings.len(), crate::rex::MAX_WARNINGS + 1);
        assert!(snap.warnings.last().unwrap().contains("13 more warnings"));

        let ok_session = snap
            .sessions
            .iter()
            .find(|s| s.session_id == "session:ok")
            .unwrap();
        assert_eq!(ok_session.metrics_status, MetricsStatus::Verified);

        let inc_session = snap
            .sessions
            .iter()
            .find(|s| s.session_id == "session:partial")
            .unwrap();
        assert_eq!(inc_session.metrics_status, MetricsStatus::Unavailable);
        assert_eq!(inc_session.process_count, None);
        assert_eq!(inc_session.cpu_percent, None);
        assert_eq!(inc_session.rss_bytes, None);

        let inc_tab = snap
            .tabs
            .iter()
            .find(|t| t.tab_key == "window:empty-inc")
            .unwrap();
        assert_eq!(inc_tab.metrics_status, MetricsStatus::Unavailable);
        assert_eq!(inc_tab.rss_bytes, None);

        assert_eq!(snap.rex_totals.metrics_status, MetricsStatus::Partial);
        assert_eq!(snap.rex_totals.rss_bytes, Some(1024));
        assert_eq!(snap.rex_totals.process_count, Some(1));

        // Stale topology turns verified panes/tabs/sessions/totals into Partial while keeping values visible.
        let stale_snap = aggregate(Some(&rex), &sys, None, 999, true, &mut tracker);
        let ok_pane_stale = stale_snap
            .panes
            .iter()
            .find(|p| p.block_id == "block:ok")
            .unwrap();
        assert_eq!(ok_pane_stale.metrics_status, MetricsStatus::Partial);
        assert_eq!(ok_pane_stale.rss_bytes, Some(1024));
        assert_eq!(stale_snap.rex_totals.metrics_status, MetricsStatus::Partial);
        let ok_session_stale = stale_snap
            .sessions
            .iter()
            .find(|s| s.session_id == "session:ok")
            .unwrap();
        assert_eq!(ok_session_stale.metrics_status, MetricsStatus::Partial);
    }
}
