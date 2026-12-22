use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sysinfo::{MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessRecord {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub start_time: u64,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub host_name: String,
    pub logical_cores: usize,
    pub total_cpu_percent: f32,
    pub total_memory_bytes: u64,
    pub used_memory_bytes: u64,
    pub processes: HashMap<u32, ProcessRecord>,
}

pub struct ProcessSampler {
    system: System,
    host_name: String,
    logical_cores: usize,
}

impl Default for ProcessSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSampler {
    pub fn new() -> Self {
        let mut system = System::new().expect("failed to initialize sysinfo");
        system.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
        let logical_cores = system.cpus().len().max(1);
        let host_name = System::host_name().unwrap_or_else(|_| "localhost".to_string());
        Self {
            system,
            host_name,
            logical_cores,
        }
    }

    pub fn host_name(&self) -> &str {
        &self.host_name
    }

    pub fn logical_cores(&self) -> usize {
        self.logical_cores
    }

    pub fn warmup(&mut self) {
        self.system.refresh_cpu_usage();
        self.system
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
    }

    pub fn sample(&mut self) -> SystemSnapshot {
        self.system.refresh_cpu_usage();
        self.system
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );

        let processes = self
            .system
            .processes()
            .iter()
            .map(|(pid, proc_info)| {
                let raw_pid = pid.as_u32();
                let ppid = proc_info.parent().map(|p| p.as_u32());
                let name = proc_info.name().to_string_lossy().into_owned();
                let cpu = proc_info.cpu_usage();
                let record = ProcessRecord {
                    pid: raw_pid,
                    ppid,
                    name,
                    start_time: proc_info.start_time(),
                    cpu_percent: if cpu.is_finite() && cpu >= 0.0 {
                        cpu
                    } else {
                        0.0
                    },
                    rss_bytes: proc_info.memory(),
                };
                (raw_pid, record)
            })
            .collect();

        let total_cpu = self.system.global_cpu_usage();
        SystemSnapshot {
            host_name: self.host_name.clone(),
            logical_cores: self.logical_cores,
            total_cpu_percent: if total_cpu.is_finite() && total_cpu >= 0.0 {
                total_cpu.min(100.0)
            } else {
                0.0
            },
            total_memory_bytes: self.system.total_memory(),
            used_memory_bytes: self.system.used_memory(),
            processes,
        }
    }
}

#[derive(Debug)]
pub struct ProcessTable<'a> {
    processes: &'a HashMap<u32, ProcessRecord>,
    children: HashMap<u32, Vec<u32>>,
}

impl<'a> ProcessTable<'a> {
    pub fn build(processes: &'a HashMap<u32, ProcessRecord>) -> Self {
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for proc_rec in processes.values() {
            if let Some(ppid) = proc_rec.ppid {
                // Keep edges even when `ppid` itself isn't in `processes`
                // (e.g. macOS root-owned `/usr/bin/login` wrapping user shell).
                if ppid != proc_rec.pid {
                    children.entry(ppid).or_default().push(proc_rec.pid);
                }
            }
        }
        for list in children.values_mut() {
            list.sort_unstable();
        }
        Self {
            processes,
            children,
        }
    }

    pub fn get(&self, pid: u32) -> Option<&'a ProcessRecord> {
        self.processes.get(&pid)
    }

    pub fn children_of(&self, pid: u32) -> &[u32] {
        self.children.get(&pid).map(Vec::as_slice).unwrap_or(&[])
    }

    /// BFS from `roots`, returning `(pid -> shortest depth from any root)`.
    /// Stops at excluded PIDs and prevents cycles via a visited map.
    pub fn reachable_with_depth(
        &self,
        roots: &[u32],
        excluded: &HashSet<u32>,
    ) -> HashMap<u32, usize> {
        let mut depths = HashMap::new();
        let mut queue = VecDeque::new();

        for &root in roots {
            if excluded.contains(&root) || !self.processes.contains_key(&root) {
                continue;
            }
            if depths.insert(root, 0).is_none() {
                queue.push_back((root, 0usize));
            }
        }

        while let Some((pid, depth)) = queue.pop_front() {
            for &child in self.children_of(pid) {
                if excluded.contains(&child) || !self.processes.contains_key(&child) {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(entry) = depths.entry(child) {
                    entry.insert(depth + 1);
                    queue.push_back((child, depth + 1));
                }
            }
        }

        depths
    }

    /// Returns `root_pid` and all of its descendants (cycle-safe).
    pub fn subtree_pids(&self, root_pid: u32) -> HashSet<u32> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(root_pid);
        queue.push_back(root_pid);

        while let Some(pid) = queue.pop_front() {
            for &child in self.children_of(pid) {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }

        visited
    }
}

pub enum SamplerCommand {
    SetSuspended(bool),
    SampleNow,
    Shutdown,
}

pub struct ProcessSamplerWorker {
    cmd_tx: Sender<SamplerCommand>,
    snap_rx: Receiver<SystemSnapshot>,
    host_name: String,
    logical_cores: usize,
    handle: Option<JoinHandle<()>>,
}

impl ProcessSamplerWorker {
    pub fn spawn(refresh_interval: Duration) -> Self {
        let mut sampler = ProcessSampler::new();
        let host_name = sampler.host_name().to_string();
        let logical_cores = sampler.logical_cores();
        sampler.warmup();

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (snap_tx, snap_rx) = mpsc::channel();

        let handle = thread::Builder::new()
            .name("sys-sampler".to_string())
            .spawn(move || sampler_loop(sampler, refresh_interval, cmd_rx, snap_tx))
            .expect("failed to spawn sys-sampler thread");

        Self {
            cmd_tx,
            snap_rx,
            host_name,
            logical_cores,
            handle: Some(handle),
        }
    }

    pub fn host_name(&self) -> &str {
        &self.host_name
    }

    pub fn logical_cores(&self) -> usize {
        self.logical_cores
    }

    pub fn send(&self, cmd: SamplerCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Returns the newest available snapshot, discarding older queued ones.
    pub fn try_recv_latest(&self) -> Option<SystemSnapshot> {
        let mut latest = None;
        while let Ok(snap) = self.snap_rx.try_recv() {
            latest = Some(snap);
        }
        latest
    }

    pub fn stop(&mut self) {
        let _ = self.cmd_tx.send(SamplerCommand::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProcessSamplerWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn sampler_loop(
    mut sampler: ProcessSampler,
    refresh_interval: Duration,
    cmd_rx: Receiver<SamplerCommand>,
    snap_tx: Sender<SystemSnapshot>,
) {
    let mut suspended = false;
    let mut next_sample = Instant::now() + Duration::from_millis(250).min(refresh_interval);

    loop {
        let now = Instant::now();
        if !suspended && now >= next_sample {
            let snap = sampler.sample();
            if snap_tx.send(snap).is_err() {
                break;
            }
            next_sample = Instant::now() + refresh_interval;
        }

        let recv_result = if suspended {
            match cmd_rx.recv() {
                Ok(cmd) => Ok(cmd),
                Err(_) => Err(RecvTimeoutError::Disconnected),
            }
        } else {
            let wait = next_sample.saturating_duration_since(Instant::now());
            cmd_rx.recv_timeout(wait)
        };

        match recv_result {
            Ok(SamplerCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(SamplerCommand::SetSuspended(flag)) => {
                if suspended && !flag {
                    // Warm up baselines only briefly after a pause/minimize so deltas stay accurate.
                    next_sample = Instant::now();
                }
                suspended = flag;
            }
            Ok(SamplerCommand::SampleNow) => {
                if !suspended {
                    next_sample = Instant::now();
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_rec(pid: u32, ppid: Option<u32>, name: &str) -> ProcessRecord {
        ProcessRecord {
            pid,
            ppid,
            name: name.to_string(),
            start_time: 100,
            cpu_percent: 1.0,
            rss_bytes: 1024,
        }
    }

    #[test]
    fn builds_deep_branching_tree_and_computes_depths() {
        let map = HashMap::from([
            (10, proc_rec(10, Some(1), "zsh")),
            (20, proc_rec(20, Some(10), "cargo")),
            (21, proc_rec(21, Some(10), "rg")),
            (30, proc_rec(30, Some(20), "rustc")),
            (40, proc_rec(40, Some(1), "other")),
        ]);
        let table = ProcessTable::build(&map);
        let depths = table.reachable_with_depth(&[10], &HashSet::new());

        assert_eq!(depths.get(&10), Some(&0));
        assert_eq!(depths.get(&20), Some(&1));
        assert_eq!(depths.get(&21), Some(&1));
        assert_eq!(depths.get(&30), Some(&2));
        assert!(!depths.contains_key(&40));
    }

    #[test]
    fn preserves_children_when_root_parent_is_unreadable() {
        // Simulates macOS root-owned `/usr/bin/login` (pid 500) absent from map
        // while user shell `zsh` (pid 501) still reports ppid == 500.
        let map = HashMap::from([
            (501, proc_rec(501, Some(500), "zsh")),
            (502, proc_rec(502, Some(501), "python3")),
        ]);
        let table = ProcessTable::build(&map);
        assert_eq!(table.children_of(500), &[501]);
        assert_eq!(table.children_of(501), &[502]);
    }

    #[test]
    fn guards_against_cycles_and_self_loops() {
        let map = HashMap::from([
            (10, proc_rec(10, Some(12), "a")),
            (11, proc_rec(11, Some(10), "b")),
            (12, proc_rec(12, Some(11), "c")),
            (20, proc_rec(20, Some(20), "self")),
        ]);
        let table = ProcessTable::build(&map);
        let depths = table.reachable_with_depth(&[10], &HashSet::new());
        assert_eq!(depths.len(), 3);
        assert_eq!(depths.get(&10), Some(&0));
        assert_eq!(depths.get(&11), Some(&1));
        assert_eq!(depths.get(&12), Some(&2));

        let self_sub = table.subtree_pids(20);
        assert_eq!(self_sub, HashSet::from([20]));
    }

    #[test]
    fn excluded_subtree_stops_traversal() {
        let map = HashMap::from([
            (10, proc_rec(10, Some(1), "zsh")),
            (20, proc_rec(20, Some(10), "rex-resources")),
            (30, proc_rec(30, Some(20), "rex")),
            (40, proc_rec(40, Some(10), "vim")),
        ]);
        let table = ProcessTable::build(&map);
        let excluded = table.subtree_pids(20);
        let depths = table.reachable_with_depth(&[10], &excluded);
        assert!(depths.contains_key(&10));
        assert!(depths.contains_key(&40));
        assert!(!depths.contains_key(&20));
        assert!(!depths.contains_key(&30));
    }
}
