use std::collections::HashMap;
use std::time::Instant;

use ratatui::backend::TestBackend;
use ratatui::Terminal;
use rex_resources::app::App;
use rex_resources::config::Config;
use rex_resources::process::{ProcessRecord, ProcessSampler, SystemSnapshot};
use rex_resources::resources::{aggregate, PidIdentityTracker};
use rex_resources::rex::{
    RexBlock, RexProcessInfo, RexSession, RexSnapshot, RexTerminalProcess, RexWindow,
};
use rex_resources::ui;

fn make_fixture(pane_count: usize) -> (RexSnapshot, SystemSnapshot) {
    let mut sessions = Vec::new();
    let mut processes = HashMap::new();
    let panes_per_session = 20;
    let panes_per_tab = 5;
    let mut pid = 1000u32;

    let num_sessions = pane_count.div_ceil(panes_per_session);
    let mut created = 0usize;
    for si in 0..num_sessions {
        let sid = format!("session:s{si}");
        let mut windows = Vec::new();
        let mut blocks = Vec::new();
        let s_panes = (pane_count - created).min(panes_per_session);
        let n_tabs = s_panes.div_ceil(panes_per_tab);
        for wi in 0..n_tabs {
            let wid = format!("window:s{si}-w{wi}");
            windows.push(RexWindow {
                window_id: wid.clone(),
                label: format!("tab-{wi}"),
                index: wi + 1,
                focused_block_id: None,
                is_active: wi == 0,
            });
            let t_panes = (s_panes - (wi * panes_per_tab)).min(panes_per_tab);
            for pi in 0..t_panes {
                let bid = format!("block:{created}");
                let root_pid = pid;
                pid += 1;
                processes.insert(
                    root_pid,
                    ProcessRecord {
                        pid: root_pid,
                        ppid: Some(1),
                        name: "zsh".to_string(),
                        start_time: 100 + root_pid as u64,
                        cpu_percent: 0.2,
                        rss_bytes: 5_000_000,
                    },
                );
                let mut parent = root_pid;
                let mut fg_pid = root_pid;
                for depth in 0..4 {
                    let cpid = pid;
                    pid += 1;
                    processes.insert(
                        cpid,
                        ProcessRecord {
                            pid: cpid,
                            ppid: Some(parent),
                            name: if depth == 3 { "cargo" } else { "node" }.to_string(),
                            start_time: 100 + cpid as u64,
                            cpu_percent: (depth as f32 + 1.0) * 1.5,
                            rss_bytes: 20_000_000 * (depth as u64 + 1),
                        },
                    );
                    parent = cpid;
                    fg_pid = cpid;
                }
                blocks.push(RexBlock {
                    block_id: bid,
                    label: format!("pane-{pi}"),
                    creator_name: "com.superlogical.terminal".to_string(),
                    flavor: "com.superlogical.terminal.shell".to_string(),
                    host_id: "h1".to_string(),
                    is_local: true,
                    placement: "placed".to_string(),
                    window_id: Some(wid.clone()),
                    window_label: format!("tab-{wi}"),
                    window_index: Some(wi + 1),
                    layer_kind: Some("tiled".to_string()),
                    is_focused: wi == 0 && pi == 0,
                    is_active_window: wi == 0,
                    process: Some(RexTerminalProcess {
                        child: Some(RexProcessInfo {
                            pid: root_pid,
                            name: "zsh".to_string(),
                            ..RexProcessInfo::default()
                        }),
                        foreground: Some(RexProcessInfo {
                            pid: fg_pid,
                            name: "cargo".to_string(),
                            ..RexProcessInfo::default()
                        }),
                        ..RexTerminalProcess::default()
                    }),
                    ..RexBlock::default()
                });
                created += 1;
            }
        }
        sessions.push(RexSession {
            session_id: sid,
            label: format!("proj-{si}"),
            active_window_id: Some(format!("window:s{si}-w0")),
            blocks_complete: Some(true),
            windows,
            blocks,
            ..RexSession::default()
        });
    }

    (
        RexSnapshot {
            host_id: "h1".to_string(),
            rex_version: "1.0.1".to_string(),
            topology_complete: Some(true),
            sessions,
            ..RexSnapshot::default()
        },
        SystemSnapshot {
            host_name: "bench-mac".to_string(),
            logical_cores: 10,
            total_cpu_percent: 32.0,
            total_memory_bytes: 16 * 1024 * 1024 * 1024,
            used_memory_bytes: 8 * 1024 * 1024 * 1024,
            processes,
        },
    )
}

#[test]
#[ignore]
fn bench_synthetic_panes_and_sampler() {
    let iters = 200u32;
    for panes in [10usize, 50, 100] {
        let (rex, sys) = make_fixture(panes);
        let mut tracker = PidIdentityTracker::new();
        let mut app = App::new(&Config::default());
        let mut terminal = Terminal::new(TestBackend::new(130, 32)).unwrap();

        let t_agg = Instant::now();
        let mut last = None;
        for _ in 0..iters {
            last = Some(aggregate(
                Some(&rex),
                &sys,
                None,
                99999,
                false,
                &mut tracker,
            ));
        }
        let agg_us = t_agg.elapsed().as_micros() as f64 / iters as f64;

        let snap = last.unwrap();
        let t_apply = Instant::now();
        for _ in 0..iters {
            app.apply_snapshot(snap.clone());
        }
        let apply_us = t_apply.elapsed().as_micros() as f64 / iters as f64;

        let t_render = Instant::now();
        for _ in 0..iters {
            terminal.draw(|f| ui::render(f, &mut app)).unwrap();
        }
        let render_us = t_render.elapsed().as_micros() as f64 / iters as f64;

        println!(
            "after panes={panes}: aggregate={agg_us:.1}us apply={apply_us:.1}us render={render_us:.1}us"
        );
    }

    let mut sampler = ProcessSampler::new();
    sampler.warmup();
    let mut times_ms = Vec::new();
    let mut proc_count = 0usize;
    for _ in 0..5 {
        let t0 = Instant::now();
        let snap = sampler.sample();
        times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        proc_count = snap.processes.len();
    }
    println!(
        "sampler live_os_procs={proc_count} sample_ms={:?}",
        times_ms
            .iter()
            .map(|x| (*x * 100.0).round() / 100.0)
            .collect::<Vec<_>>()
    );
}
