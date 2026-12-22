use std::io;
use std::panic;
use std::process;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableFocusChange, DisableMouseCapture, EnableFocusChange, EnableMouseCapture, Event,
    MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use rex_resources::app::{App, AppAction, RexState};
use rex_resources::config::{load_and_parse_args, usage_text, Config, ParseOutcome};
use rex_resources::process::{
    ProcessSampler, ProcessSamplerWorker, SamplerCommand, SystemSnapshot,
};
use rex_resources::resources::{aggregate, PidIdentityTracker};
use rex_resources::rex::{
    fetch_snapshot, resolve_rex_bin, JumpRequest, RexCommand, RexEvent, RexSnapshot, RexWorker,
};
use rex_resources::ui;

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(
            stdout,
            EnterAlternateScreen,
            EnableMouseCapture,
            EnableFocusChange
        ) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        LeaveAlternateScreen,
        DisableMouseCapture,
        DisableFocusChange,
        crossterm::cursor::Show
    );
}

fn install_panic_hook() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        restore_terminal();
        prev(info);
    }));
}

fn main() {
    let outcome = match load_and_parse_args(std::env::args().skip(1)) {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", usage_text());
            process::exit(2);
        }
    };

    let config = match outcome {
        ParseOutcome::Help => {
            println!("{}", usage_text());
            return;
        }
        ParseOutcome::Version => {
            println!("rex-resources {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        ParseOutcome::Run(cfg) => cfg,
    };

    if config.snapshot_only {
        if let Err(err) = run_snapshot(&config) {
            eprintln!("error: {err}");
            process::exit(1);
        }
        return;
    }

    if let Err(err) = run_tui(config) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn run_snapshot(config: &Config) -> Result<(), String> {
    let rex_bin = resolve_rex_bin(config.rex_bin.as_deref())
        .ok_or_else(|| "rex CLI not found (set --rex-bin or REX_BIN)".to_string())?;
    let shutdown = AtomicBool::new(false);
    let rex_snapshot = fetch_snapshot(&rex_bin, &shutdown)?;

    let mut sampler = ProcessSampler::new();
    sampler.warmup();
    thread::sleep(Duration::from_millis(250));
    let system_snapshot = sampler.sample();

    let self_block_id = std::env::var("REX_BLOCK").ok().filter(|s| !s.is_empty());
    let mut tracker = PidIdentityTracker::new();
    let monitor = aggregate(
        Some(&rex_snapshot),
        &system_snapshot,
        self_block_id.as_deref(),
        process::id(),
        false,
        &mut tracker,
    );

    let json = serde_json::to_string_pretty(&monitor)
        .map_err(|err| format!("failed to serialize snapshot: {err}"))?;
    println!("{json}");
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WorkerEffects {
    set_suspended: Option<bool>,
    refresh_rex: bool,
    accept_snapshot: bool,
    aggregate_for_minimize: bool,
}

/// Tracks terminal focus, manual pause, and layer minimize state using a monotonic
/// generation counter so topology snapshots started before a restore can never
/// incorrectly suspend background workers afterwards.
struct VisibilityController {
    has_self_block: bool,
    paused: bool,
    own_minimized: bool,
    terminal_focused: bool,
    workers_suspended: bool,
    visibility_gen: Arc<AtomicU64>,
    refresh_requested_gen: Option<u64>,
}

impl VisibilityController {
    fn new(has_self_block: bool) -> Self {
        Self {
            has_self_block,
            paused: false,
            own_minimized: false,
            terminal_focused: true,
            workers_suspended: false,
            visibility_gen: Arc::new(AtomicU64::new(0)),
            refresh_requested_gen: None,
        }
    }

    fn visibility_gen(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.visibility_gen)
    }

    fn current_gen(&self) -> u64 {
        self.visibility_gen.load(Ordering::SeqCst)
    }

    fn is_own_minimized(&self) -> bool {
        self.own_minimized
    }

    fn is_suspended(&self) -> bool {
        self.workers_suspended
    }

    fn on_focus_lost(&mut self) -> WorkerEffects {
        self.terminal_focused = false;
        let mut effects = WorkerEffects::default();
        // Poll once immediately so minimizing suspends both workers right away;
        // if the pane is merely unfocused while still visible, monitoring continues.
        if !self.paused && !self.own_minimized && self.has_self_block {
            effects.refresh_rex = true;
        }
        effects
    }

    fn on_focus_gained(&mut self) -> WorkerEffects {
        let was_focused = self.terminal_focused;
        let was_suspended = self.workers_suspended;
        let next_gen = self.visibility_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.terminal_focused = true;
        self.own_minimized = false;

        let mut effects = WorkerEffects::default();
        let next_suspended = self.paused;
        if next_suspended != self.workers_suspended {
            self.workers_suspended = next_suspended;
            effects.set_suspended = Some(next_suspended);
            if !next_suspended {
                self.refresh_requested_gen = Some(next_gen);
            }
        } else if !self.paused && !was_focused && !was_suspended {
            // Immediately refresh after restoring focus before a queued minimized snapshot lands.
            effects.refresh_rex = true;
            self.refresh_requested_gen = Some(next_gen);
        }
        effects
    }

    fn on_user_interaction(&mut self, active: bool) -> WorkerEffects {
        if self.own_minimized || (active && !self.terminal_focused) {
            self.on_focus_gained()
        } else {
            WorkerEffects::default()
        }
    }

    fn on_set_paused(&mut self, paused: bool) -> WorkerEffects {
        self.paused = paused;
        let mut effects = WorkerEffects::default();
        let next_suspended = self.paused || self.own_minimized;
        if next_suspended != self.workers_suspended {
            self.workers_suspended = next_suspended;
            effects.set_suspended = Some(next_suspended);
            if next_suspended {
                self.refresh_requested_gen = None;
            } else {
                self.refresh_requested_gen = Some(self.current_gen());
            }
        }
        effects
    }

    fn on_topology_ok(&mut self, generation: u64, is_minimized: bool) -> WorkerEffects {
        let cur_gen = self.current_gen();
        let mut effects = WorkerEffects::default();
        if generation < cur_gen {
            if !self.paused
                && !self.workers_suspended
                && self.refresh_requested_gen != Some(cur_gen)
            {
                effects.refresh_rex = true;
                self.refresh_requested_gen = Some(cur_gen);
            }
            return effects;
        }

        self.refresh_requested_gen = None;
        let was_minimized = self.own_minimized;
        self.own_minimized = is_minimized;
        effects.accept_snapshot = true;

        let next_suspended = self.paused || self.own_minimized;
        if next_suspended != self.workers_suspended {
            self.workers_suspended = next_suspended;
            effects.set_suspended = Some(next_suspended);
        }
        effects.aggregate_for_minimize = !self.paused && self.own_minimized && !was_minimized;
        effects
    }

    fn on_topology_err(&mut self, generation: u64) -> WorkerEffects {
        let cur_gen = self.current_gen();
        let mut effects = WorkerEffects::default();
        if generation < cur_gen {
            if !self.paused
                && !self.workers_suspended
                && self.refresh_requested_gen != Some(cur_gen)
            {
                effects.refresh_rex = true;
                self.refresh_requested_gen = Some(cur_gen);
            }
            return effects;
        }

        self.refresh_requested_gen = None;
        effects.accept_snapshot = true;
        effects
    }
}

fn apply_worker_effects(
    effects: &WorkerEffects,
    worker: &RexWorker,
    sampler: &ProcessSamplerWorker,
) {
    if let Some(suspended) = effects.set_suspended {
        sync_suspended(worker, sampler, suspended);
    }
    if effects.refresh_rex {
        worker.send(RexCommand::RefreshNow);
    }
}

fn sync_suspended(worker: &RexWorker, sampler: &ProcessSamplerWorker, suspended: bool) {
    worker.send(RexCommand::SetSuspended(suspended));
    sampler.send(SamplerCommand::SetSuspended(suspended));
}

fn is_own_layer_minimized(snap: &RexSnapshot, self_block_id: Option<&str>) -> bool {
    let Some(bid) = self_block_id else {
        return false;
    };
    snap.sessions
        .iter()
        .flat_map(|s| s.blocks.iter())
        .find(|b| b.block_id == bid)
        .is_some_and(|b| b.layer_state.as_deref() == Some("minimized"))
}

fn run_tui(config: Config) -> io::Result<()> {
    install_panic_hook();
    let _guard = TerminalGuard::enter()?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let refresh_interval = Duration::from_millis(config.refresh_interval_ms);
    let topology_interval = Duration::from_millis(config.topology_interval_ms);
    let self_block_id = std::env::var("REX_BLOCK").ok().filter(|s| !s.is_empty());
    let preferred_client_id = std::env::var("REX_CLIENT").ok().filter(|s| !s.is_empty());
    let self_pid = process::id();

    let mut app = App::new(&config);
    let mut sampler_worker = ProcessSamplerWorker::spawn(refresh_interval);

    let mut tracker = PidIdentityTracker::new();
    let mut latest_rex: Option<RexSnapshot> = None;
    let mut latest_sys: Option<SystemSnapshot> = None;
    let mut topology_stale = false;
    let mut visibility = VisibilityController::new(self_block_id.is_some());

    // Seed host metadata immediately before first Rex/OS cycle arrives.
    app.snapshot.host_name = sampler_worker.host_name().to_string();
    app.snapshot.logical_cores = sampler_worker.logical_cores();

    let mut worker = RexWorker::spawn(
        config.rex_bin.clone(),
        topology_interval,
        visibility.visibility_gen(),
    );

    while !app.should_quit {
        let now = Instant::now();
        app.expire_notice(now);

        let mut should_aggregate = false;

        while let Some(evt) = worker.try_recv() {
            match evt {
                RexEvent::Topology {
                    generation,
                    result: Ok(snap),
                } => {
                    let is_minimized = is_own_layer_minimized(&snap, self_block_id.as_deref());
                    let effects = visibility.on_topology_ok(generation, is_minimized);
                    apply_worker_effects(&effects, &worker, &sampler_worker);
                    if !effects.accept_snapshot {
                        continue;
                    }
                    topology_stale = false;
                    latest_rex = Some(snap);
                    app.set_rex_state(RexState::Connected);
                    if !app.paused {
                        if !visibility.is_own_minimized() {
                            if latest_sys.is_some() {
                                should_aggregate = true;
                            } else {
                                sampler_worker.send(SamplerCommand::SampleNow);
                            }
                        } else if effects.aggregate_for_minimize && latest_sys.is_some() {
                            // Apply once on transition to minimized so state reflects hidden pane.
                            should_aggregate = true;
                        }
                    }
                }
                RexEvent::Topology {
                    generation,
                    result: Err(err),
                } => {
                    let effects = visibility.on_topology_err(generation);
                    apply_worker_effects(&effects, &worker, &sampler_worker);
                    if !effects.accept_snapshot {
                        continue;
                    }
                    topology_stale = true;
                    app.set_rex_state(RexState::Error(err));
                    if !app.paused && !visibility.is_own_minimized() && latest_sys.is_some() {
                        should_aggregate = true;
                    }
                }
                RexEvent::JumpDone(Ok(outcome)) => {
                    if !outcome.ok {
                        let msg = outcome.error.unwrap_or_else(|| "jump failed".to_string());
                        app.set_notice(format!("Jump failed: {msg}"));
                    } else if let Some(note) = outcome.switch_note {
                        app.set_notice(format!("Focused target (GUI switch note: {note})"));
                    } else if outcome.cross_session {
                        app.set_notice("Switched to session/pane");
                    } else {
                        app.set_notice("Focused pane");
                    }
                }
                RexEvent::JumpDone(Err(err)) => {
                    app.set_notice(format!("Jump failed: {err}"));
                }
            }
        }

        if let Some(sys) = sampler_worker.try_recv_latest() {
            latest_sys = Some(sys);
            if !app.paused && !visibility.is_own_minimized() {
                should_aggregate = true;
            }
        }

        if should_aggregate {
            if let Some(sys) = latest_sys.as_ref() {
                let monitor = aggregate(
                    latest_rex.as_ref(),
                    sys,
                    self_block_id.as_deref(),
                    self_pid,
                    topology_stale,
                    &mut tracker,
                );
                app.apply_snapshot(monitor);
            }
        }

        if app.dirty {
            terminal.draw(|frame| ui::render(frame, &mut app))?;
            app.dirty = false;
        }

        let wait = if visibility.is_suspended() {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(50)
        };

        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) => {
                    let wake = visibility.on_user_interaction(true);
                    apply_worker_effects(&wake, &worker, &sampler_worker);
                    match app.handle_key(key) {
                        AppAction::Quit => break,
                        AppAction::SetPaused(paused) => {
                            let effects = visibility.on_set_paused(paused);
                            apply_worker_effects(&effects, &worker, &sampler_worker);
                        }
                        AppAction::Jump(target) => {
                            let own = app.snapshot.own_pane.as_ref();
                            worker.send(RexCommand::Jump(Box::new(JumpRequest {
                                target_session_id: target.session_id,
                                target_window_id: target.window_id,
                                target_block_id: target.block_id,
                                target_owner_client_id: target.owner_client_id,
                                own_session_id: own.map(|o| o.session_id.clone()),
                                own_window_id: own.and_then(|o| o.window_id.clone()),
                                own_block_id: own.map(|o| o.block_id.clone()),
                                own_layer_id: own.and_then(|o| o.layer_id.clone()),
                                own_layer_kind: own.and_then(|o| o.layer_kind.clone()),
                                own_owner_client_id: own.and_then(|o| o.owner.clone()),
                                preferred_client_id: preferred_client_id.clone(),
                                ranked_client_ids: Vec::new(),
                            })));
                        }
                        AppAction::None => {}
                    }
                }
                Event::Mouse(mouse) => {
                    let active = matches!(
                        mouse.kind,
                        MouseEventKind::Down(_)
                            | MouseEventKind::ScrollUp
                            | MouseEventKind::ScrollDown
                    );
                    let wake = visibility.on_user_interaction(active);
                    apply_worker_effects(&wake, &worker, &sampler_worker);
                    let _ = app.handle_mouse(mouse);
                }
                Event::FocusLost => {
                    let effects = visibility.on_focus_lost();
                    apply_worker_effects(&effects, &worker, &sampler_worker);
                }
                Event::FocusGained => {
                    let effects = visibility.on_focus_gained();
                    apply_worker_effects(&effects, &worker, &sampler_worker);
                }
                Event::Resize(_, _) => {
                    let wake = visibility.on_user_interaction(true);
                    apply_worker_effects(&wake, &worker, &sampler_worker);
                    app.dirty = true;
                }
                _ => {}
            }
        }
    }

    worker.stop();
    sampler_worker.stop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_minimized_snapshot_after_focus_gained_does_not_suspend() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();

        // Minimize starts a poll at gen=0, then user restores quickly before poll lands.
        let lost = vc.on_focus_lost();
        assert!(lost.refresh_rex);
        let gained = vc.on_focus_gained();
        assert_eq!(gained.set_suspended, None);
        assert!(gained.refresh_rex);
        let gen1 = vc.current_gen();
        assert_eq!(gen1, gen0 + 1);

        // Stale gen=0 minimized snapshot arrives: must be rejected without suspending or double-refreshing.
        let stale = vc.on_topology_ok(gen0, true);
        assert_eq!(
            stale,
            WorkerEffects {
                set_suspended: None,
                refresh_rex: false,
                accept_snapshot: false,
                aggregate_for_minimize: false,
            }
        );
        assert!(!vc.is_suspended());
        assert!(!vc.is_own_minimized());

        // Fresh gen=1 normal snapshot is accepted and leaves monitoring active.
        let fresh = vc.on_topology_ok(gen1, false);
        assert!(fresh.accept_snapshot);
        assert_eq!(fresh.set_suspended, None);
        assert!(!vc.is_suspended());
    }

    #[test]
    fn queued_duplicate_minimized_snapshot_after_resume_is_rejected() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();

        // Genuinely minimized: suspends both workers.
        let min_fx = vc.on_topology_ok(gen0, true);
        assert!(min_fx.accept_snapshot);
        assert_eq!(min_fx.set_suspended, Some(true));
        assert!(min_fx.aggregate_for_minimize);
        assert!(vc.is_suspended());

        // Restore via FocusGained bumps gen=1 and resumes workers immediately.
        let gain_fx = vc.on_focus_gained();
        assert_eq!(gain_fx.set_suspended, Some(false));
        assert!(!vc.is_suspended());
        assert!(!vc.is_own_minimized());

        // Queued gen=0 minimized snapshot arrives late: must be ignored.
        let stale = vc.on_topology_ok(gen0, true);
        assert!(!stale.accept_snapshot);
        assert_eq!(stale.set_suspended, None);
        assert!(!stale.refresh_rex);
        assert!(!vc.is_suspended());
    }

    #[test]
    fn rapid_minimize_restore_minimize_suspends_on_fresh_snapshot() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();
        let _ = vc.on_focus_lost();
        let _ = vc.on_focus_gained();
        let gen1 = vc.current_gen();
        let _ = vc.on_focus_lost();

        // Stale gen=0 ignored; fresh gen=1 minimized snapshot suspends cleanly.
        assert!(!vc.on_topology_ok(gen0, true).accept_snapshot);
        assert!(!vc.is_suspended());
        let fresh_min = vc.on_topology_ok(gen1, true);
        assert!(fresh_min.accept_snapshot);
        assert_eq!(fresh_min.set_suspended, Some(true));
        assert!(fresh_min.aggregate_for_minimize);
        assert!(vc.is_suspended());
    }

    #[test]
    fn unfocused_visible_stays_active_hover_is_noop_and_minimize_suspends() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();
        assert!(vc.on_focus_lost().refresh_rex);

        // Passive mouse hover while unfocused does not bump generation or refresh.
        assert_eq!(vc.on_user_interaction(false), WorkerEffects::default());
        assert_eq!(vc.current_gen(), gen0);

        // Visible-but-unfocused snapshot keeps workers active.
        let vis = vc.on_topology_ok(gen0, false);
        assert!(vis.accept_snapshot);
        assert_eq!(vis.set_suspended, None);
        assert!(!vc.is_suspended());

        // Genuine minimize while unfocused suspends cleanly.
        let min_fx = vc.on_topology_ok(gen0, true);
        assert_eq!(min_fx.set_suspended, Some(true));
        assert!(vc.is_suspended());
    }

    #[test]
    fn pause_minimize_restore_unpause_interactions() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();

        // Manual pause suspends workers.
        assert_eq!(vc.on_set_paused(true).set_suspended, Some(true));
        assert!(vc.on_topology_ok(gen0, true).accept_snapshot);
        assert!(vc.is_own_minimized());

        // Restoring while paused clears own_minimized but keeps workers paused.
        let gain = vc.on_focus_gained();
        assert_eq!(gain.set_suspended, None);
        assert!(!gain.refresh_rex);
        assert!(vc.is_suspended());
        assert!(!vc.is_own_minimized());

        // Unpausing immediately resumes both workers.
        let unpause = vc.on_set_paused(false);
        assert_eq!(unpause.set_suspended, Some(false));
        assert!(!vc.is_suspended());

        // If user pauses immediately after restore, stale gen=0 snapshot cannot resume.
        let gen1 = vc.current_gen();
        assert_eq!(vc.on_set_paused(true).set_suspended, Some(true));
        assert!(!vc.on_topology_ok(gen0, false).accept_snapshot);
        assert!(vc.is_suspended());
        assert_eq!(vc.on_topology_ok(gen1, false).set_suspended, None);
        assert!(vc.is_suspended());
    }

    #[test]
    fn focused_user_interaction_does_not_bump_generation() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();
        assert_eq!(vc.on_user_interaction(true), WorkerEffects::default());
        assert_eq!(vc.on_user_interaction(false), WorkerEffects::default());
        assert_eq!(vc.current_gen(), gen0);
        assert!(vc.on_topology_ok(gen0, false).accept_snapshot);
    }

    #[test]
    fn stale_topology_error_is_discarded_and_requests_single_refresh() {
        let mut vc = VisibilityController::new(true);
        let gen0 = vc.current_gen();
        // Spurious FocusGained while already focused bumps gen without refresh_requested_gen.
        let gain = vc.on_focus_gained();
        assert_eq!(gain.set_suspended, None);
        assert!(!gain.refresh_rex);
        let gen1 = vc.current_gen();

        // First stale error requests one fresh refresh; second stale error does not duplicate it.
        let err1 = vc.on_topology_err(gen0);
        assert!(!err1.accept_snapshot);
        assert!(err1.refresh_rex);
        let err2 = vc.on_topology_err(gen0);
        assert!(!err2.accept_snapshot);
        assert!(!err2.refresh_rex);

        // Fresh gen=1 error is accepted normally.
        let fresh_err = vc.on_topology_err(gen1);
        assert!(fresh_err.accept_snapshot);
        assert!(!fresh_err.refresh_rex);
    }
}
