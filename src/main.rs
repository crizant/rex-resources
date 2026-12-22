use std::io;
use std::panic;
use std::process;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableFocusChange, DisableMouseCapture, EnableFocusChange, EnableMouseCapture, Event,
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
    let mut own_minimized = false;
    let mut workers_suspended = false;

    // Seed host metadata immediately before first Rex/OS cycle arrives.
    app.snapshot.host_name = sampler_worker.host_name().to_string();
    app.snapshot.logical_cores = sampler_worker.logical_cores();

    let mut worker = RexWorker::spawn(config.rex_bin.clone(), topology_interval);

    while !app.should_quit {
        let now = Instant::now();
        app.expire_notice(now);

        let mut should_aggregate = false;

        while let Some(evt) = worker.try_recv() {
            match evt {
                RexEvent::Topology(Ok(snap)) => {
                    let was_minimized = own_minimized;
                    own_minimized = is_own_layer_minimized(&snap, self_block_id.as_deref());
                    topology_stale = false;
                    latest_rex = Some(snap);
                    app.set_rex_state(RexState::Connected);
                    let next_suspended = app.paused || own_minimized;
                    if next_suspended != workers_suspended {
                        workers_suspended = next_suspended;
                        sync_suspended(&worker, &sampler_worker, workers_suspended);
                    }
                    if !app.paused {
                        if !own_minimized {
                            if latest_sys.is_some() {
                                should_aggregate = true;
                            } else {
                                sampler_worker.send(SamplerCommand::SampleNow);
                            }
                        } else if !was_minimized && latest_sys.is_some() {
                            // Apply once on transition to minimized so state reflects hidden pane.
                            should_aggregate = true;
                        }
                    }
                }
                RexEvent::Topology(Err(err)) => {
                    topology_stale = true;
                    app.set_rex_state(RexState::Error(err));
                    if !app.paused && !own_minimized && latest_sys.is_some() {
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
            if !app.paused && !own_minimized {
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

        let wait = if app.paused || own_minimized {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(50)
        };

        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) => {
                    if !app.paused && own_minimized {
                        own_minimized = false;
                        workers_suspended = false;
                        sync_suspended(&worker, &sampler_worker, false);
                    }
                    match app.handle_key(key) {
                        AppAction::Quit => break,
                        AppAction::SetPaused(paused) => {
                            let next_suspended = paused || own_minimized;
                            if next_suspended != workers_suspended {
                                workers_suspended = next_suspended;
                                sync_suspended(&worker, &sampler_worker, workers_suspended);
                            }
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
                    if !app.paused && own_minimized {
                        own_minimized = false;
                        workers_suspended = false;
                        sync_suspended(&worker, &sampler_worker, false);
                    }
                    let _ = app.handle_mouse(mouse);
                }
                Event::FocusLost => {
                    // Poll once immediately so minimizing suspends both workers right away;
                    // if the pane is merely unfocused while still visible, monitoring continues.
                    if !app.paused && !own_minimized && self_block_id.is_some() {
                        worker.send(RexCommand::RefreshNow);
                    }
                }
                Event::FocusGained => {
                    if !app.paused && own_minimized {
                        own_minimized = false;
                        workers_suspended = false;
                        sync_suspended(&worker, &sampler_worker, false);
                    }
                }
                Event::Resize(_, _) => {
                    if !app.paused && own_minimized {
                        own_minimized = false;
                        workers_suspended = false;
                        sync_suspended(&worker, &sampler_worker, false);
                    }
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
