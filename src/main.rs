use std::io;
use std::panic;
use std::process;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use rex_resources::app::{App, AppAction, RexState};
use rex_resources::config::{load_and_parse_args, usage_text, Config, ParseOutcome};
use rex_resources::process::ProcessSampler;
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
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture) {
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
        &mut tracker,
    );

    let json = serde_json::to_string_pretty(&monitor)
        .map_err(|err| format!("failed to serialize snapshot: {err}"))?;
    println!("{json}");
    Ok(())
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
    let mut sampler = ProcessSampler::new();
    sampler.warmup();

    let mut tracker = PidIdentityTracker::new();
    let mut latest_rex: Option<RexSnapshot> = None;

    // Seed host metadata immediately before first Rex/OS cycle arrives.
    app.snapshot.host_name = sampler.host_name().to_string();
    app.snapshot.logical_cores = sampler.logical_cores();

    let mut worker = RexWorker::spawn(config.rex_bin.clone(), topology_interval);
    let mut next_sample = Instant::now() + Duration::from_millis(250).min(refresh_interval);

    while !app.should_quit {
        let now = Instant::now();
        app.expire_notice(now);

        while let Some(evt) = worker.try_recv() {
            match evt {
                RexEvent::Topology(Ok(snap)) => {
                    latest_rex = Some(snap);
                    app.set_rex_state(RexState::Connected);
                    if !app.paused {
                        let sys = sampler.sample();
                        let monitor = aggregate(
                            latest_rex.as_ref(),
                            &sys,
                            self_block_id.as_deref(),
                            self_pid,
                            &mut tracker,
                        );
                        app.apply_snapshot(monitor);
                        next_sample = Instant::now() + refresh_interval;
                    }
                }
                RexEvent::Topology(Err(err)) => {
                    app.set_rex_state(RexState::Error(err));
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

        if !app.paused && Instant::now() >= next_sample {
            let sys = sampler.sample();
            let monitor = aggregate(
                latest_rex.as_ref(),
                &sys,
                self_block_id.as_deref(),
                self_pid,
                &mut tracker,
            );
            app.apply_snapshot(monitor);
            next_sample = Instant::now() + refresh_interval;
        }

        if app.dirty {
            terminal.draw(|frame| ui::render(frame, &mut app))?;
            app.dirty = false;
        }

        let wait = if app.paused {
            Duration::from_millis(50)
        } else {
            next_sample
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50))
        };

        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) => match app.handle_key(key) {
                    AppAction::Quit => break,
                    AppAction::SetPaused(paused) => {
                        worker.send(RexCommand::SetPaused(paused));
                        if !paused {
                            worker.send(RexCommand::RefreshNow);
                            next_sample = Instant::now();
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
                        })));
                    }
                    AppAction::None => {}
                },
                Event::Mouse(mouse) => {
                    let _ = app.handle_mouse(mouse);
                }
                Event::Resize(_, _) => {
                    app.dirty = true;
                }
                _ => {}
            }
        }
    }

    worker.stop();
    Ok(())
}
