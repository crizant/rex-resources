# rex-resources

A lightweight, keyboard-driven TUI resource monitor plugin for **Superlogical Rex** on macOS.

Instead of showing a generic system-wide process list, `rex-resources` maps OS process trees directly to your local Rex sessions and terminal panes, aggregates CPU and RSS memory without double counting, lets you drill into each pane's process hierarchy, and jumps straight to any pane.

> **Discovery:** Tag releases and repositories with the GitHub topic `rex-plugin`.

## Preview

```text
rex-resources · macbook-pro  CPU ██░░░░ 28.4% (10c)  Mem ███░░░ 16.0G/32.0G
Panes  Tabs  Sessions  │  Rex: 2s · 3t · 4p · 9 proc · CPU 148% · RSS 1.4 GiB
  SESSION       TAB             PANE                   PROCESS              CPU       RSS  PROCS
❯ alpha         editor          ▾ ● api-server         cargo test    ██████ 143%  ████░░ 1.2 GiB      3
                                  ├─ zsh (14210)                           0.1%        6.2 MiB      —
                                  └─ cargo* (14305)                         143%        1.2 GiB      —
  alpha         Tab 2 (…b222)   ▸ logs                 tail -f dev   ░░░░░░ 0.2%  ░░░░░░  18 MiB      2
  beta          web             ▸ app                  node vite     █░░░░░ 4.8%  █░░░░░ 210 MiB      4
j/k nav · Enter jump · Space tree · Tab view · c/m/n/r sort · / filter · p pause · ? help · q quit  1s · live
```

## Features

- **Rex-aware attribution:** Discovers local Rex sessions, windows, tiled/floating layers, and detached terminal blocks via the official `rex` CLI and Lua control API (`session.attach_all`, `session.view`, `session.list_blocks`, `com.superlogical.terminal.process`).
- **Accurate process trees:** Builds parent-child trees using `sysinfo`, prevents double counting across overlapping subtrees (deepest/most-specific pane root wins), and guards against PID reuse using both `(pid, start_time)` tracking and executable name validation.
- **Self-exclusion:** Automatically excludes its own Rex pane (`REX_BLOCK`) and its own PID subtree (including short-lived `rex` helper calls).
- **Three views + expandable trees:** Switch between **Panes** (with visible **Tab** column), **Tabs** (aggregated by window), and **Sessions** with `Tab`, and expand any session or tab into panes and hierarchical process trees with `Space`.
- **Honest discovery & attribution states:** Preserves partial Rex API errors in the status bar (`partial (N)`), merges the union of `session.list_blocks` and `session.view`, and displays `n/a` (never `0.0%` / `0 B`) when process attribution is unavailable or a reused PID is rejected.
- **Responsive, theme-safe TUI:** Adapts cleanly across wide, medium (14" laptop floating panes), and narrow splits. Uses terminal default background and semantic ANSI colors for readability in both light and dark themes.
- **Zero-daemon Lua plugin:** Adds **Resources: Open Monitor** to the Rex command palette, opens in a floating terminal layer, reuses an existing monitor instead of creating duplicates, and requires no background daemon.
- **Stable UX:** Selection, expansion state, and scroll offset follow stable IDs (`session_id`, `block_id`, `(block_id, pid, start_time)`) rather than row indices.

## Metric Semantics

- **CPU% convention:** Process, pane, and session CPU values use the single-core percentage convention (`100% = 1 logical core`). Multi-core workloads can exceed `100%` (up to `N × 100%` on an `N`-core Mac). Header `Sys CPU` reports host-wide utilization on a `0–100%` scale.
- **RSS vs physical memory:** Aggregated **RSS** sums Resident Set Size across each unique attributed process. Shared memory pages are not deduplicated across processes, so summed RSS can exceed true private physical RAM consumption (`Sys Mem` reflects OS-wide memory usage reported by `sysinfo`).
- **Detached/reparented processes:** Daemons and background jobs reparented away from a terminal's process tree (for example to `launchd` / PID 1) can no longer be reliably attributed to a pane and are intentionally excluded.

## Installation

### Prerequisites

- macOS (Apple Silicon or Intel)
- Rust toolchain (`cargo`)
- Superlogical Rex 1.0+

### 1. Build and install the binary

```sh
cargo install --path .
```

Or build in release mode and copy the binary onto your `PATH`:

```sh
cargo build --release
cp target/release/rex-resources ~/.local/bin/
```

### 2. Install the Rex Lua plugin

Copy [plugin/rex-resources.lua](plugin/rex-resources.lua) into Rex's configuration directory:

```sh
mkdir -p ~/.config/rex
cp plugin/rex-resources.lua ~/.config/rex/rex-resources.lua
```

Load it from `~/.config/rex/init.lua`:

```lua
require("rex-resources")
```

To configure a keyboard shortcut or custom options (all fields optional):

```lua
require("rex-resources").setup({
  key = "alt+cmd+r",
  -- binary = "/path/to/rex-resources", -- defaults to "rex-resources" on PATH
  -- bounds = { 0.08, 0.08, 0.84, 0.84 },
  -- args = { "--refresh-ms", "1000" },
})
```

Validate and reload your Rex configuration:

```sh
rex config check && rex config reload
```

Open the Rex command palette and run **Resources: Open Monitor** (or press your configured shortcut).

## Keyboard Shortcuts & Mouse

| Key | Action |
| --- | --- |
| `Up` / `Down` or `j` / `k` | Navigate rows (`Home`/`g`, `End`/`G`, `PgUp`/`PgDn` supported) |
| `Tab` / `Shift+Tab` | Switch between **Panes**, **Tabs**, and **Sessions** views |
| `Enter` | Jump to the selected Rex pane or tab (minimizes floating monitor if in same window) |
| `Space` (`h` / `l` or `Left` / `Right`) | Expand or collapse process tree / tab / session |
| `c` | Sort by CPU usage |
| `m` | Sort by RSS memory |
| `n` | Sort by name |
| `r` | Reverse sort order |
| `/` | Enter live filter mode (`Enter` keep, `Esc` clear) |
| `p` | Pause or resume live refresh |
| `?` | Toggle keyboard shortcuts & metrics help overlay |
| `Esc` | Close help overlay or clear active filter |
| `q` / `Ctrl+C` | Quit |
| Mouse scroll / click | Scroll list, click **Panes** / **Sessions** tabs, select rows |

> **Note on cross-session jumping:** Focusing a block in the same session works directly via `session.focus_block`. Switching the Rex GUI app to a *different* session from inside the TUI uses `client.perform` with `session.select`, which requires **Remote Control** to be enabled in Rex.app settings.

## CLI Options & Optional Configuration

```text
--refresh-ms <MS>     OS sampling interval in milliseconds (default: 1000, min: 250)
--topology-ms <MS>    Rex topology refresh interval in ms (default: 3000, min: 500)
--rex-bin <PATH>      Path to the rex CLI executable
--view <MODE>         Initial view: panes | tabs | sessions (default: panes)
--sort <FIELD>        Initial sort: cpu | memory | name (default: cpu)
--snapshot            Collect one snapshot, print JSON to stdout, and exit
-h, --help            Print help information
-V, --version         Print version information
```

Optional JSON configuration file at `$XDG_CONFIG_HOME/rex-resources/config.json` or `~/.config/rex-resources/config.json`:

```json
{
  "refresh_interval_ms": 1000,
  "topology_interval_ms": 3000,
  "default_view": "panes",
  "default_sort": "cpu"
}
```

## Uninstallation

```sh
cargo uninstall rex-resources
rm -f ~/.config/rex/rex-resources.lua
rm -rf ~/.config/rex-resources
```

Remove the `require("rex-resources")` line from `~/.config/rex/init.lua`, then run `rex config reload`.

## Architecture

- `src/rex.rs`: Rex CLI discovery, batched single-connection Lua topology snapshot and jump scripts, background worker thread with interruptible subprocess shutdown.
- `src/process.rs`: Targeted `sysinfo` OS sampling (CPU + RAM only) and cycle-safe process tree construction.
- `src/resources.rs`: Self-exclusion, PID reuse protection, disjoint overlap-free PID attribution, and session/pane aggregation.
- `src/app.rs`: Stable-ID state management, sorting, filtering, expansion state, keyboard and mouse handling.
- `src/ui.rs`: Borderless, theme-safe, 3-tier responsive Ratatui renderer and help overlay.
- `src/config.rs`: Optional JSON config file and zero-dependency CLI flag parser.
- `src/main.rs`: Panic-safe terminal guard, `--snapshot` mode, and non-blocking event loop.
- `plugin/rex-resources.lua`: Command palette action, floating layer launcher, and duplicate prevention.

## Known Limitations

- macOS local Rex sessions only (remote hosts, Linux, and Windows are out of scope).
- No process termination, historical charts, or persistent analytics in the MVP.
- Cross-session GUI switching from inside the standalone TUI depends on Rex.app Remote Control permissions.
- Uses `rex do -e ...` every topology tick (~3s by default) rather than a persistent wire protocol client, because Rex does not document a public raw socket wire protocol.

## License

MIT — see [LICENSE](LICENSE).
