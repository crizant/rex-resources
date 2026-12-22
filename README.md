# rex-resources

A lightweight, keyboard-driven TUI resource monitor plugin for **Superlogical Rex** on macOS.

Instead of showing a generic system-wide process list, `rex-resources` maps OS process trees directly to your local Rex sessions, tabs, and terminal panes, aggregates CPU and RSS memory without double counting, lets you drill into each pane's process hierarchy, and jumps straight to any pane.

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
j/k nav · Enter jump · Space tree · Tab view · c/m/n/r sort · / filter · p pause · ? help · q quit  2s · live
```

When a pane's metadata fails or a snapshot is incomplete/stale, `rex-resources` marks unavailable rows as `n/a` and incomplete aggregates with `*` rather than presenting misleading totals:

```text
Panes  Tabs  Sessions  │  Rex: 2s · 3t · 4p · 7* proc · CPU 148%* · RSS 1.4 GiB*
  alpha         Tab 2 (…b222)     broken [n/a]         (unavailable)         n/a            n/a    n/a
⚠ terminal.process failed for block:…: denied                                          2s · partial (1)
```

## Features

- **Rex-aware attribution:** Discovers local Rex sessions, windows, tiled/floating layers, and detached terminal blocks via the official `rex` CLI and Lua control API (`session.attach_all`, `session.view`, `session.list_blocks`, `com.superlogical.terminal.process`).
- **Periodic batched polling:** Fetches all local sessions, windows, blocks, and terminal metadata in a single batched `rex do` call every 3 seconds (configurable) with no persistent background helper process, keeping sustained RSS around 7–8 MiB.
- **Accurate process trees:** Builds parent-child trees using `sysinfo` on a background sampler thread, prevents double counting across overlapping subtrees (deepest/most-specific pane root wins), and guards against PID reuse using both `(pid, start_time)` tracking and executable name validation across partial/failed snapshots.
- **Self-exclusion:** Automatically excludes its own Rex pane (`REX_BLOCK`) and its own PID subtree (including helper `rex` processes).
- **Three views + expandable trees:** Switch between **Panes** (with visible **Tab** column), **Tabs** (aggregated by window), and **Sessions** with `Tab`, and expand any session or tab into panes and hierarchical process trees with `Space`.
- **Honest discovery & attribution states:** Preserves partial Rex API errors in the status bar (`partial (N)`), merges the union of `session.list_blocks` and `session.view`, retains PID reuse protection until an authoritative complete snapshot confirms removal, displays `n/a` when attribution fails, and suffixes incomplete aggregates with `*`.
- **Responsive, theme-safe TUI:** Adapts cleanly across wide, medium (14" laptop floating panes), and narrow splits. Uses terminal default background and semantic ANSI colors for readability in both light and dark themes.
- **Zero-daemon Lua plugin with 4-state toggle:** Adds **Resources: Open Monitor** to the Rex command palette, opens in a floating terminal layer, prevents duplicates, toggles open/focus/minimize/restore cleanly, and suspends polling/sampling while hidden.
- **Stable UX:** Selection, expansion state, and scroll offset follow stable IDs (`session_id`, `block_id`, `(block_id, pid, start_time)`) rather than row indices.

## Metric Semantics

- **CPU% convention:** Process, pane, tab, and session CPU values use the single-core percentage convention (`100% = 1 logical core`). Multi-core workloads can exceed `100%` (up to `N × 100%` on an `N`-core Mac). Header `Sys CPU` reports host-wide utilization on a `0–100%` scale.
- **RSS vs physical memory:** Aggregated **RSS** sums Resident Set Size across each unique attributed process. Shared memory pages are not deduplicated across processes, so summed RSS can exceed true private physical RAM consumption (`Sys Mem` reflects OS-wide memory usage reported by `sysinfo`).
- **`n/a` vs `0`:** `n/a` means metrics are unavailable (failed RPC, missing root process, rejected reused PID, or empty session/tab under an incomplete snapshot). `0.0%` / `0 B` is only shown for verified exited or truly empty complete scopes.
- **`*` (partial aggregate):** Shown on CPU, RSS, and process counts whenever at least one contributing pane is unavailable, topology discovery is incomplete, or the Rex connection is stale.
- **Detached/reparented processes:** Daemons and background jobs reparented away from a terminal's process tree (for example to `launchd` / PID 1) can no longer be reliably attributed to a pane and are intentionally excluded.

## Installation

### Prerequisites

- macOS (Apple Silicon `arm64` or Intel `x86_64`)
- Superlogical Rex 1.0+
- Rust toolchain (`cargo`) — only required if building from source

### Option A: Prebuilt release binary (no Rust required)

Download the archive for your architecture from the repository's [GitHub Releases](https://github.com/crizant/rex-resources/releases) page, verify its SHA-256 checksum, and install both the binary and Lua plugin:

```sh
VERSION="v0.1.0"
ARCH="arm64" # use "x86_64" for Intel Macs
PKG="rex-resources-${VERSION}-macos-${ARCH}"

curl -fsSLO "https://github.com/crizant/rex-resources/releases/download/${VERSION}/${PKG}.tar.gz"
curl -fsSLO "https://github.com/crizant/rex-resources/releases/download/${VERSION}/SHA256SUMS.txt"

grep "${PKG}.tar.gz" SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf "${PKG}.tar.gz"

mkdir -p ~/.local/bin ~/.config/rex
cp "${PKG}/rex-resources" ~/.local/bin/
chmod +x ~/.local/bin/rex-resources
cp "${PKG}/rex-resources.lua" ~/.config/rex/rex-resources.lua
```

Ensure `~/.local/bin` is on your `PATH`, or pass `binary = "/full/path/to/rex-resources"` in your Lua setup (see below).

### Option B: Build from source

```sh
cargo install --path .
```

Or build in release mode and copy the binary onto your `PATH`:

```sh
cargo build --release
cp target/release/rex-resources ~/.local/bin/
```

Then copy the Lua plugin:

```sh
mkdir -p ~/.config/rex
cp plugin/rex-resources.lua ~/.config/rex/rex-resources.lua
```

### Enable the Rex Lua plugin

Load it from `~/.config/rex/init.lua`:

```lua
require("rex-resources")
```

To configure a keyboard shortcut or custom options (all fields optional):

```lua
require("rex-resources").setup({
  key = "alt+cmd+r",
  -- binary = "/path/to/rex-resources", -- defaults to "rex-resources" on PATH
  -- label = "rex-resources",           -- block label used for duplicate detection
  -- bounds = { 0.08, 0.08, 0.84, 0.84 },
  -- args = { "--refresh-ms", "1000" },
})
```

Validate and reload your Rex configuration:

```sh
rex config check && rex config reload
```

## Command Palette & Toggle Behavior

Open the Rex command palette and run **Resources: Open Monitor** (action ID: `resources_open_monitor`), or press your configured shortcut:

| Current monitor state | Behavior |
| --- | --- |
| Not running | Opens a new floating terminal layer (falls back to a new window if the session has no windows yet) |
| Visible and focused | Minimizes the floating layer (or closes it if minimizing fails, e.g. last visible layer, or closes a tiled monitor pane) |
| Hidden (`minimized`) | Restores the floating layer and focuses it |
| Visible, not focused | Focuses the existing monitor (and queues `session.select` when switching from another session or tab) |

While minimized, Rex's native focus reporting triggers an immediate check of the monitor's layer state; once confirmed minimized, both OS sampling and topology polling suspend completely (zero background sampling, zero topology polls, and zero `rex` subprocesses) while the UI thread waits for terminal input or focus events to resume immediately on restore.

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
| `p` | Pause or resume live refresh (suspends both polling and sampling) |
| `?` | Toggle keyboard shortcuts & metrics help overlay |
| `Esc` | Close help overlay or clear active filter |
| `q` / `Ctrl+C` | Quit |
| Mouse scroll / click | Scroll list, click **Panes** / **Tabs** / **Sessions**, select rows |

> **Remote Control requirement for GUI navigation:** Focusing a block in the same session works directly via `session.focus_block`. Switching the Rex.app GUI to a *different* session or tab from inside the standalone TUI uses `client.perform` with `session.select`, which requires **Remote Control** to be enabled in Rex.app settings and an active local Rex.app window.

## CLI Options & Optional Configuration

```text
--refresh-ms <MS>     OS sampling interval in milliseconds (default: 2000, min: 250)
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
  "refresh_interval_ms": 2000,
  "topology_interval_ms": 3000,
  "default_view": "panes",
  "default_sort": "cpu"
}
```

## Uninstallation

```sh
# If installed from source:
cargo uninstall rex-resources
# Or if installed from a prebuilt binary:
rm -f ~/.local/bin/rex-resources

rm -f ~/.config/rex/rex-resources.lua
rm -rf ~/.config/rex-resources
```

Remove the `require("rex-resources")` line from `~/.config/rex/init.lua`, then run `rex config reload`.

## Architecture

- `src/rex.rs`: Rex CLI discovery, batched single-connection `SNAPSHOT_LUA` topology polling with interruptible shutdown, single-source Rust app-client ranking, and jump helper.
- `src/process.rs`: Targeted `sysinfo` OS sampling (CPU + RAM only) on a dedicated suspendable background thread and cycle-safe process tree construction.
- `src/resources.rs`: Self-exclusion, authoritative PID identity retention/pruning, disjoint overlap-free PID attribution, completeness propagation (`Verified` / `Partial` / `Unavailable`), bounded warnings, and index-backed session/tab aggregation (avoiding deep cloning of pane trees).
- `src/app.rs`: Stable-ID state management, partial-safe expansion retention, sorting, filtering, keyboard and mouse handling.
- `src/ui.rs`: Borderless, theme-safe, 3-tier responsive Ratatui renderer with modular row/metric helpers and help overlay.
- `src/config.rs`: Optional JSON config file and zero-dependency CLI flag parser.
- `src/main.rs`: Panic-safe terminal guard (with focus-change events), `--snapshot` mode, and non-blocking event loop coordinating polling and sampling workers.
- `plugin/rex-resources.lua`: Command palette action, floating layer launcher, duplicate prevention, and 4-state toggle.

## Known Limitations

- macOS local Rex sessions only (remote hosts, Linux, and Windows are out of scope).
- No process termination, historical charts, or persistent analytics in `v0.1.0`.
- Cross-session and cross-tab GUI switching from inside the standalone TUI depends on Rex.app Remote Control permissions.
- Uses periodic batched `rex do -e ...` calls (~3s default) rather than a persistent watcher or raw socket wire protocol, trading instant push updates for ~40 MiB lower sustained RSS (Rex does not document a public raw socket wire protocol).
- Minimizing the monitor fails if it is the only visible layer in a window; in that case the Lua toggle falls back to closing the layer.
- `rex block ls --all --local --json` is not supported by Rex 1.0.1 (`--local` is unknown and `--json` requires `-s SESSION`); `rex-resources` queries all sessions directly through the Lua API instead.

## License

MIT — see [LICENSE](LICENSE).
