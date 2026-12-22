use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_REFRESH_MS: u64 = 1000;
pub const MIN_REFRESH_MS: u64 = 250;
pub const DEFAULT_TOPOLOGY_MS: u64 = 3000;
pub const MIN_TOPOLOGY_MS: u64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ViewMode {
    #[default]
    Panes,
    Tabs,
    Sessions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SortField {
    #[default]
    Cpu,
    Memory,
    Name,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub refresh_interval_ms: u64,
    pub topology_interval_ms: u64,
    pub rex_bin: Option<PathBuf>,
    pub default_view: ViewMode,
    pub default_sort: SortField,
    pub snapshot_only: bool,
    pub warning: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            refresh_interval_ms: DEFAULT_REFRESH_MS,
            topology_interval_ms: DEFAULT_TOPOLOGY_MS,
            rex_bin: None,
            default_view: ViewMode::Panes,
            default_sort: SortField::Cpu,
            snapshot_only: false,
            warning: None,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct FileConfig {
    refresh_interval_ms: Option<u64>,
    topology_interval_ms: Option<u64>,
    rex_bin: Option<PathBuf>,
    default_view: Option<ViewMode>,
    default_sort: Option<SortField>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseOutcome {
    Run(Config),
    Help,
    Version,
}

pub fn default_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("rex-resources").join("config.json"));
        }
    }
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("rex-resources")
            .join("config.json")
    })
}

pub fn load_config_from_path(path: &Path) -> (Config, Option<String>) {
    let mut cfg = Config::default();
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (cfg, None),
        Err(err) => {
            return (
                cfg,
                Some(format!("Config read failed ({}): {err}", path.display())),
            )
        }
    };
    match parse_file_config(&content) {
        Ok(file_cfg) => {
            apply_file_config(&mut cfg, file_cfg);
            (cfg, None)
        }
        Err(err) => (
            cfg,
            Some(format!("Invalid config ({}): {err}", path.display())),
        ),
    }
}

fn parse_file_config(json: &str) -> Result<FileConfig, serde_json::Error> {
    serde_json::from_str(json)
}

fn apply_file_config(cfg: &mut Config, file_cfg: FileConfig) {
    if let Some(ms) = file_cfg.refresh_interval_ms {
        cfg.refresh_interval_ms = ms.max(MIN_REFRESH_MS);
    }
    if let Some(ms) = file_cfg.topology_interval_ms {
        cfg.topology_interval_ms = ms.max(MIN_TOPOLOGY_MS);
    }
    if let Some(bin) = file_cfg.rex_bin {
        if !bin.as_os_str().is_empty() {
            cfg.rex_bin = Some(bin);
        }
    }
    if let Some(view) = file_cfg.default_view {
        cfg.default_view = view;
    }
    if let Some(sort) = file_cfg.default_sort {
        cfg.default_sort = sort;
    }
}

pub fn load_and_parse_args<I>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = String>,
{
    let (mut cfg, warning) = match default_config_path() {
        Some(path) => load_config_from_path(&path),
        None => (Config::default(), None),
    };
    cfg.warning = warning;
    parse_args_into(args, cfg)
}

pub fn parse_args_into<I>(args: I, mut cfg: Config) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "-V" | "--version" => return Ok(ParseOutcome::Version),
            "--snapshot" => cfg.snapshot_only = true,
            "--refresh-ms" => {
                let raw = next_value(&mut iter, "--refresh-ms")?;
                let ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid value for --refresh-ms: {raw}"))?;
                cfg.refresh_interval_ms = ms.max(MIN_REFRESH_MS);
            }
            "--topology-ms" => {
                let raw = next_value(&mut iter, "--topology-ms")?;
                let ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid value for --topology-ms: {raw}"))?;
                cfg.topology_interval_ms = ms.max(MIN_TOPOLOGY_MS);
            }
            "--rex-bin" => {
                let raw = next_value(&mut iter, "--rex-bin")?;
                if raw.is_empty() {
                    return Err("--rex-bin cannot be empty".to_string());
                }
                cfg.rex_bin = Some(PathBuf::from(raw));
            }
            "--view" => {
                let raw = next_value(&mut iter, "--view")?;
                cfg.default_view = match raw.as_str() {
                    "panes" => ViewMode::Panes,
                    "tabs" => ViewMode::Tabs,
                    "sessions" => ViewMode::Sessions,
                    _ => {
                        return Err(format!(
                            "invalid --view '{raw}' (expected panes, tabs, or sessions)"
                        ))
                    }
                };
            }
            "--sort" => {
                let raw = next_value(&mut iter, "--sort")?;
                cfg.default_sort = match raw.as_str() {
                    "cpu" => SortField::Cpu,
                    "memory" | "mem" | "rss" => SortField::Memory,
                    "name" => SortField::Name,
                    _ => {
                        return Err(format!(
                            "invalid --sort '{raw}' (expected cpu, memory, or name)"
                        ))
                    }
                };
            }
            _ if arg.starts_with("--refresh-ms=") => {
                let raw = &arg["--refresh-ms=".len()..];
                let ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid value for --refresh-ms: {raw}"))?;
                cfg.refresh_interval_ms = ms.max(MIN_REFRESH_MS);
            }
            _ if arg.starts_with("--topology-ms=") => {
                let raw = &arg["--topology-ms=".len()..];
                let ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid value for --topology-ms: {raw}"))?;
                cfg.topology_interval_ms = ms.max(MIN_TOPOLOGY_MS);
            }
            _ if arg.starts_with("--rex-bin=") => {
                let raw = &arg["--rex-bin=".len()..];
                if raw.is_empty() {
                    return Err("--rex-bin cannot be empty".to_string());
                }
                cfg.rex_bin = Some(PathBuf::from(raw));
            }
            _ if arg.starts_with("--view=") => {
                let raw = &arg["--view=".len()..];
                cfg.default_view = match raw {
                    "panes" => ViewMode::Panes,
                    "tabs" => ViewMode::Tabs,
                    "sessions" => ViewMode::Sessions,
                    _ => {
                        return Err(format!(
                            "invalid --view '{raw}' (expected panes, tabs, or sessions)"
                        ))
                    }
                };
            }
            _ if arg.starts_with("--sort=") => {
                let raw = &arg["--sort=".len()..];
                cfg.default_sort = match raw {
                    "cpu" => SortField::Cpu,
                    "memory" | "mem" | "rss" => SortField::Memory,
                    "name" => SortField::Name,
                    _ => {
                        return Err(format!(
                            "invalid --sort '{raw}' (expected cpu, memory, or name)"
                        ))
                    }
                };
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(ParseOutcome::Run(cfg))
}

fn next_value<I>(iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub fn usage_text() -> &'static str {
    "\
rex-resources - Resource monitor TUI for Superlogical Rex

USAGE:
    rex-resources [OPTIONS]

OPTIONS:
    --refresh-ms <MS>     OS sampling interval in milliseconds (default: 1000, min: 250)
    --topology-ms <MS>    Rex topology refresh interval in ms (default: 3000, min: 500)
    --rex-bin <PATH>      Path to the rex CLI executable
    --view <MODE>         Initial view: panes | tabs | sessions (default: panes)
    --sort <FIELD>        Initial sort: cpu | memory | name (default: cpu)
    --snapshot            Collect one snapshot, print JSON to stdout, and exit
    -h, --help            Print help information
    -V, --version         Print version information

CONFIG:
    Optional JSON config at $XDG_CONFIG_HOME/rex-resources/config.json
    or ~/.config/rex-resources/config.json"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn defaults_are_sensible() {
        let cfg = Config::default();
        assert_eq!(cfg.refresh_interval_ms, 1000);
        assert_eq!(cfg.topology_interval_ms, 3000);
        assert_eq!(cfg.default_view, ViewMode::Panes);
        assert_eq!(cfg.default_sort, SortField::Cpu);
        assert!(!cfg.snapshot_only);
    }

    #[test]
    fn cli_overrides_and_clamping() {
        let outcome = parse_args_into(
            vec_args(&[
                "--refresh-ms",
                "100",
                "--topology-ms=200",
                "--rex-bin",
                "/opt/rex/bin/rex",
                "--view",
                "sessions",
                "--sort",
                "memory",
                "--snapshot",
            ]),
            Config::default(),
        )
        .unwrap();

        match outcome {
            ParseOutcome::Run(cfg) => {
                assert_eq!(cfg.refresh_interval_ms, MIN_REFRESH_MS);
                assert_eq!(cfg.topology_interval_ms, MIN_TOPOLOGY_MS);
                assert_eq!(cfg.rex_bin, Some(PathBuf::from("/opt/rex/bin/rex")));
                assert_eq!(cfg.default_view, ViewMode::Sessions);
                assert_eq!(cfg.default_sort, SortField::Memory);
                assert!(cfg.snapshot_only);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn help_and_version_flags() {
        assert_eq!(
            parse_args_into(vec_args(&["-h"]), Config::default()).unwrap(),
            ParseOutcome::Help
        );
        assert_eq!(
            parse_args_into(vec_args(&["--version"]), Config::default()).unwrap(),
            ParseOutcome::Version
        );
    }

    #[test]
    fn invalid_args_return_error() {
        let outcome = parse_args_into(vec_args(&["--view", "tabs"]), Config::default()).unwrap();
        assert!(matches!(outcome, ParseOutcome::Run(cfg) if cfg.default_view == ViewMode::Tabs));
        assert!(parse_args_into(vec_args(&["--bogus"]), Config::default()).is_err());
        assert!(parse_args_into(vec_args(&["--refresh-ms"]), Config::default()).is_err());
        assert!(parse_args_into(vec_args(&["--view", "bogus"]), Config::default()).is_err());
        assert!(parse_args_into(vec_args(&["--sort", "pid"]), Config::default()).is_err());
        assert!(parse_args_into(vec_args(&["--rex-bin="]), Config::default()).is_err());
    }

    #[test]
    fn json_config_applies_and_clamps() {
        let mut cfg = Config::default();
        let file_cfg = parse_file_config(
            r#"{
                "refresh_interval_ms": 50,
                "topology_interval_ms": 5000,
                "rex_bin": "/usr/local/bin/rex",
                "default_view": "sessions",
                "default_sort": "name"
            }"#,
        )
        .unwrap();
        apply_file_config(&mut cfg, file_cfg);
        assert_eq!(cfg.refresh_interval_ms, MIN_REFRESH_MS);
        assert_eq!(cfg.topology_interval_ms, 5000);
        assert_eq!(cfg.rex_bin, Some(PathBuf::from("/usr/local/bin/rex")));
        assert_eq!(cfg.default_view, ViewMode::Sessions);
        assert_eq!(cfg.default_sort, SortField::Name);
    }
}
