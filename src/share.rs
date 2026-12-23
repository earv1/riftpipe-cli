//! Razor-thin CLI subcommands for `riftpipe share`, `join`, `shares`, and `peers`.
//!
//! Strictly uses public `riftpipe::sync::*` library APIs plus CLI argument parsing,
//! stdout/stderr formatting, and OS signal handling.

use std::collections::HashSet;
use std::fmt;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand};
use riftpipe::net::rendezvous::{DiscoveryConfig, DiscoveryMode};
use riftpipe::net::transport::IrohNet;
use riftpipe::security::user_config;
use riftpipe::sync::service::{self, ServiceSpec};
use riftpipe::sync::share_control;
use riftpipe::sync::share_format::{self, OutputFormat};
use riftpipe::sync::share_registry::{self, ShareMetadata, ShareTargetKind};
use riftpipe::sync::share_session::{
    self, ShareHostOptions, ShareHostSession, ShareJoinOptions, ShareJoinOutcome,
    ShareJoinSession, DEFAULT_INVITE_MAX_USES, DEFAULT_INVITE_TTL_MS,
};
use riftpipe::sync::{ContentTarget, ConvergeOpts, ShareMode};
use riftpipe_core::security::identity::DeviceId;
use tokio::io::{AsyncBufReadExt, BufReader};
use url::Url;

const DEFAULT_ONCE_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_CONTROL_TIMEOUT_MS: u64 = 15_000;

const SERVICE_INHERITED_ENV: &[&str] = &[
    "RIFTPIPE_CONFIG_DIR",
    "RIFTPIPE_SECRETS_DIR",
    "RIFTPIPE_DATA_DIR",
    "RIFTPIPE_IROH_RELAY",
    "RIFTPIPE_IROH_PKARR",
    "RIFTPIPE_PORTMAPPER",
    "RIFTPIPE_SERVER",
    "RIFTPIPE_ALLOW_DEV_SERVER_URLS",
];

// ── Shared network / signal / service helpers ────────────────────────────────

fn parse_http_url(flag: &str, raw: &str) -> Result<Url, String> {
    let u = Url::parse(raw).map_err(|e| format!("invalid {flag} URL {raw:?}: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("{flag} URL must be http:// or https://, got {raw:?}"));
    }
    Ok(u)
}

#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetFlags {
    /// Custom iroh relay URL
    #[arg(long, value_name = "URL")]
    pub relay: Option<String>,
    /// Custom pkarr relay URL or `none` (repeatable)
    #[arg(long = "pkarr-relay", value_name = "URL|none")]
    pub pkarr_relays: Vec<String>,
    /// Also use direct BitTorrent DHT for discovery
    #[arg(long = "direct-dht")]
    pub direct_dht: bool,
    /// Restrict transport to relay connections only
    #[arg(long = "relay-only")]
    pub relay_only: bool,
}

#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterFlags {
    /// Include paths matching glob (repeatable)
    #[arg(long = "include", value_name = "GLOB")]
    pub includes: Vec<String>,
    /// Exclude paths matching glob (repeatable)
    #[arg(long = "exclude", value_name = "GLOB")]
    pub excludes: Vec<String>,
    /// Disable built-in ignore list (alias: --include-ignored)
    #[arg(long = "no-default-ignore", alias = "include-ignored")]
    pub no_default_ignore: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxUses(pub Option<u32>);

fn build_net_config(
    flags: &NetFlags,
) -> Result<(DiscoveryConfig, Option<IrohNet>, Vec<Url>), String> {
    let mut discovery = DiscoveryConfig::default();
    if !flags.pkarr_relays.is_empty() {
        if flags.pkarr_relays.iter().any(|r| r == "none") {
            discovery.pkarr_relays = Some(Vec::new());
        } else {
            let mut parsed = Vec::with_capacity(flags.pkarr_relays.len());
            for raw in &flags.pkarr_relays {
                let u = parse_http_url("--pkarr-relay", raw)?;
                parsed.push(u.to_string());
            }
            discovery.pkarr_relays = Some(parsed);
        }
    }
    if flags.direct_dht {
        discovery.direct_dht = true;
        if discovery.mode == DiscoveryMode::N0 {
            discovery.mode = DiscoveryMode::Both;
        }
    }

    let mut iroh_net = IrohNet::from_env();
    let mut customized = false;
    let mut allowed_relays = Vec::new();
    if let Some(ref raw) = flags.relay {
        let u = parse_http_url("--relay", raw)?;
        if flags.relay_only {
            allowed_relays.push(u.clone());
        }
        iroh_net = iroh_net.with_relay(u);
        customized = true;
    } else if flags.relay_only {
        if let Some(ref env_relay) = iroh_net.relay {
            allowed_relays.push(env_relay.clone().into());
        }
    }
    if iroh_net.pkarr.is_none() {
        if let Some(first) = flags.pkarr_relays.iter().find(|r| r.as_str() != "none") {
            iroh_net = iroh_net.with_pkarr(parse_http_url("--pkarr-relay", first)?);
            customized = true;
        }
    }
    let iroh_net_opt = if customized || iroh_net.relay.is_some() || iroh_net.pkarr.is_some() {
        Some(iroh_net)
    } else {
        None
    };

    Ok((discovery, iroh_net_opt, allowed_relays))
}

fn absolutize_state_dir(state_dir: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(state_dir) {
        return canon;
    }
    if state_dir.is_absolute() {
        return state_dir.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(state_dir),
        Err(_) => state_dir.to_path_buf(),
    }
}

fn inherited_service_env() -> Vec<(String, String)> {
    SERVICE_INHERITED_ENV
        .iter()
        .filter_map(|&k| std::env::var(k).ok().filter(|v| !v.is_empty()).map(|v| (k.to_string(), v)))
        .collect()
}

fn push_filter_and_net_args(args: &mut Vec<String>, filter: &FilterFlags, net: &NetFlags) {
    for inc in &filter.includes {
        args.push("--include".to_string());
        args.push(inc.clone());
    }
    for exc in &filter.excludes {
        args.push("--exclude".to_string());
        args.push(exc.clone());
    }
    if filter.no_default_ignore {
        args.push("--no-default-ignore".to_string());
    }
    if let Some(ref r) = net.relay {
        args.push("--relay".to_string());
        args.push(r.clone());
    }
    for pr in &net.pkarr_relays {
        args.push("--pkarr-relay".to_string());
        args.push(pr.clone());
    }
    if net.direct_dht {
        args.push("--direct-dht".to_string());
    }
    if net.relay_only {
        args.push("--relay-only".to_string());
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse_uses(raw: &str) -> Result<MaxUses, String> {
    if raw.eq_ignore_ascii_case("unlimited") {
        return Ok(MaxUses(None));
    }
    match raw.parse::<u32>() {
        Ok(0) => Ok(MaxUses(None)),
        Ok(n) => Ok(MaxUses(Some(n))),
        Err(_) => Err(format!(
            "invalid --uses {raw:?} (expected non-negative integer; 0 = unlimited)"
        )),
    }
}

fn parse_share_mode(raw: &str) -> Result<ShareMode, String> {
    let mode = ShareMode::parse(raw).map_err(|e| e.to_string())?;
    mode.ensure_supported().map_err(|e| e.to_string())?;
    Ok(mode)
}

fn default_peer_name() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ── `riftpipe share` ─────────────────────────────────────────────────────────

#[derive(Args, Clone)]
pub struct ShareCliArgs {
    /// File or directory to share
    #[arg(value_name = "FILE|DIR")]
    pub target: Option<PathBuf>,
    /// Share mode (rw|ro|drop)
    #[arg(long, default_value = "rw", value_parser = parse_share_mode, value_name = "MODE")]
    pub mode: ShareMode,
    /// Invite lifetime, e.g. 30m, 72h, 7d (default: 72h)
    #[arg(long = "ttl", value_name = "DUR", value_parser = share_session::parse_duration_ms)]
    pub ttl_ms: Option<u64>,
    /// Max invite uses; 0 = unlimited (default: 1)
    #[arg(long = "uses", value_name = "N", value_parser = parse_uses)]
    pub max_uses: Option<MaxUses>,
    /// Approve joining peers automatically without safety-code confirmation
    #[arg(long)]
    pub auto_approve: bool,
    /// Output format on stdout (text|md|json)
    #[arg(long, default_value = "text", value_parser = OutputFormat::parse, value_name = "FORMAT")]
    pub format: OutputFormat,
    /// Override machine-local state directory
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Human-friendly share label
    #[arg(long, value_name = "LABEL")]
    pub name: Option<String>,
    /// Install and start a background OS service (launchd / systemd --user)
    #[arg(long)]
    pub service: bool,
    /// Resume existing share state without minting a fresh invite
    #[arg(long)]
    pub resume: bool,
    /// Server base URL for async offline sync / pickup
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,
    /// Server deposit/admin token (prefer RIFTPIPE_SERVER_TOKEN or config.toml)
    #[arg(long, value_name = "TOKEN")]
    pub server_token: Option<String>,
    /// Ignore RIFTPIPE_SERVER and config.toml default server
    #[arg(long)]
    pub no_server: bool,
    /// Upload E2EE pickup to --server and exit immediately
    #[arg(long)]
    pub offline: bool,
    #[command(flatten)]
    pub filter: FilterFlags,
    #[command(flatten)]
    pub net: NetFlags,
}

impl fmt::Debug for ShareCliArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareCliArgs")
            .field("target", &self.target)
            .field("mode", &self.mode)
            .field("ttl_ms", &self.ttl_ms)
            .field("max_uses", &self.max_uses)
            .field("auto_approve", &self.auto_approve)
            .field("format", &self.format)
            .field("state_dir", &self.state_dir)
            .field("name", &self.name)
            .field("service", &self.service)
            .field("resume", &self.resume)
            .field("server", &self.server)
            .field(
                "server_token",
                &self.server_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("no_server", &self.no_server)
            .field("offline", &self.offline)
            .field("filter", &self.filter)
            .field("net", &self.net)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct ShareArgs {
    target: Option<PathBuf>,
    mode: ShareMode,
    ttl_ms: u64,
    max_uses: Option<u32>,
    auto_approve: bool,
    format: OutputFormat,
    state_dir: Option<PathBuf>,
    name: Option<String>,
    service: bool,
    resume: bool,
    server: Option<String>,
    server_token: Option<String>,
    no_server: bool,
    offline: bool,
    filter: FilterFlags,
    net: NetFlags,
}

impl fmt::Debug for ShareArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareArgs")
            .field("target", &self.target)
            .field("mode", &self.mode)
            .field("ttl_ms", &self.ttl_ms)
            .field("max_uses", &self.max_uses)
            .field("auto_approve", &self.auto_approve)
            .field("format", &self.format)
            .field("state_dir", &self.state_dir)
            .field("name", &self.name)
            .field("service", &self.service)
            .field("resume", &self.resume)
            .field("server", &self.server)
            .field(
                "server_token",
                &self.server_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("no_server", &self.no_server)
            .field("offline", &self.offline)
            .field("filter", &self.filter)
            .field("net", &self.net)
            .finish()
    }
}

fn validate_share_args(cli: ShareCliArgs) -> Result<ShareArgs, String> {
    if cli.target.is_none() && !(cli.resume && cli.state_dir.is_some()) {
        return Err("<file|dir> is required".to_string());
    }
    if cli.no_server && cli.server.is_some() {
        return Err("cannot combine --server with --no-server".to_string());
    }
    if cli.offline {
        if cli.mode == ShareMode::Drop {
            return Err("--offline is not supported with --mode drop".to_string());
        }
        if cli.service {
            return Err("--offline cannot be combined with --service".to_string());
        }
        if cli.resume {
            return Err("--offline cannot be combined with --resume".to_string());
        }
    }

    Ok(ShareArgs {
        target: cli.target,
        mode: cli.mode,
        ttl_ms: cli.ttl_ms.unwrap_or(DEFAULT_INVITE_TTL_MS),
        max_uses: cli.max_uses.map(|m| m.0).unwrap_or(DEFAULT_INVITE_MAX_USES),
        auto_approve: cli.auto_approve,
        format: cli.format,
        state_dir: cli.state_dir,
        name: cli.name,
        service: cli.service,
        resume: cli.resume,
        server: cli.server,
        server_token: cli.server_token,
        no_server: cli.no_server,
        offline: cli.offline,
        filter: cli.filter,
        net: cli.net,
    })
}

fn match_pending_request(
    pending: &[riftpipe::security::invite::PendingInviteRequest],
    query: Option<&str>,
) -> Result<(DeviceId, String), String> {
    match query {
        None => match pending.len() {
            0 => Err("no pending requests".to_string()),
            1 => Ok((pending[0].device, pending[0].device_hex.clone())),
            n => Err(format!(
                "{n} pending requests; specify a device id prefix or safety code"
            )),
        },
        Some(q) => {
            let q_trim = q.trim();
            let q_lower = q_trim.to_ascii_lowercase();
            let matches: Vec<_> = pending
                .iter()
                .filter(|r| {
                    r.device_hex.starts_with(&q_lower)
                        || r.safety_code.eq_ignore_ascii_case(q_trim)
                })
                .collect();
            match matches.len() {
                1 => Ok((matches[0].device, matches[0].device_hex.clone())),
                0 => Err(format!("no pending request matching {q_trim:?}")),
                _ => Err(format!("ambiguous request {q_trim:?}")),
            }
        }
    }
}

pub async fn cmd_share(cli: ShareCliArgs) -> i32 {
    let parsed = match validate_share_args(cli) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 2;
        }
    };

    let user_cfg = match user_config::load_user_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 2;
        }
    };
    let allow_dev = user_config::resolve_allow_dev_urls_from_env(&user_cfg);
    let server_url = match user_config::resolve_server_url_from_env(
        parsed.server.as_deref(),
        parsed.no_server,
        &user_cfg,
        allow_dev,
    ) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 2;
        }
    };
    if parsed.server_token.is_some() {
        eprintln!(
            "[riftpipe] share: note: passing --server-token on the command line may expose it in process listings; prefer RIFTPIPE_SERVER_TOKEN or sealed server.token in config.toml"
        );
    }
    let server_token = match user_config::resolve_server_token_from_env(
        parsed.server_token.as_deref(),
        &user_cfg,
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 2;
        }
    };
    if parsed.offline {
        if server_url.is_none() {
            eprintln!(
                "[riftpipe] share: --offline requires a server URL (--server, RIFTPIPE_SERVER, or config.toml)"
            );
            return 2;
        }
        if parsed.mode == ShareMode::Drop {
            eprintln!("[riftpipe] share: --offline is not supported with --mode drop");
            return 2;
        }
        if parsed.service {
            eprintln!("[riftpipe] share: --offline cannot be combined with --service");
            return 2;
        }
        if parsed.resume {
            eprintln!("[riftpipe] share: --offline cannot be combined with --resume");
            return 2;
        }
    }

    let target = match &parsed.target {
        Some(p) => match share_session::resolve_host_target(p) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[riftpipe] share: {e}");
                return 1;
            }
        },
        None => {
            let sd = parsed
                .state_dir
                .as_ref()
                .expect("validated state_dir when resuming without target");
            match ShareMetadata::load(sd) {
                Ok(Some(m)) => match m.target_kind {
                    ShareTargetKind::Dir => ContentTarget::Dir(m.target_path),
                    ShareTargetKind::File => ContentTarget::File(m.target_path),
                },
                Ok(None) => {
                    eprintln!(
                        "[riftpipe] share: no share.toml found in {}",
                        sd.display()
                    );
                    return 1;
                }
                Err(e) => {
                    eprintln!("[riftpipe] share: load share.toml: {e}");
                    return 1;
                }
            }
        }
    };

    let (discovery, iroh_net, allowed_relays) = match build_net_config(&parsed.net) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 2;
        }
    };

    let path_filter = match share_session::build_path_filter(
        &parsed.filter.includes,
        &parsed.filter.excludes,
        parsed.filter.no_default_ignore,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 2;
        }
    };

    let mut opts = ShareHostOptions::new(target);
    opts.mode = parsed.mode;
    opts.ttl_ms = parsed.ttl_ms;
    opts.max_uses = parsed.max_uses;
    opts.auto_approve = parsed.auto_approve;
    opts.state_dir = parsed.state_dir.clone();
    opts.name = parsed.name.clone();
    opts.discovery = discovery;
    opts.iroh_net = iroh_net;
    opts.relay_only = parsed.net.relay_only;
    opts.allowed_relays = allowed_relays;
    opts.path_filter = path_filter;
    opts.create_initial_invite = !parsed.resume;
    opts.server_url = server_url.clone();
    opts.server_token = server_token;
    opts.allow_dev_urls = allow_dev;
    opts.offline = parsed.offline;

    if parsed.offline {
        let info = match ShareHostSession::deposit_offline(opts).await {
            Ok(info) => info,
            Err(e) => {
                eprintln!("[riftpipe] share: {e}");
                return 1;
            }
        };
        println!("{}", share_format::format_share_output(&info, parsed.format));
        let _ = std::io::stdout().flush();
        return 0;
    }

    if parsed.service {
        let (mut info, mut meta, state_dir) = match ShareHostSession::prepare_for_service(opts).await
        {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[riftpipe] share: {e}");
                return 1;
            }
        };
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[riftpipe] share: could not locate current executable: {e}");
                return 1;
            }
        };
        let state_dir = absolutize_state_dir(&state_dir);
        let mut svc_args = vec![
            "share".to_string(),
            info.target_path.to_string_lossy().into_owned(),
            "--resume".to_string(),
            "--state-dir".to_string(),
            state_dir.to_string_lossy().into_owned(),
            "--mode".to_string(),
            parsed.mode.as_str().to_string(),
        ];
        if let Some(ref name) = info.name {
            svc_args.push("--name".to_string());
            svc_args.push(name.clone());
        }
        if parsed.auto_approve {
            svc_args.push("--auto-approve".to_string());
        }
        if let Some(ref url) = server_url {
            svc_args.push("--server".to_string());
            svc_args.push(url.clone());
        } else if parsed.no_server {
            svc_args.push("--no-server".to_string());
        }
        push_filter_and_net_args(&mut svc_args, &parsed.filter, &parsed.net);

        let working_dir = match info.target_kind {
            ShareTargetKind::Dir => info.target_path.clone(),
            ShareTargetKind::File => info
                .target_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| state_dir.clone()),
        };
        let description = match &info.name {
            Some(n) if !n.is_empty() => format!("Riftpipe share {n} ({})", info.share_id),
            _ => format!("Riftpipe share {}", info.share_id),
        };
        let spec = ServiceSpec {
            share_id: info.share_id.clone(),
            description,
            executable: exe,
            args: svc_args,
            working_dir,
            log_dir: state_dir.clone(),
            env: inherited_service_env(),
        };
        let installed = match service::install_and_start_service(&spec) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[riftpipe] share: install background service failed: {e}");
                return 1;
            }
        };
        meta.service_installed = true;
        meta.service_label = Some(installed.label.clone());
        if let Err(e) = share_registry::register_share(&meta, &state_dir) {
            eprintln!("[riftpipe] share: warning: failed to update share metadata: {e}");
        }
        info.service_label = Some(installed.label.clone());

        if !parsed.resume {
            println!("{}", share_format::format_share_output(&info, parsed.format));
            let _ = std::io::stdout().flush();
        }
        eprintln!(
            "[riftpipe] background service installed: {} (unit: {}, log: {})",
            installed.label,
            installed.unit_path.display(),
            installed.log_path.display()
        );
        return 0;
    }

    let mut session = match ShareHostSession::start(opts).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[riftpipe] share: {e}");
            return 1;
        }
    };

    if !parsed.resume {
        println!(
            "{}",
            share_format::format_share_output(session.info(), parsed.format)
        );
        let _ = std::io::stdout().flush();
    }

    let label = session
        .info()
        .name
        .clone()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| session.info().share_id.clone());
    let by_name = session.info().name.clone();

    let mut progress_rx = session.progress_rx();
    let mut requests_rx = session.subscribe_requests();
    let mut seen_requests: HashSet<DeviceId> = HashSet::new();
    let mut last_progress_line = String::new();
    let mut progress_open = true;
    let mut requests_open = true;

    let interactive_tty = !parsed.auto_approve && std::io::stdin().is_terminal();
    let mut stdin_lines = interactive_tty.then(|| BufReader::new(tokio::io::stdin()).lines());

    let mut exit_code = 0;

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                eprintln!("[{label}] shutting down...");
                break;
            }
            res = session.wait_exit() => {
                match res {
                    Ok(()) => {
                        eprintln!("[{label}] stopped");
                    }
                    Err(e) => {
                        eprintln!("[{label}] session exited with error: {e}");
                        exit_code = 1;
                    }
                }
                break;
            }
            changed = progress_rx.changed(), if progress_open => {
                if changed.is_err() {
                    progress_open = false;
                    continue;
                }
                let snap = progress_rx.borrow().clone();
                let line = share_format::format_progress_line(&snap, &label);
                if line != last_progress_line {
                    eprintln!("{line}");
                    last_progress_line = line;
                }
            }
            changed = requests_rx.changed(), if requests_open => {
                if changed.is_err() {
                    requests_open = false;
                    continue;
                }
                let reqs = requests_rx.borrow().clone();
                let current_ids: HashSet<DeviceId> = reqs.iter().map(|r| r.device).collect();
                seen_requests.retain(|id| current_ids.contains(id));
                for req in reqs {
                    if seen_requests.insert(req.device) {
                        let peer_name = if req.name.is_empty() { "peer" } else { &req.name };
                        eprintln!(
                            "[{label}] join request from {peer_name:?} (device={}, safety_code={})",
                            req.device_hex, req.safety_code
                        );
                        if interactive_tty {
                            eprintln!(
                                "[{label}] verify safety code, then type `y` / `n` (or `approve <id|code>` / `deny <id|code>`)"
                            );
                        } else {
                            eprintln!(
                                "[{label}] approve with: riftpipe approve {} --state-dir {}",
                                req.device_hex,
                                session.info().state_dir.display()
                            );
                        }
                    }
                }
            }
            line_res = async {
                match stdin_lines.as_mut() {
                    Some(lines) => lines.next_line().await,
                    None => std::future::pending().await,
                }
            } => {
                match line_res {
                    Ok(Some(line)) => {
                        let mut parts = line.split_whitespace();
                        let verb = parts.next().map(|s| s.to_ascii_lowercase());
                        let arg = parts.next();
                        let pending = session.pending_requests();
                        match verb.as_deref() {
                            Some("y" | "yes" | "approve") => {
                                match match_pending_request(&pending, arg) {
                                    Ok((dev, hex)) => {
                                        match session.approve(dev, by_name.as_deref()).await {
                                            Ok(true) => eprintln!("[{label}] approved {hex}"),
                                            Ok(false) => eprintln!("[{label}] request {hex} is no longer pending"),
                                            Err(e) => eprintln!("[{label}] approve failed: {e}"),
                                        }
                                    }
                                    Err(e) => eprintln!("[{label}] {e}"),
                                }
                            }
                            Some("n" | "no" | "deny") => {
                                match match_pending_request(&pending, arg) {
                                    Ok((dev, hex)) => {
                                        match session.deny(dev, by_name.as_deref()).await {
                                            Ok(true) => eprintln!("[{label}] denied {hex}"),
                                            Ok(false) => eprintln!("[{label}] request {hex} is no longer pending"),
                                            Err(e) => eprintln!("[{label}] deny failed: {e}"),
                                        }
                                    }
                                    Err(e) => eprintln!("[{label}] {e}"),
                                }
                            }
                            Some("list") => {
                                if pending.is_empty() {
                                    eprintln!("[{label}] no pending requests");
                                } else {
                                    for req in pending {
                                        eprintln!(
                                            "[{label}] pending device={} safety_code={} name={:?}",
                                            req.device_hex, req.safety_code, req.name
                                        );
                                    }
                                }
                            }
                            None => {}
                            Some(_) => {
                                eprintln!("[{label}] commands: y | n | approve <id|code> | deny <id|code> | list");
                            }
                        }
                    }
                    Ok(None) | Err(_) => {
                        stdin_lines = None;
                    }
                }
            }
        }
    }

    session.shutdown().await;
    exit_code
}

// ── `riftpipe join` ──────────────────────────────────────────────────────────

#[derive(Args, Debug, Clone)]
pub struct JoinCliArgs {
    /// `<inv1...> [dest]` (or `[dest]` with `--resume`)
    #[arg(value_name = "ARG")]
    pub pos: Vec<String>,
    /// Sync until converged, then exit 0
    #[arg(long)]
    pub once: bool,
    /// Convergence timeout for --once (default: 120s)
    #[arg(long = "timeout", value_name = "DUR", value_parser = share_session::parse_duration_ms)]
    pub timeout_ms: Option<u64>,
    /// Treat [dest] as a single-file target
    #[arg(long = "file")]
    pub explicit_file: bool,
    /// Display name sent to host and stored as share label
    #[arg(long, value_name = "LABEL")]
    pub name: Option<String>,
    /// Override machine-local state directory
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Redeem invite interactively, then install & start a background OS service
    #[arg(long)]
    pub service: bool,
    /// Resume from persisted sealed ticket in <state-dir>/share.toml
    #[arg(long)]
    pub resume: bool,
    /// Override/fallback pickup server URL for bare inv1. links
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,
    #[command(flatten)]
    pub filter: FilterFlags,
    #[command(flatten)]
    pub net: NetFlags,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JoinArgs {
    invite_link: Option<String>,
    dest: Option<PathBuf>,
    once: bool,
    timeout_ms: u64,
    explicit_file: bool,
    name: Option<String>,
    state_dir: Option<PathBuf>,
    service: bool,
    resume: bool,
    server: Option<String>,
    filter: FilterFlags,
    net: NetFlags,
}

fn validate_join_args(cli: JoinCliArgs) -> Result<JoinArgs, String> {
    if cli.once && cli.service {
        return Err("--once and --service cannot be combined".to_string());
    }

    let (invite_link, dest) = if cli.resume {
        match cli.pos.as_slice() {
            [] => (None, None),
            [d] => {
                if d.starts_with("inv1.") {
                    return Err("--resume does not accept an inv1. invite link".to_string());
                }
                (None, Some(PathBuf::from(d)))
            }
            _ => return Err("unexpected extra positional argument with --resume".to_string()),
        }
    } else {
        match cli.pos.as_slice() {
            [] => {
                return Err(
                    "<inv1...> invite link is required (or pass --resume --state-dir <dir>)"
                        .to_string(),
                )
            }
            [link] => (Some(link.clone()), None),
            [link, d] => (Some(link.clone()), Some(PathBuf::from(d))),
            _ => {
                return Err(
                    "too many positional arguments (expected <inv1...> [dest])".to_string()
                )
            }
        }
    };

    if cli.resume && cli.state_dir.is_none() && dest.is_none() {
        return Err("--resume requires --state-dir <dir> or [dest]".to_string());
    }
    if cli.explicit_file && dest.is_none() && !cli.resume {
        return Err("--file requires an explicit [dest] file path".to_string());
    }

    Ok(JoinArgs {
        invite_link,
        dest,
        once: cli.once,
        timeout_ms: cli.timeout_ms.unwrap_or(DEFAULT_ONCE_TIMEOUT_MS),
        explicit_file: cli.explicit_file,
        name: cli.name,
        state_dir: cli.state_dir,
        service: cli.service,
        resume: cli.resume,
        server: cli.server,
        filter: cli.filter,
        net: cli.net,
    })
}

pub async fn cmd_join(cli: JoinCliArgs) -> i32 {
    let parsed = match validate_join_args(cli) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[riftpipe] join: {e}");
            return 2;
        }
    };

    let user_cfg = match user_config::load_user_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[riftpipe] join: {e}");
            return 2;
        }
    };
    let allow_dev = user_config::resolve_allow_dev_urls_from_env(&user_cfg);
    let server_url = match user_config::resolve_server_url_from_env(
        parsed.server.as_deref(),
        false,
        &user_cfg,
        allow_dev,
    ) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("[riftpipe] join: {e}");
            return 2;
        }
    };

    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[riftpipe] join: could not determine current directory: {e}");
            return 1;
        }
    };

    let target = if parsed.resume && parsed.dest.is_none() {
        let sd = parsed
            .state_dir
            .as_ref()
            .expect("validated state_dir when resuming without dest");
        match ShareMetadata::load(sd) {
            Ok(Some(m)) => match m.target_kind {
                ShareTargetKind::Dir => ContentTarget::Dir(m.target_path),
                ShareTargetKind::File => ContentTarget::File(m.target_path),
            },
            Ok(None) => {
                eprintln!("[riftpipe] join: no share.toml found in {}", sd.display());
                return 1;
            }
            Err(e) => {
                eprintln!("[riftpipe] join: load share.toml: {e}");
                return 1;
            }
        }
    } else {
        let default_dir = parsed
            .name
            .as_deref()
            .filter(|n| {
                !n.is_empty()
                    && !n.contains('/')
                    && !n.contains('\\')
                    && *n != "."
                    && *n != ".."
            })
            .unwrap_or("shared");
        match share_session::resolve_join_target(
            parsed.dest.as_deref(),
            parsed.explicit_file,
            default_dir,
            &cwd,
        ) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[riftpipe] join: {e}");
                return 2;
            }
        }
    };

    let (discovery, iroh_net, allowed_relays) = match build_net_config(&parsed.net) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("[riftpipe] join: {e}");
            return 2;
        }
    };

    let path_filter = match share_session::build_path_filter(
        &parsed.filter.includes,
        &parsed.filter.excludes,
        parsed.filter.no_default_ignore,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[riftpipe] join: {e}");
            return 2;
        }
    };

    let converge = ConvergeOpts {
        timeout: Some(Duration::from_millis(parsed.timeout_ms)),
        ..Default::default()
    };

    let mut opts = ShareJoinOptions::new(parsed.invite_link.clone(), target);
    opts.name = parsed.name.clone().or_else(default_peer_name);
    opts.state_dir = parsed.state_dir.clone();
    opts.discovery = discovery;
    opts.iroh_net = iroh_net;
    opts.relay_only = parsed.net.relay_only;
    opts.allowed_relays = allowed_relays;
    opts.path_filter = path_filter;
    opts.once = parsed.once;
    opts.converge = converge.clone();
    opts.server_url = server_url;
    opts.allow_dev_urls = allow_dev;

    let on_safety_code = |code: &str| {
        eprintln!("[riftpipe] safety code: {code} (verify with host if manual approval is enabled)");
    };

    if parsed.service {
        let (mut meta, state_dir) = if opts.invite_link.is_some() {
            let redeemed = tokio::select! {
                res = ShareJoinSession::redeem_invite(&opts, on_safety_code) => Some(res),
                _ = shutdown_signal() => None,
            };
            match redeemed {
                Some(Ok((_ticket, meta, state_dir))) => (meta, state_dir),
                Some(Err(e)) => {
                    eprintln!("[riftpipe] join: {e}");
                    return 1;
                }
                None => {
                    eprintln!("[riftpipe] join: cancelled");
                    return 130;
                }
            }
        } else {
            let Some(sd) = parsed.state_dir.clone() else {
                eprintln!("[riftpipe] join: --resume --service requires --state-dir <dir>");
                return 2;
            };
            match ShareMetadata::load(&sd) {
                Ok(Some(m)) => (m, sd),
                Ok(None) => {
                    eprintln!("[riftpipe] join: no share.toml found in {}", sd.display());
                    return 1;
                }
                Err(e) => {
                    eprintln!("[riftpipe] join: load share.toml: {e}");
                    return 1;
                }
            }
        };

        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[riftpipe] join: could not locate current executable: {e}");
                return 1;
            }
        };
        let state_dir = absolutize_state_dir(&state_dir);
        let mut svc_args = vec![
            "join".to_string(),
            "--resume".to_string(),
            "--state-dir".to_string(),
            state_dir.to_string_lossy().into_owned(),
            meta.target_path.to_string_lossy().into_owned(),
        ];
        if meta.target_kind == ShareTargetKind::File {
            svc_args.push("--file".to_string());
        }
        if let Some(ref name) = meta.name {
            svc_args.push("--name".to_string());
            svc_args.push(name.clone());
        }
        push_filter_and_net_args(&mut svc_args, &parsed.filter, &parsed.net);

        let working_dir = match meta.target_kind {
            ShareTargetKind::Dir => meta.target_path.clone(),
            ShareTargetKind::File => meta
                .target_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| state_dir.clone()),
        };
        let description = match &meta.name {
            Some(n) if !n.is_empty() => format!("Riftpipe join {n} ({})", meta.id),
            _ => format!("Riftpipe join {}", meta.id),
        };
        let spec = ServiceSpec {
            share_id: meta.id.clone(),
            description,
            executable: exe,
            args: svc_args,
            working_dir,
            log_dir: state_dir.clone(),
            env: inherited_service_env(),
        };
        let installed = match service::install_and_start_service(&spec) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[riftpipe] join: install background service failed: {e}");
                return 1;
            }
        };
        meta.service_installed = true;
        meta.service_label = Some(installed.label.clone());
        if let Err(e) = share_registry::register_share(&meta, &state_dir) {
            eprintln!("[riftpipe] join: warning: failed to update share metadata: {e}");
        }
        println!(
            "Joined share {} ({}) as background service {}",
            meta.id,
            meta.target_path.display(),
            installed.label
        );
        eprintln!(
            "[riftpipe] unit: {}, log: {}",
            installed.unit_path.display(),
            installed.log_path.display()
        );
        return 0;
    }

    let started = tokio::select! {
        res = ShareJoinSession::join_auto(opts, on_safety_code) => Some(res),
        _ = shutdown_signal() => None,
    };
    let mut session = match started {
        Some(Ok(ShareJoinOutcome::Live(s))) => s,
        Some(Ok(ShareJoinOutcome::OfflinePickedUp(summary))) => {
            let file_word = if summary.file_count == 1 {
                "file"
            } else {
                "files"
            };
            println!(
                "Picked up offline share ({} {file_word}, {}) into {}",
                summary.file_count,
                share_format::format_bytes_human(summary.total_bytes),
                summary.target_path.display()
            );
            return 0;
        }
        Some(Err(e)) => {
            eprintln!("[riftpipe] join: {e}");
            return 1;
        }
        None => {
            eprintln!("[riftpipe] join: cancelled");
            return 130;
        }
    };

    let label = session
        .meta()
        .name
        .clone()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| session.meta().id.clone());

    if parsed.once {
        let outcome = tokio::select! {
            res = session.wait_converged(&converge) => Some(res),
            _ = shutdown_signal() => None,
        };
        session.shutdown().await;
        return match outcome {
            Some(Ok(snap)) => {
                eprintln!("{}", share_format::format_progress_line(&snap, &label));
                0
            }
            Some(Err(e)) => {
                eprintln!("[riftpipe] join: {e}");
                1
            }
            None => {
                eprintln!("[riftpipe] join: cancelled");
                130
            }
        };
    }

    let mut progress_rx = session.progress_rx();
    let mut last_progress_line = String::new();
    let mut progress_open = true;
    let mut exit_code = 0;

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                eprintln!("[{label}] shutting down...");
                break;
            }
            res = session.wait_exit() => {
                match res {
                    Ok(()) => {
                        eprintln!("[{label}] stopped");
                    }
                    Err(e) => {
                        eprintln!("[{label}] session exited with error: {e}");
                        exit_code = 1;
                    }
                }
                break;
            }
            changed = progress_rx.changed(), if progress_open => {
                if changed.is_err() {
                    progress_open = false;
                    continue;
                }
                let snap = progress_rx.borrow().clone();
                let line = share_format::format_progress_line(&snap, &label);
                if line != last_progress_line {
                    eprintln!("{line}");
                    last_progress_line = line;
                }
            }
        }
    }

    session.shutdown().await;
    exit_code
}

// ── `riftpipe shares` ────────────────────────────────────────────────────────

#[derive(Args, Debug, Clone)]
pub struct SharesArgs {
    #[command(subcommand)]
    pub command: Option<SharesCommand>,
}

#[derive(Parser)]
#[command(name = "riftpipe shares", about = "Inspect or stop registered shares on this device")]
struct SharesHelpCli {
    #[command(subcommand)]
    _command: Option<SharesCommand>,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum SharesCommand {
    /// List registered shares on this device
    List {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show status for a registered share
    Status {
        /// Registered share id or label
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Override machine-local state directory
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop a running share (and remove its background service unless --keep-service)
    Stop {
        /// Registered share id or label
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Override machine-local state directory
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Shutdown timeout (default: 15s)
        #[arg(long = "timeout", value_name = "DUR", value_parser = share_session::parse_duration_ms)]
        timeout_ms: Option<u64>,
        /// Keep background OS service installed after stopping
        #[arg(long)]
        keep_service: bool,
    },
}

pub async fn cmd_shares(args: SharesArgs) -> i32 {
    let cwd = std::env::current_dir().ok();

    match args.command {
        None => {
            let _ = SharesHelpCli::command().print_help();
            println!();
            0
        }
        Some(SharesCommand::List { json }) => match share_control::list_shares() {
            Ok(views) => {
                println!("{}", share_format::format_shares_table(&views, json));
                0
            }
            Err(e) => {
                eprintln!("[riftpipe] shares list: {e}");
                1
            }
        },
        Some(SharesCommand::Status {
            id,
            state_dir,
            json,
        }) => match share_control::share_status(id.as_deref(), state_dir.as_deref(), cwd.as_deref())
        {
            Ok(view) => {
                println!("{}", share_format::format_share_status(&view, json));
                0
            }
            Err(e) => {
                eprintln!("[riftpipe] shares status: {e}");
                1
            }
        },
        Some(SharesCommand::Stop {
            id,
            state_dir,
            timeout_ms,
            keep_service,
        }) => {
            let timeout_ms = timeout_ms.unwrap_or(DEFAULT_CONTROL_TIMEOUT_MS);
            if let Ok((entry, Some(mut meta))) = share_registry::resolve_share(
                id.as_deref(),
                state_dir.as_deref(),
                cwd.as_deref(),
            ) {
                if meta.offline_pickup_id.is_some() {
                    let (allow_dev, server_token) = if meta.role == share_registry::ShareRole::Host {
                        let user_cfg = match user_config::load_user_config() {
                            Ok(c) => c,
                            Err(e) => {
                                eprintln!("[riftpipe] shares stop: {e}");
                                return 2;
                            }
                        };
                        let allow_dev = user_config::resolve_allow_dev_urls_from_env(&user_cfg);
                        let server_token =
                            match user_config::resolve_server_token_from_env(None, &user_cfg) {
                                Ok(t) => t,
                                Err(e) => {
                                    eprintln!("[riftpipe] shares stop: {e}");
                                    return 2;
                                }
                            };
                        (allow_dev, server_token)
                    } else {
                        (false, None)
                    };
                    match share_session::stop_offline_share(
                        &entry,
                        &mut meta,
                        server_token.as_deref().map(String::as_str),
                        allow_dev,
                    )
                    .await
                    {
                        Ok(Some(share_session::OfflineStopOutcome::RevokedOnServer {
                            pickup_id,
                        })) => {
                            println!("Revoked offline pickup {pickup_id}");
                            return 0;
                        }
                        Ok(Some(share_session::OfflineStopOutcome::RemovedLocalOnly {
                            pickup_id,
                            reason,
                        })) => {
                            println!(
                                "Removed local offline share record for pickup {pickup_id} ({reason})."
                            );
                            return 0;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!("[riftpipe] shares stop: {e}");
                            return 1;
                        }
                    }
                }
            }

            match share_control::stop_share(
                id.as_deref(),
                state_dir.as_deref(),
                cwd.as_deref(),
                Duration::from_millis(timeout_ms),
                keep_service,
            )
            .await
            {
                Ok(out) => {
                    if out.service_removed && out.was_running {
                        println!("Stopped share {} and removed background service.", out.share_id);
                    } else if out.service_removed {
                        println!("Removed background service for share {}.", out.share_id);
                    } else if out.was_running {
                        println!("Stopped share {}.", out.share_id);
                    } else {
                        println!("Share {} is not running.", out.share_id);
                    }
                    0
                }
                Err(e) => {
                    eprintln!("[riftpipe] shares stop: {e}");
                    1
                }
            }
        }
    }
}

// ── `riftpipe peers` ─────────────────────────────────────────────────────────

#[derive(Args, Debug, Clone)]
pub struct PeersArgs {
    #[command(subcommand)]
    pub command: Option<PeersCommand>,
}

#[derive(Parser)]
#[command(name = "riftpipe peers", about = "Inspect or revoke authorized peers on a share")]
struct PeersHelpCli {
    #[command(subcommand)]
    _command: Option<PeersCommand>,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum PeersCommand {
    /// List authorized peers on a share
    List {
        /// Registered share id or label
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Override machine-local state directory
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke an authorized peer on a share
    Revoke {
        /// Device id or hex prefix to revoke
        #[arg(value_name = "DEVICE_ID_OR_PREFIX")]
        device: String,
        /// Registered share id or label
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Override machine-local state directory
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Revocation timeout (default: 15s)
        #[arg(long = "timeout", value_name = "DUR", value_parser = share_session::parse_duration_ms)]
        timeout_ms: Option<u64>,
    },
}

pub async fn cmd_peers(args: PeersArgs) -> i32 {
    let cwd = std::env::current_dir().ok();

    match args.command {
        None => {
            let _ = PeersHelpCli::command().print_help();
            println!();
            0
        }
        Some(PeersCommand::List {
            id,
            state_dir,
            json,
        }) => match share_control::list_share_peers(id.as_deref(), state_dir.as_deref(), cwd.as_deref())
        {
            Ok(snap) => {
                println!("{}", share_format::format_peers_table(&snap, json));
                0
            }
            Err(e) => {
                eprintln!("[riftpipe] peers list: {e}");
                1
            }
        },
        Some(PeersCommand::Revoke {
            device,
            id,
            state_dir,
            timeout_ms,
        }) => {
            let timeout_ms = timeout_ms.unwrap_or(DEFAULT_CONTROL_TIMEOUT_MS);
            match share_control::revoke_share_peer(
                &device,
                id.as_deref(),
                state_dir.as_deref(),
                cwd.as_deref(),
                Duration::from_millis(timeout_ms),
            )
            .await
            {
                Ok(out) => {
                    let mode = if out.live { "live" } else { "offline" };
                    println!(
                        "Revoked peer {} on share {} ({mode}, epoch {} -> {}).",
                        out.device_id, out.share_id, out.old_epoch, out.new_epoch
                    );
                    0
                }
                Err(e) => {
                    eprintln!("[riftpipe] peers revoke: {e}");
                    1
                }
            }
        }
    }
}

// ── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    use clap::error::ErrorKind;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ShareAction {
        Help,
        Run(Box<ShareArgs>),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum JoinAction {
        Help,
        Run(Box<JoinArgs>),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SharesAction {
        Help,
        List {
            json: bool,
        },
        Status {
            id: Option<String>,
            state_dir: Option<PathBuf>,
            json: bool,
        },
        Stop {
            id: Option<String>,
            state_dir: Option<PathBuf>,
            timeout_ms: u64,
            keep_service: bool,
        },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum PeersAction {
        Help,
        List {
            id: Option<String>,
            state_dir: Option<PathBuf>,
            json: bool,
        },
        Revoke {
            device: String,
            id: Option<String>,
            state_dir: Option<PathBuf>,
            timeout_ms: u64,
        },
    }

    #[derive(Parser)]
    struct TestShareCli {
        #[command(flatten)]
        args: ShareCliArgs,
    }

    #[derive(Parser)]
    struct TestJoinCli {
        #[command(flatten)]
        args: JoinCliArgs,
    }

    #[derive(Parser)]
    struct TestSharesCli {
        #[command(flatten)]
        args: SharesArgs,
    }

    #[derive(Parser)]
    struct TestPeersCli {
        #[command(flatten)]
        args: PeersArgs,
    }

    fn parse_share_args(args: &[String]) -> Result<ShareAction, String> {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push("share".to_string());
        argv.extend_from_slice(args);
        match TestShareCli::try_parse_from(argv) {
            Ok(cli) => validate_share_args(cli.args).map(|a| ShareAction::Run(Box::new(a))),
            Err(e) if e.kind() == ErrorKind::DisplayHelp => Ok(ShareAction::Help),
            Err(e) => Err(e.to_string()),
        }
    }

    fn parse_join_args(args: &[String]) -> Result<JoinAction, String> {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push("join".to_string());
        argv.extend_from_slice(args);
        match TestJoinCli::try_parse_from(argv) {
            Ok(cli) => validate_join_args(cli.args).map(|a| JoinAction::Run(Box::new(a))),
            Err(e) if e.kind() == ErrorKind::DisplayHelp => Ok(JoinAction::Help),
            Err(e) => Err(e.to_string()),
        }
    }

    fn parse_shares_args(args: &[String]) -> Result<SharesAction, String> {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push("shares".to_string());
        argv.extend_from_slice(args);
        match TestSharesCli::try_parse_from(argv) {
            Ok(cli) => Ok(match cli.args.command {
                None => SharesAction::Help,
                Some(SharesCommand::List { json }) => SharesAction::List { json },
                Some(SharesCommand::Status {
                    id,
                    state_dir,
                    json,
                }) => SharesAction::Status {
                    id,
                    state_dir,
                    json,
                },
                Some(SharesCommand::Stop {
                    id,
                    state_dir,
                    timeout_ms,
                    keep_service,
                }) => SharesAction::Stop {
                    id,
                    state_dir,
                    timeout_ms: timeout_ms.unwrap_or(DEFAULT_CONTROL_TIMEOUT_MS),
                    keep_service,
                },
            }),
            Err(e) if e.kind() == ErrorKind::DisplayHelp => Ok(SharesAction::Help),
            Err(e) => Err(e.to_string()),
        }
    }

    fn parse_peers_args(args: &[String]) -> Result<PeersAction, String> {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push("peers".to_string());
        argv.extend_from_slice(args);
        match TestPeersCli::try_parse_from(argv) {
            Ok(cli) => Ok(match cli.args.command {
                None => PeersAction::Help,
                Some(PeersCommand::List {
                    id,
                    state_dir,
                    json,
                }) => PeersAction::List {
                    id,
                    state_dir,
                    json,
                },
                Some(PeersCommand::Revoke {
                    device,
                    id,
                    state_dir,
                    timeout_ms,
                }) => PeersAction::Revoke {
                    device,
                    id,
                    state_dir,
                    timeout_ms: timeout_ms.unwrap_or(DEFAULT_CONTROL_TIMEOUT_MS),
                },
            }),
            Err(e) if e.kind() == ErrorKind::DisplayHelp => Ok(PeersAction::Help),
            Err(e) => Err(e.to_string()),
        }
    }

    #[test]
    fn parse_share_defaults_and_flags() {
        let act = parse_share_args(&sv(&["./notes"])).unwrap();
        let ShareAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert_eq!(a.target, Some(PathBuf::from("./notes")));
        assert_eq!(a.mode, ShareMode::Rw);
        assert_eq!(a.ttl_ms, DEFAULT_INVITE_TTL_MS);
        assert_eq!(a.max_uses, Some(1));
        assert!(!a.auto_approve);
        assert_eq!(a.format, OutputFormat::Text);
        assert!(!a.service);
        assert!(!a.resume);

        let act = parse_share_args(&sv(&[
            "./report.txt",
            "--mode",
            "rw",
            "--ttl",
            "30m",
            "--uses",
            "0",
            "--auto-approve",
            "--format",
            "json",
            "--name",
            "q4",
            "--state-dir",
            "/tmp/sd",
            "--include",
            "*.md",
            "--exclude",
            "*.tmp",
            "--include-ignored",
            "--relay",
            "http://127.0.0.1:3340",
            "--pkarr-relay",
            "http://127.0.0.1:4440",
            "--direct-dht",
            "--relay-only",
            "--service",
        ]))
        .unwrap();
        let ShareAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert_eq!(a.ttl_ms, 30 * 60 * 1000);
        assert_eq!(a.max_uses, None);
        assert!(a.auto_approve);
        assert_eq!(a.format, OutputFormat::Json);
        assert_eq!(a.name.as_deref(), Some("q4"));
        assert_eq!(a.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(a.filter.includes, vec!["*.md"]);
        assert_eq!(a.filter.excludes, vec!["*.tmp"]);
        assert!(a.filter.no_default_ignore);
        assert!(a.net.direct_dht);
        assert!(a.net.relay_only);
        assert!(a.service);
    }

    #[test]
    fn parse_share_accepts_ro_drop_and_rejects_invalid_flags() {
        let act_ro = parse_share_args(&sv(&["./dir", "--mode", "ro"])).unwrap();
        assert!(matches!(act_ro, ShareAction::Run(a) if a.mode == ShareMode::Ro));

        let act_drop = parse_share_args(&sv(&["./dir", "--mode", "drop"])).unwrap();
        assert!(matches!(act_drop, ShareAction::Run(a) if a.mode == ShareMode::Drop));

        let err_offline_drop =
            parse_share_args(&sv(&["./dir", "--mode", "drop", "--offline"])).unwrap_err();
        assert!(err_offline_drop.contains("--offline"), "{err_offline_drop}");

        assert!(parse_share_args(&sv(&["./dir", "--mode", "bogus"])).is_err());
        assert!(parse_share_args(&sv(&["./dir", "--format", "yaml"])).is_err());
        assert!(parse_share_args(&sv(&["./dir", "--uses", "-1"])).is_err());
        assert!(parse_share_args(&sv(&["./dir", "--unknown"])).is_err());
        assert!(parse_share_args(&sv(&[])).is_err());

        // --resume with --state-dir is allowed without positional target
        let res = parse_share_args(&sv(&["--resume", "--state-dir", "/tmp/sd"])).unwrap();
        assert!(matches!(res, ShareAction::Run(a) if a.resume && a.target.is_none()));
        assert_eq!(parse_share_args(&sv(&["--help"])).unwrap(), ShareAction::Help);
    }

    #[test]
    fn parse_join_flags_and_validation() {
        let act = parse_join_args(&sv(&[
            "inv1.abc.def.123",
            "out.txt",
            "--once",
            "--timeout",
            "45s",
            "--file",
            "--name",
            "laptop",
        ]))
        .unwrap();
        let JoinAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert_eq!(a.invite_link.as_deref(), Some("inv1.abc.def.123"));
        assert_eq!(a.dest, Some(PathBuf::from("out.txt")));
        assert!(a.once);
        assert_eq!(a.timeout_ms, 45_000);
        assert!(a.explicit_file);
        assert_eq!(a.name.as_deref(), Some("laptop"));

        // --resume mode
        let act = parse_join_args(&sv(&["--resume", "--state-dir", "/tmp/join-sd"])).unwrap();
        let JoinAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert!(a.resume);
        assert!(a.invite_link.is_none());
        assert_eq!(a.state_dir, Some(PathBuf::from("/tmp/join-sd")));

        // Validation errors
        assert!(parse_join_args(&sv(&[])).is_err());
        assert!(parse_join_args(&sv(&["inv1.abc", "--once", "--service"])).is_err());
        assert!(parse_join_args(&sv(&["inv1.abc", "--file"])).is_err());
        assert!(parse_join_args(&sv(&["--resume"])).is_err());
        assert!(parse_join_args(&sv(&["--resume", "inv1.abc", "--state-dir", "/tmp/x"])).is_err());
        assert!(parse_join_args(&sv(&["inv1.abc", "--unknown"])).is_err());
        assert_eq!(parse_join_args(&sv(&["-h"])).unwrap(), JoinAction::Help);
    }

    #[test]
    fn parse_shares_and_peers_subcommands() {
        assert_eq!(
            parse_shares_args(&sv(&["list", "--json"])).unwrap(),
            SharesAction::List { json: true }
        );
        assert_eq!(
            parse_shares_args(&sv(&["status", "notes", "--json"])).unwrap(),
            SharesAction::Status {
                id: Some("notes".into()),
                state_dir: None,
                json: true,
            }
        );
        assert_eq!(
            parse_shares_args(&sv(&["stop", "--state-dir", "/tmp/s", "--timeout", "5s", "--keep-service"])).unwrap(),
            SharesAction::Stop {
                id: None,
                state_dir: Some(PathBuf::from("/tmp/s")),
                timeout_ms: 5_000,
                keep_service: true,
            }
        );
        assert_eq!(parse_shares_args(&sv(&["--help"])).unwrap(), SharesAction::Help);
        assert!(parse_shares_args(&sv(&["bogus"])).is_err());

        assert_eq!(
            parse_peers_args(&sv(&["list", "notes", "--json"])).unwrap(),
            PeersAction::List {
                id: Some("notes".into()),
                state_dir: None,
                json: true,
            }
        );
        assert_eq!(
            parse_peers_args(&sv(&["revoke", "abcd1234", "notes", "--timeout", "10s"])).unwrap(),
            PeersAction::Revoke {
                device: "abcd1234".into(),
                id: Some("notes".into()),
                state_dir: None,
                timeout_ms: 10_000,
            }
        );
        assert!(parse_peers_args(&sv(&["revoke"])).is_err());
        assert_eq!(parse_peers_args(&sv(&["help"])).unwrap(), PeersAction::Help);
        assert!(parse_peers_args(&sv(&["unknown"])).is_err());
    }

    #[test]
    fn build_net_config_populates_allowed_relays_only_when_relay_only() {
        let relay = "https://relay.example.com".to_string();
        let flags_normal = NetFlags {
            relay: Some(relay.clone()),
            relay_only: false,
            ..Default::default()
        };
        let (_disc, iroh_net, allowed) = build_net_config(&flags_normal).unwrap();
        assert!(allowed.is_empty(), "allowed_relays must be empty without --relay-only");
        assert!(iroh_net.and_then(|n| n.relay).is_some());

        let flags_relay_only = NetFlags {
            relay: Some(relay.clone()),
            relay_only: true,
            ..Default::default()
        };
        let (_disc, _iroh_net, allowed) = build_net_config(&flags_relay_only).unwrap();
        assert_eq!(allowed, vec![Url::parse(&relay).unwrap()]);
    }

    #[test]
    fn absolutize_state_dir_turns_relative_paths_absolute() {
        let rel = Path::new("relative-state-dir-nonexistent");
        let abs = absolutize_state_dir(rel);
        assert!(abs.is_absolute(), "expected absolute path, got {}", abs.display());
        assert!(abs.ends_with(rel));
    }

    #[test]
    fn parse_share_server_and_offline_flags() {
        let act = parse_share_args(&sv(&[
            "./doc.pdf",
            "--server",
            "https://sync.example.com",
            "--server-token",
            "super-secret-token-value",
            "--offline",
        ]))
        .unwrap();
        let ShareAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert_eq!(a.server.as_deref(), Some("https://sync.example.com"));
        assert_eq!(a.server_token.as_deref(), Some("super-secret-token-value"));
        assert!(!a.no_server);
        assert!(a.offline);

        // Debug output must never leak server_token.
        let dbg = format!("{a:?}");
        assert!(
            !dbg.contains("super-secret-token-value"),
            "ShareArgs Debug leaked server_token: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"), "expected redacted marker: {dbg}");

        let act = parse_share_args(&sv(&["./doc.pdf", "--no-server"])).unwrap();
        let ShareAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert!(a.no_server);
        assert!(a.server.is_none());

        // Conflicts & fail-closed combinations
        assert!(parse_share_args(&sv(&[
            "./doc.pdf",
            "--server",
            "https://sync.example.com",
            "--no-server"
        ]))
        .is_err());
        assert!(parse_share_args(&sv(&["./doc.pdf", "--offline", "--service"])).is_err());
        assert!(parse_share_args(&sv(&[
            "--offline",
            "--resume",
            "--state-dir",
            "/tmp/sd"
        ]))
        .is_err());
        assert!(parse_share_args(&sv(&["./doc.pdf", "--offline", "--mode", "drop"])).is_err());
    }

    #[test]
    fn parse_join_server_flag() {
        let act = parse_join_args(&sv(&[
            "inv1.abc.def.123",
            "out-dir",
            "--server",
            "https://sync.example.com",
        ]))
        .unwrap();
        let JoinAction::Run(a) = act else {
            panic!("expected Run");
        };
        assert_eq!(a.server.as_deref(), Some("https://sync.example.com"));
        assert!(parse_join_args(&sv(&["inv1.abc", "--server"])).is_err());
    }
    #[test]
    fn service_inherited_env_excludes_server_token() {
        assert!(
            !SERVICE_INHERITED_ENV.contains(&"RIFTPIPE_SERVER_TOKEN"),
            "SERVICE_INHERITED_ENV must never copy plaintext RIFTPIPE_SERVER_TOKEN into service files"
        );
        assert!(SERVICE_INHERITED_ENV.contains(&"RIFTPIPE_SERVER"));
        assert!(SERVICE_INHERITED_ENV.contains(&"RIFTPIPE_ALLOW_DEV_SERVER_URLS"));
    }
}
