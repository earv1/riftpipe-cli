//! Thin CLI subcommand for `riftpipe invite <create|list|revoke|serve|join>`.
//!
//! Strictly uses public `riftpipe` and `riftpipe_core` APIs.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clap::{Args, CommandFactory, Parser, Subcommand};
use riftpipe::net::rendezvous::DiscoveryConfig;
use riftpipe::net::transport::IrohNet;
use riftpipe::security::invite::{
    create_invite_with_opts, hex_encode, list_live_invites, load_auth_session, now_ms, parse_hex,
    revoke_invite_on_disk, CreateInviteOpts, InviteHost, InviteHostConfig, InviteJoinConfig,
    InviteJoiner,
};
use riftpipe::sync::mesh::{load_or_create_device, read_host, HostFile};
use riftpipe::sync::share_control;
use riftpipe::sync::share_format::{self, OutputFormat};
use riftpipe::sync::share_registry;
use riftpipe::sync::share_session::{
    self, DEFAULT_INVITE_MAX_USES, DEFAULT_INVITE_TTL_MS,
};
use riftpipe_core::security::identity::{DeviceId, DeviceKey};
use riftpipe_core::security::invite::{ApprovalPolicy, InviteId, InviteOutcome, INVITE_TTL_MS};
use tokio::io::{AsyncBufReadExt, BufReader};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxUses(pub Option<u32>);

#[derive(Args, Debug, Clone)]
pub struct InviteArgs {
    #[command(subcommand)]
    pub command: Option<InviteCommand>,
}

#[derive(Parser)]
#[command(name = "riftpipe invite", about = "Manage expiring invite links (inv1.…)")]
struct InviteHelpCli {
    #[command(subcommand)]
    _command: Option<InviteCommand>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum InviteCommand {
    /// Add a new invite to a registered share
    Add(InviteAddArgs),
    /// Create a low-level invite directly on a board directory
    Create(InviteCreateArgs),
    /// List active invites for a share or board directory
    List(InviteListArgs),
    /// Revoke an active invite
    Revoke(InviteRevokeArgs),
    /// Serve invite approval requests for a board directory
    Serve(InviteServeArgs),
    /// Join a board via an inv1. invite link
    Join(InviteJoinArgs),
}

#[derive(Args, Debug, Clone)]
pub struct InviteCreateArgs {
    /// Board directory
    #[arg(value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Invite lifetime (e.g. 30s, 15m, 2h, 7d, or plain seconds; default: 24h)
    #[arg(long = "ttl", value_name = "DUR", value_parser = parse_ttl_ms)]
    pub ttl_ms: Option<u64>,
    /// Maximum invite uses (positive integer or `unlimited`)
    #[arg(long = "max-uses", value_name = "N|unlimited", value_parser = parse_positive_uses)]
    pub max_uses: Option<MaxUses>,
    /// Approve joining peers automatically
    #[arg(long)]
    pub auto_approve: bool,
    /// Optional target name hint
    #[arg(long, value_name = "NAME")]
    pub target: Option<String>,
    /// Optional invite title
    #[arg(long, value_name = "TEXT", default_value = "")]
    pub title: String,
    /// Creator display name
    #[arg(long = "by", value_name = "NAME", default_value = "")]
    pub by_name: String,
}

#[derive(Args, Debug, Clone)]
pub struct InviteAddArgs {
    /// Registered share id or label
    #[arg(value_name = "ID")]
    pub id: Option<String>,
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Invite lifetime (e.g. 30m, 72h, 7d; default: 72h)
    #[arg(long = "ttl", value_name = "DUR", value_parser = share_session::parse_duration_ms)]
    pub ttl_ms: Option<u64>,
    /// Max invite uses; 0 or `unlimited` = unlimited (default: 1)
    #[arg(long = "uses", alias = "max-uses", value_name = "N", value_parser = parse_uses_or_unlimited)]
    pub max_uses: Option<MaxUses>,
    /// Approve joining peers automatically
    #[arg(long)]
    pub auto_approve: bool,
    /// Output format on stdout (text|md|json)
    #[arg(long, default_value = "text", value_parser = OutputFormat::parse, value_name = "FORMAT")]
    pub format: OutputFormat,
}

#[derive(Args, Debug, Clone)]
pub struct InviteListArgs {
    /// Registered share id or board directory
    #[arg(value_name = "ID|DIR")]
    pub query: Option<String>,
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Output JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct InviteRevokeArgs {
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// `<invite-id> [<share-id>]` (or legacy `<dir> <invite-id>`)
    #[arg(value_name = "ARG")]
    pub pos: Vec<String>,
}

#[derive(Args, Debug, Clone)]
pub struct InviteServeArgs {
    /// Board directory
    #[arg(value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Approver display name
    #[arg(long = "by", value_name = "NAME", default_value = "")]
    pub by_name: String,
    /// Automatically approve this device hex id (repeatable)
    #[arg(long = "approve", value_name = "DEVICE_HEX")]
    pub approve: Vec<String>,
    /// Automatically deny this device hex id (repeatable)
    #[arg(long = "deny", value_name = "DEVICE_HEX")]
    pub deny: Vec<String>,
    /// Custom iroh relay URL
    #[arg(long, value_name = "URL")]
    pub relay: Option<String>,
    /// Custom pkarr relay URL or `none` (repeatable)
    #[arg(long = "pkarr-relay", value_name = "URL|none")]
    pub pkarr_relays: Vec<String>,
}

#[derive(Args, Clone)]
pub struct InviteJoinArgs {
    /// Expiring invite link (inv1.…)
    #[arg(value_name = "INV1_LINK")]
    pub link: String,
    /// Device identity directory
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Display name presented to the host
    #[arg(long, value_name = "TEXT", default_value = "")]
    pub name: String,
    /// Custom iroh relay URL
    #[arg(long, value_name = "URL")]
    pub relay: Option<String>,
    /// Custom pkarr relay URL or `none` (repeatable)
    #[arg(long = "pkarr-relay", value_name = "URL|none")]
    pub pkarr_relays: Vec<String>,
}

impl std::fmt::Debug for InviteJoinArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteJoinArgs")
            .field("link", &"[REDACTED]")
            .field("dir", &self.dir)
            .field("name", &self.name)
            .field("relay", &self.relay)
            .field("pkarr_relays", &self.pkarr_relays)
            .finish()
    }
}

fn parse_positive_uses(raw: &str) -> Result<MaxUses, String> {
    if raw.eq_ignore_ascii_case("unlimited") {
        return Ok(MaxUses(None));
    }
    match raw.parse::<u32>() {
        Ok(n) if n > 0 => Ok(MaxUses(Some(n))),
        _ => Err(format!(
            "invalid --max-uses {raw:?} (expected positive integer or `unlimited`)"
        )),
    }
}

fn parse_uses_or_unlimited(raw: &str) -> Result<MaxUses, String> {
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

pub async fn run(args: InviteArgs) -> i32 {
    match args.command {
        Some(InviteCommand::Create(a)) => cmd_create(a),
        Some(InviteCommand::Add(a)) => cmd_add(a),
        Some(InviteCommand::List(a)) => cmd_list(a),
        Some(InviteCommand::Revoke(a)) => cmd_revoke(a),
        Some(InviteCommand::Serve(a)) => cmd_serve(a).await,
        Some(InviteCommand::Join(a)) => cmd_join(a).await,
        None => {
            let _ = InviteHelpCli::command().print_help();
            println!();
            0
        }
    }
}

/// Parse a human duration (`30s`, `15m`, `2h`, `7d`) or plain seconds into milliseconds.
fn parse_ttl_ms(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty --ttl".into());
    }
    let (num_str, mult_ms): (&str, u64) = if let Some(v) = s.strip_suffix("ms") {
        (v, 1)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1_000)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60_000)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600_000)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400_000)
    } else {
        (s, 1_000)
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid --ttl {s:?}: expected e.g. 30s, 15m, 2h, 7d"))?;
    n.checked_mul(mult_ms)
        .filter(|&ms| ms > 0)
        .ok_or_else(|| format!("invalid --ttl {s:?}: must be > 0"))
}

fn load_board_host(dir: &Path) -> Result<HostFile, String> {
    match read_host(dir) {
        Ok(Some(host)) => Ok(host),
        Ok(None) => Err(format!(
            "no board host identity in {} (.riftpipe-host[.v2] missing; run `riftpipe connect --accept {}` first)",
            dir.display(),
            dir.display()
        )),
        Err(e) => Err(format!("could not read host identity in {}: {e}", dir.display())),
    }
}

fn parse_http_url(flag: &str, raw: &str) -> Result<Url, String> {
    let u = Url::parse(raw).map_err(|e| format!("invalid {flag} URL {raw:?}: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("{flag} URL must be http:// or https://, got {raw:?}"));
    }
    Ok(u)
}

fn build_net_config(
    relay: Option<&str>,
    pkarr_relays: &[String],
) -> Result<(DiscoveryConfig, Option<IrohNet>), String> {
    let mut discovery = DiscoveryConfig::default();
    if !pkarr_relays.is_empty() {
        if pkarr_relays.iter().any(|r| r == "none") {
            discovery.pkarr_relays = Some(Vec::new());
        } else {
            let mut parsed = Vec::with_capacity(pkarr_relays.len());
            for raw in pkarr_relays {
                let u = parse_http_url("--pkarr-relay", raw)?;
                parsed.push(u.to_string());
            }
            discovery.pkarr_relays = Some(parsed);
        }
    }

    let mut iroh_net = IrohNet::from_env();
    let mut customized = false;
    if let Some(raw) = relay {
        iroh_net = iroh_net.with_relay(parse_http_url("--relay", raw)?);
        customized = true;
    }
    if iroh_net.pkarr.is_none() {
        if let Some(first) = pkarr_relays.iter().find(|r| r.as_str() != "none") {
            iroh_net = iroh_net.with_pkarr(parse_http_url("--pkarr-relay", first)?);
            customized = true;
        }
    }
    let iroh_net_opt = if customized || iroh_net.relay.is_some() || iroh_net.pkarr.is_some() {
        Some(iroh_net)
    } else {
        None
    };
    Ok((discovery, iroh_net_opt))
}

fn cmd_create(args: InviteCreateArgs) -> i32 {
    let ttl_ms = args.ttl_ms.unwrap_or(INVITE_TTL_MS);
    let max_uses = args.max_uses.and_then(|m| m.0);
    let approval = if args.auto_approve {
        ApprovalPolicy::Auto
    } else {
        ApprovalPolicy::Manual
    };
    let target = args.target;
    let title = args.title;
    let by_name = args.by_name;

    let Some(dir) = args.state_dir.or(args.dir) else {
        eprintln!("[riftpipe] invite create: <dir> or --state-dir is required");
        return 2;
    };

    let host = match load_board_host(&dir) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[riftpipe] invite create: {e}");
            return 1;
        }
    };
    let key = match load_or_create_device(&dir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[riftpipe] invite create: could not load device key: {e}");
            return 1;
        }
    };
    let auth = match load_auth_session(&dir, &host.board, &key) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[riftpipe] invite create: {e}");
            return 1;
        }
    };

    let opts = CreateInviteOpts {
        ttl_ms,
        target: target.as_deref(),
        title: (!title.is_empty()).then_some(title.as_str()),
        by_name: (!by_name.is_empty()).then_some(by_name.as_str()),
        max_uses,
        approval,
        grant_role: riftpipe_core::security::identity::Role::Member,
        drop_prefix: None,
    };

    match create_invite_with_opts(&dir, &host.board, &auth, &key, opts, now_ms()) {
        Ok((link, _rec)) => {
            println!("{}", link.encode());
            0
        }
        Err(e) => {
            eprintln!("[riftpipe] invite create: {e}");
            1
        }
    }
}

fn cmd_add(args: InviteAddArgs) -> i32 {
    let id = args.id;
    let state_dir = args.state_dir;
    let ttl_ms = args.ttl_ms.unwrap_or(DEFAULT_INVITE_TTL_MS);
    let max_uses = args.max_uses.map(|m| m.0).unwrap_or(DEFAULT_INVITE_MAX_USES);
    let auto_approve = args.auto_approve;
    let format = args.format;

    let cwd = std::env::current_dir().ok();
    match share_control::add_share_invite(
        id.as_deref(),
        state_dir.as_deref(),
        cwd.as_deref(),
        ttl_ms,
        max_uses,
        auto_approve,
    ) {
        Ok(inv) => {
            println!(
                "{}",
                share_format::format_invite_output(
                    &inv.share_id,
                    &inv.invite_link,
                    &inv.invite_id,
                    inv.expires_at_ms,
                    inv.ttl_ms,
                    inv.max_uses,
                    inv.auto_approve,
                    format,
                )
            );
            0
        }
        Err(e) => {
            eprintln!("[riftpipe] invite add: {e}");
            1
        }
    }
}

fn cmd_list(args: InviteListArgs) -> i32 {
    let query = args.query;
    let state_dir = args.state_dir;
    let json = args.json;

    let dir = if let Some(sd) = state_dir {
        sd
    } else if let Some(ref q) = query {
        let p = PathBuf::from(q);
        if p.is_dir() && read_host(&p).ok().flatten().is_some() {
            p
        } else {
            let cwd = std::env::current_dir().ok();
            match share_registry::resolve_share(Some(q), None, cwd.as_deref()) {
                Ok((entry, _)) => entry.state_dir,
                Err(e) => {
                    eprintln!("[riftpipe] invite list: {e}");
                    return 1;
                }
            }
        }
    } else {
        let cwd = std::env::current_dir().ok();
        match share_registry::resolve_share(None, None, cwd.as_deref()) {
            Ok((entry, _)) => entry.state_dir,
            Err(e) => {
                eprintln!("[riftpipe] invite list: {e}");
                return 1;
            }
        }
    };

    let host = match load_board_host(&dir) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[riftpipe] invite list: {e}");
            return 1;
        }
    };
    let key = match load_or_create_device(&dir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[riftpipe] invite list: could not load device key: {e}");
            return 1;
        }
    };
    let auth = match load_auth_session(&dir, &host.board, &key) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[riftpipe] invite list: {e}");
            return 1;
        }
    };
    let now = now_ms();
    let invites = list_live_invites(&dir, &host.board, &auth, &key, now);

    if json {
        match serde_json::to_string_pretty(&invites) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("[riftpipe] invite list: serialize error: {e}");
                return 1;
            }
        }
        return 0;
    }

    if invites.is_empty() {
        println!("no active invites");
        return 0;
    }

    for inv in invites {
        let rem_s = inv.expires_ms.saturating_sub(now) / 1000;
        let target = inv.target.as_deref().unwrap_or("-");
        let by = if inv.by_name.is_empty() {
            &inv.by[..12.min(inv.by.len())]
        } else {
            inv.by_name.as_str()
        };
        let title = if inv.title.is_empty() { "-" } else { inv.title.as_str() };
        let max_label = inv
            .max_uses
            .map(|m| m.to_string())
            .unwrap_or_else(|| "unlimited".to_string());
        let approval_label = if inv.auto_approve { "auto" } else { "manual" };
        println!(
            "{}  expires={}s  uses={}/{}  approval={}  by={}  target={}  title={}",
            inv.id, rem_s, inv.uses, max_label, approval_label, by, target, title
        );
    }
    0
}

fn cmd_revoke(args: InviteRevokeArgs) -> i32 {
    let state_dir = args.state_dir;
    let pos: Vec<&str> = args.pos.iter().map(String::as_str).collect();

    let cwd = std::env::current_dir().ok();

    // Share-registry-aware resolution for `invite revoke <invite-id> [id] [--state-dir <path>]`
    // while preserving 100% backwards compatibility with legacy `invite revoke <dir> <invite-id>`.
    let legacy_pair: Option<(PathBuf, &str)> = match (&state_dir, pos.as_slice()) {
        (Some(sd), [id]) => {
            if share_registry::ShareMetadata::load(sd).ok().flatten().is_some() {
                None
            } else {
                Some((sd.clone(), *id))
            }
        }
        (Some(sd), [_dir, id]) => Some((sd.clone(), *id)),
        (None, [dir_s, id])
            if Path::new(dir_s).is_dir() && read_host(Path::new(dir_s)).ok().flatten().is_some() =>
        {
            Some((PathBuf::from(dir_s), *id))
        }
        _ => None,
    };

    if legacy_pair.is_none() {
        let (invite_q, share_q): (&str, Option<&str>) = match (&state_dir, pos.as_slice()) {
            (Some(_), [inv_id]) => (*inv_id, None),
            (None, [inv_id]) => (*inv_id, None),
            (None, [a, b]) => {
                // Support both `<invite-id> <share-id>` and `<share-id> <32-hex-invite-id>`.
                if parse_hex::<16>(b).is_some() && parse_hex::<16>(a).is_none() {
                    (*b, Some(*a))
                } else {
                    (*a, Some(*b))
                }
            }
            _ => {
                eprintln!("[riftpipe] invite revoke: expected <invite-id> [<id>] [--state-dir <path>] (or [<dir>] <invite-id>)");
                return 2;
            }
        };
        return match share_control::revoke_share_invite(
            invite_q,
            share_q,
            state_dir.as_deref(),
            cwd.as_deref(),
        ) {
            Ok(true) => {
                println!("revoked {invite_q}");
                0
            }
            Ok(false) => {
                eprintln!("[riftpipe] invite revoke: invite {invite_q} not found or not revocable");
                1
            }
            Err(e) => {
                eprintln!("[riftpipe] invite revoke: {e}");
                1
            }
        };
    }

    let (dir_buf, id_s) = legacy_pair.expect("checked is_some");

    let dir = dir_buf.as_path();
    let Some(invite_id): Option<InviteId> = parse_hex::<16>(id_s) else {
        eprintln!("[riftpipe] invite revoke: invalid invite-id {id_s:?} (expected 32 hex chars)");
        return 2;
    };

    let host = match load_board_host(dir) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[riftpipe] invite revoke: {e}");
            return 1;
        }
    };
    let key = match load_or_create_device(dir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[riftpipe] invite revoke: could not load device key: {e}");
            return 1;
        }
    };
    let auth = match load_auth_session(dir, &host.board, &key) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[riftpipe] invite revoke: {e}");
            return 1;
        }
    };
    match revoke_invite_on_disk(dir, &host.board, &auth, &key, &invite_id, now_ms()) {
        Ok(true) => {
            println!("revoked {}", hex_encode(&invite_id));
            0
        }
        Ok(false) => {
            eprintln!("[riftpipe] invite revoke: invite {} not found or not revocable", hex_encode(&invite_id));
            1
        }
        Err(e) => {
            eprintln!("[riftpipe] invite revoke: {e}");
            1
        }
    }
}

async fn cmd_serve(args: InviteServeArgs) -> i32 {
    let mut auto_approve: HashSet<DeviceId> = HashSet::new();
    for v in &args.approve {
        let Some(id) = parse_hex::<32>(v) else {
            eprintln!("[riftpipe] invite serve: invalid --approve device hex {v:?}");
            return 2;
        };
        auto_approve.insert(id);
    }
    let mut auto_deny: HashSet<DeviceId> = HashSet::new();
    for v in &args.deny {
        let Some(id) = parse_hex::<32>(v) else {
            eprintln!("[riftpipe] invite serve: invalid --deny device hex {v:?}");
            return 2;
        };
        auto_deny.insert(id);
    }
    let by_name = args.by_name;
    let relay = args.relay;
    let pkarr_relays = args.pkarr_relays;

    let Some(dir) = args.state_dir.or(args.dir) else {
        eprintln!("[riftpipe] invite serve: <dir> or --state-dir is required");
        return 2;
    };

    let host_file = match load_board_host(&dir) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[riftpipe] invite serve: {e}");
            return 1;
        }
    };
    let (discovery, iroh_net) = match build_net_config(relay.as_deref(), &pkarr_relays) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("[riftpipe] invite serve: {e}");
            return 2;
        }
    };

    let cfg = InviteHostConfig {
        dir: dir.clone(),
        board: host_file.board,
        exts: Vec::new(),
        discovery,
        iroh_net,
        endpoint_key: Some(host_file.secret_key()),
        device_key: None,
        by_name: by_name.clone(),
        grant_notify: None,
    };

    let host = match InviteHost::start(cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[riftpipe] invite serve: {e}");
            return 1;
        }
    };
    eprintln!(
        "[invite] serving invites for {} (Ctrl-C to stop; type `approve <device-hex>` or `deny <device-hex>`)",
        dir.display()
    );

    let mut req_rx = host.subscribe_requests();
    let mut seen: HashSet<DeviceId> = HashSet::new();
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdin_open = true;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[invite] shutting down");
                break;
            }
            changed = req_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let pending = req_rx.borrow().clone();
                for req in pending {
                    if !seen.insert(req.device) {
                        continue;
                    }
                    println!(
                        "request device={} safety_code={} name={:?}",
                        req.device_hex, req.safety_code, req.name
                    );
                    if auto_approve.contains(&req.device) {
                        match host.approve(req.device, None).await {
                            Ok(true) => println!("approved {}", req.device_hex),
                            Ok(false) => eprintln!("[invite] {} no longer pending", req.device_hex),
                            Err(e) => eprintln!("[invite] approve {} failed: {e}", req.device_hex),
                        }
                    } else if auto_deny.contains(&req.device) {
                        match host.deny(req.device, None).await {
                            Ok(true) => println!("denied {}", req.device_hex),
                            Ok(false) => eprintln!("[invite] {} no longer pending", req.device_hex),
                            Err(e) => eprintln!("[invite] deny {} failed: {e}", req.device_hex),
                        }
                    }
                }
            }
            line = stdin_lines.next_line(), if stdin_open => {
                match line {
                    Ok(Some(line)) => {
                        let mut parts = line.split_whitespace();
                        match (parts.next(), parts.next()) {
                            (Some("approve"), Some(hex)) => {
                                if let Some(dev) = parse_hex::<32>(hex) {
                                    match host.approve(dev, None).await {
                                        Ok(true) => println!("approved {hex}"),
                                        Ok(false) => eprintln!("[invite] {hex} is not pending"),
                                        Err(e) => eprintln!("[invite] approve failed: {e}"),
                                    }
                                } else {
                                    eprintln!("[invite] invalid device hex: {hex}");
                                }
                            }
                            (Some("deny"), Some(hex)) => {
                                if let Some(dev) = parse_hex::<32>(hex) {
                                    match host.deny(dev, None).await {
                                        Ok(true) => println!("denied {hex}"),
                                        Ok(false) => eprintln!("[invite] {hex} is not pending"),
                                        Err(e) => eprintln!("[invite] deny failed: {e}"),
                                    }
                                } else {
                                    eprintln!("[invite] invalid device hex: {hex}");
                                }
                            }
                            (Some("list"), _) => {
                                let pending = host.pending_requests();
                                if pending.is_empty() {
                                    println!("no pending requests");
                                } else {
                                    for req in pending {
                                        println!(
                                            "pending device={} safety_code={} name={:?}",
                                            req.device_hex, req.safety_code, req.name
                                        );
                                    }
                                }
                            }
                            (None, _) => {}
                            _ => eprintln!("[invite] commands: approve <device-hex> | deny <device-hex> | list"),
                        }
                    }
                    Ok(None) | Err(_) => {
                        // Non-interactive stdin closed; keep serving until Ctrl-C.
                        stdin_open = false;
                    }
                }
            }
        }
    }

    host.shutdown().await;
    0
}

async fn cmd_join(args: InviteJoinArgs) -> i32 {
    let link = args.link;
    let dir = args.dir;
    let name = args.name;
    let relay = args.relay;
    let pkarr_relays = args.pkarr_relays;

    let device_key = match &dir {
        Some(d) => {
            let _ = std::fs::create_dir_all(d);
            match load_or_create_device(d) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("[riftpipe] invite join: could not load device key: {e}");
                    return 1;
                }
            }
        }
        None => DeviceKey::generate(),
    };

    let (discovery, iroh_net) = match build_net_config(relay.as_deref(), &pkarr_relays) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("[riftpipe] invite join: {e}");
            return 2;
        }
    };

    let device_hex = hex_encode(&device_key.id());
    let joiner = match InviteJoiner::start(InviteJoinConfig {
        link,
        name,
        device_key,
        discovery,
        iroh_net,
    })
    .await
    {
        Ok(j) => j,
        Err(e) => {
            eprintln!("[riftpipe] invite join: {e}");
            return 2;
        }
    };

    eprintln!("device_id:   {device_hex}");
    eprintln!("safety_code: {}", joiner.safety_code());

    let outcome = tokio::select! {
        out = joiner.wait() => Some(out),
        _ = tokio::signal::ctrl_c() => None,
    };

    match outcome {
        Some(InviteOutcome::Approved { link, by_name }) => {
            if !by_name.is_empty() {
                eprintln!("[invite] approved by {by_name}");
            }
            println!("{link}");
            0
        }
        Some(InviteOutcome::Denied { by_name }) => {
            if by_name.is_empty() {
                eprintln!("[invite] denied");
            } else {
                eprintln!("[invite] denied by {by_name}");
            }
            1
        }
        Some(InviteOutcome::Expired) => {
            eprintln!("[invite] expired");
            1
        }
        Some(InviteOutcome::Revoked) => {
            eprintln!("[invite] revoked");
            1
        }
        None => {
            eprintln!("[invite] cancelled");
            130
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Parser, Debug)]
    struct TestInviteCli {
        #[command(flatten)]
        args: InviteArgs,
    }

    fn parse(argv: &[&str]) -> Result<InviteArgs, clap::Error> {
        let mut full = vec!["invite"];
        full.extend_from_slice(argv);
        TestInviteCli::try_parse_from(full).map(|c| c.args)
    }

    #[test]
    fn parse_ttl_and_uses_helpers() {
        assert_eq!(parse_ttl_ms("500ms").unwrap(), 500);
        assert_eq!(parse_ttl_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_ttl_ms("15m").unwrap(), 900_000);
        assert_eq!(parse_ttl_ms("2h").unwrap(), 7_200_000);
        assert_eq!(parse_ttl_ms("7d").unwrap(), 7 * 86_400_000);
        assert_eq!(parse_ttl_ms("45").unwrap(), 45_000);
        assert!(parse_ttl_ms("").is_err());
        assert!(parse_ttl_ms("0s").is_err());
        assert!(parse_ttl_ms("bogus").is_err());

        assert_eq!(parse_positive_uses("1").unwrap(), MaxUses(Some(1)));
        assert_eq!(parse_positive_uses("5").unwrap(), MaxUses(Some(5)));
        assert_eq!(parse_positive_uses("unlimited").unwrap(), MaxUses(None));
        assert_eq!(parse_positive_uses("UNLIMITED").unwrap(), MaxUses(None));
        assert!(parse_positive_uses("0").is_err());
        assert!(parse_positive_uses("-1").is_err());
        assert!(parse_positive_uses("abc").is_err());

        assert_eq!(parse_uses_or_unlimited("0").unwrap(), MaxUses(None));
        assert_eq!(parse_uses_or_unlimited("unlimited").unwrap(), MaxUses(None));
        assert_eq!(parse_uses_or_unlimited("3").unwrap(), MaxUses(Some(3)));
        assert!(parse_uses_or_unlimited("-1").is_err());
        assert!(parse_uses_or_unlimited("abc").is_err());
    }

    #[test]
    fn parse_invite_create_add_list_revoke_serve_join() {
        // create
        let args = parse(&[
            "create",
            "/tmp/board",
            "--state-dir",
            "/tmp/sd",
            "--ttl",
            "2h",
            "--max-uses",
            "unlimited",
            "--auto-approve",
            "--target",
            "alice",
            "--title",
            "Sprint",
            "--by",
            "owner",
        ])
        .unwrap();
        let Some(InviteCommand::Create(c)) = args.command else {
            panic!("expected Create");
        };
        assert_eq!(c.dir, Some(PathBuf::from("/tmp/board")));
        assert_eq!(c.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(c.ttl_ms, Some(7_200_000));
        assert_eq!(c.max_uses, Some(MaxUses(None)));
        assert!(c.auto_approve);
        assert_eq!(c.target.as_deref(), Some("alice"));
        assert_eq!(c.title, "Sprint");
        assert_eq!(c.by_name, "owner");

        // add (with --max-uses alias)
        let args = parse(&[
            "add",
            "notes",
            "--state-dir",
            "/tmp/sd",
            "--ttl",
            "30m",
            "--max-uses",
            "0",
            "--auto-approve",
            "--format",
            "json",
        ])
        .unwrap();
        let Some(InviteCommand::Add(a)) = args.command else {
            panic!("expected Add");
        };
        assert_eq!(a.id.as_deref(), Some("notes"));
        assert_eq!(a.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(a.ttl_ms, Some(1_800_000));
        assert_eq!(a.max_uses, Some(MaxUses(None)));
        assert!(a.auto_approve);
        assert_eq!(a.format, OutputFormat::Json);

        // list
        let args = parse(&["list", "notes", "--state-dir", "/tmp/sd", "--json"]).unwrap();
        let Some(InviteCommand::List(l)) = args.command else {
            panic!("expected List");
        };
        assert_eq!(l.query.as_deref(), Some("notes"));
        assert_eq!(l.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert!(l.json);

        // revoke (modern and legacy `<dir> <invite-id>`)
        let args = parse(&["revoke", "inv-123", "notes", "--state-dir", "/tmp/sd"]).unwrap();
        let Some(InviteCommand::Revoke(r)) = args.command else {
            panic!("expected Revoke");
        };
        assert_eq!(r.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(r.pos, vec!["inv-123", "notes"]);

        let legacy = parse(&["revoke", "/tmp/board", "inv-legacy-99"]).unwrap();
        let Some(InviteCommand::Revoke(r_legacy)) = legacy.command else {
            panic!("expected Revoke");
        };
        assert!(r_legacy.state_dir.is_none());
        assert_eq!(r_legacy.pos, vec!["/tmp/board", "inv-legacy-99"]);

        // serve
        let args = parse(&[
            "serve",
            "/tmp/board",
            "--state-dir",
            "/tmp/sd",
            "--by",
            "host",
            "--approve",
            "aa",
            "--approve",
            "bb",
            "--deny",
            "cc",
            "--relay",
            "https://relay.example",
            "--pkarr-relay",
            "https://pkarr.example",
        ])
        .unwrap();
        let Some(InviteCommand::Serve(s)) = args.command else {
            panic!("expected Serve");
        };
        assert_eq!(s.dir, Some(PathBuf::from("/tmp/board")));
        assert_eq!(s.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(s.by_name, "host");
        assert_eq!(s.approve, vec!["aa", "bb"]);
        assert_eq!(s.deny, vec!["cc"]);
        assert_eq!(s.relay.as_deref(), Some("https://relay.example"));
        assert_eq!(s.pkarr_relays, vec!["https://pkarr.example"]);

        // join + Debug redaction of secret invite link
        let secret_link = "inv1.super-secret-invite-payload";
        let args = parse(&[
            "join",
            secret_link,
            "--dir",
            "/tmp/dev",
            "--name",
            "laptop",
            "--relay",
            "https://relay.example",
            "--pkarr-relay",
            "none",
        ])
        .unwrap();
        let dbg = format!("{args:?}");
        assert!(
            !dbg.contains(secret_link),
            "InviteArgs Debug leaked invite link: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"), "expected redacted marker: {dbg}");
        let Some(InviteCommand::Join(j)) = args.command else {
            panic!("expected Join");
        };
        assert_eq!(j.link, secret_link);
        assert_eq!(j.dir, Some(PathBuf::from("/tmp/dev")));
        assert_eq!(j.name, "laptop");
        assert_eq!(j.relay.as_deref(), Some("https://relay.example"));
        assert_eq!(j.pkarr_relays, vec!["none"]);
    }
}
