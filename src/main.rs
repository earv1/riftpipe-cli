//! riftpipe CLI. `text` runs an offline demo of the CRDT core. `pipe share` and `pipe join`
//! do a real one-shot CRDT exchange over iroh; `connect` syncs a folder with a
//! browser peer over WebRTC; `serve` static-hosts a folder with live change
//! events; `signal` and `webrtc-echo` back the browser stack.

mod invite;
mod share;


use std::sync::Arc;
use std::path::PathBuf;
use clap::{Args, CommandFactory, Parser, Subcommand};

use riftpipe::file_types::text::EgWalkerText;
use riftpipe::net::negotiate::negotiate_link;
use riftpipe::security::secure::{authenticate, Ticket};
use riftpipe::net::transport::{accept_link, bind_accept, bind_connect, connect_link, local_addr};
use riftpipe::net::{anyerr, Counters};
use riftpipe::sync::folder::run_folder_reconnecting;
use riftpipe::sync::manifest::Manifest;
use riftpipe::sync::mirror::TextPeer;
use riftpipe::sync::pipe::{run_pipe_reconnecting, Role};
use riftpipe::sync::workspace::Workspace;

#[derive(Parser, Debug)]
#[command(
    name = "riftpipe",
    version,
    about = "Collaborative peer-to-peer sync pipe",
    subcommand_required = false
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Eg-walker text convergence demo (offline)
    Text,
    /// Share a file or folder via an expiring invite link (inv1.…)
    Share(share::ShareCliArgs),
    /// Join a shared file or folder from an invite link (continuous or --once)
    Join(share::JoinCliArgs),
    /// Inspect or stop registered shares on this device
    Shares(share::SharesArgs),
    /// Inspect or revoke authorized peers on a share
    Peers(share::PeersArgs),
    /// Manage expiring invite links (inv1.…)
    Invite(invite::InviteArgs),
    /// Print (creating if absent) the device id for `<dir>/.device`
    #[command(name = "device-id")]
    DeviceId {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: String,
    },
    /// Queue a device revoke for the running restricted admin peer
    Revoke(AdminDeviceArgs),
    /// Queue a device grant for the running restricted admin peer
    Grant(AdminDeviceArgs),
    /// Queue a resync for the running peer on `<dir>`
    Resync {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: PathBuf,
    },
    /// Delegate claim authority to another device id
    #[command(name = "delegate-claim")]
    DelegateClaim {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// Target device id (64 hex chars)
        #[arg(value_name = "DEVICE_ID")]
        device_id: String,
        /// Force delegation
        #[arg(long)]
        force: bool,
    },
    /// Claim admin ownership of a board directory
    Claim {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// Force claim
        #[arg(long)]
        force: bool,
    },
    /// List pending join requests on a running restricted peer
    Requests(AuthViewArgs),
    /// List authorized members on a running restricted peer
    Members(AuthViewArgs),
    /// Inspect or set the general-access mode (`restricted|viewer|editor`)
    Access(AccessArgs),
    /// Approve a pending join request by device id or safety code
    Approve(ApproveArgs),
    /// Low-level one-shot CRDT pipe (`pipe share` / `pipe join`)
    Pipe(PipeArgs),
    /// Host a gossip-mesh swarm for a file or folder
    Host(HostArgs),
    /// Tree-sync a folder with a peer (dial a ticket/link or `--accept` to host)
    Connect(ConnectArgs),
    /// Static-host a directory with SSE change events at `/events`
    Serve {
        /// Directory to serve
        #[arg(value_name = "DIR")]
        dir: String,
        /// Port to bind on 127.0.0.1
        #[arg(long, default_value_t = 8080, value_name = "PORT")]
        port: u16,
    },
    /// Run a WebRTC signaling server
    Signal {
        /// Port to listen on
        #[arg(long, default_value_t = 9000, value_name = "PORT")]
        port: u16,
    },
    /// Run a local in-memory pkarr relay for testing or self-hosting
    #[command(name = "pkarr-relay")]
    PkarrRelay {
        /// Port to listen on (0 = ephemeral)
        #[arg(long, default_value_t = 0, value_name = "PORT")]
        port: u16,
        /// Bind address
        #[arg(long, default_value = "127.0.0.1", value_name = "ADDR")]
        bind: String,
    },
    /// Cross-stack WebRTC signaling bridge probe
    #[command(name = "webrtc-echo")]
    WebrtcEcho {
        /// Room name
        #[arg(value_name = "ROOM", default_value = "")]
        room: String,
        /// Signaling server WebSocket URL
        #[arg(long, default_value = "ws://127.0.0.1:9000", value_name = "WS_URL")]
        signal: String,
        /// Message to send
        #[arg(long, default_value = "hello-from-native", value_name = "TEXT")]
        send: String,
    },
    /// Query rows of a table (`<dir>/<table>/<id>/row.toml`) as JSON lines
    Query(QueryArgs),
    /// Run or manage the on-demand (or --always-on) encrypted board server
    Server(ServerArgs),
}

#[derive(Args, Debug)]
struct AdminDeviceArgs {
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    state_dir: Option<PathBuf>,
    /// `[<dir>] <device-id>`
    #[arg(value_name = "ARG")]
    pos: Vec<String>,
}

#[derive(Args, Debug)]
struct AuthViewArgs {
    /// Board directory
    #[arg(value_name = "DIR")]
    dir: Option<PathBuf>,
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    state_dir: Option<PathBuf>,
    /// Output JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct AccessArgs {
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    state_dir: Option<PathBuf>,
    /// `[<dir>] [restricted|viewer|editor]`
    #[arg(value_name = "ARG")]
    pos: Vec<String>,
}

#[derive(Args, Debug)]
struct ApproveArgs {
    /// Override machine-local state directory
    #[arg(long, value_name = "PATH")]
    state_dir: Option<PathBuf>,
    /// `[<dir>] <device-id|safety-code>`
    #[arg(value_name = "ARG")]
    pos: Vec<String>,
}

#[derive(Args, Debug)]
struct PipeCommonArgs {
    /// Use framed pipe mode instead of file-mirror mode
    #[arg(long)]
    pipe: bool,
    /// Use RAM-backed workspace
    #[arg(long)]
    memory: bool,
    /// Write a one-line status to `<path>` for tmux to display
    #[arg(long, value_name = "PATH")]
    metrics: Option<String>,
    /// Path to riftpipe.toml manifest
    #[arg(long, value_name = "PATH")]
    manifest: Option<String>,
    /// Path to in-memory process file
    #[arg(long, value_name = "PATH")]
    process: Option<String>,
}

#[derive(Args, Debug)]
struct PipeArgs {
    #[command(subcommand)]
    command: PipeCommand,
}

#[derive(Subcommand)]
enum PipeCommand {
    /// Serve a file or directory over a one-shot iroh pipe
    Share {
        /// File or directory to share
        #[arg(value_name = "FILE|DIR")]
        file: String,
        #[command(flatten)]
        common: PipeCommonArgs,
        /// Also print the secret-bearing ticket to stderr
        #[arg(long)]
        print_ticket: bool,
    },
    /// Join a one-shot iroh pipe with a ticket
    Join {
        /// Ticket from `pipe share`
        #[arg(value_name = "TICKET")]
        ticket: String,
        /// File or directory to sync
        #[arg(value_name = "FILE|DIR")]
        file: String,
        #[command(flatten)]
        common: PipeCommonArgs,
    },
}

impl std::fmt::Debug for PipeCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipeCommand::Share {
                file,
                common,
                print_ticket,
            } => f
                .debug_struct("Share")
                .field("file", file)
                .field("common", common)
                .field("print_ticket", print_ticket)
                .finish(),
            PipeCommand::Join {
                ticket: _,
                file,
                common,
            } => f
                .debug_struct("Join")
                .field("ticket", &"[REDACTED]")
                .field("file", file)
                .field("common", common)
                .finish(),
        }
    }
}

#[derive(Args, Debug, Clone, Default)]
struct MeshCommonArgs {
    /// Write a one-line status to `<path>` for tmux to display
    #[arg(long, value_name = "PATH")]
    metrics: Option<String>,
    /// Path to riftpipe.toml manifest
    #[arg(long, value_name = "PATH")]
    manifest: Option<String>,
    /// Path to in-memory process file
    #[arg(long, value_name = "PATH")]
    process: Option<String>,
    /// Signaling server WebSocket URL (for WebRTC connection-ids)
    #[arg(long, value_name = "WS_URL")]
    signal: Option<String>,
    /// Device-linking auth: sign writes and reject unauthorized ones
    #[arg(long)]
    restricted: bool,
    /// Founder only: hex device ids to authorize (as Members) at startup (repeatable)
    #[arg(long, value_name = "DEVICE_ID")]
    grant: Vec<String>,
    /// Display name on the broadcast join request (for `--restricted` joiners)
    #[arg(long, value_name = "TEXT")]
    name: Option<String>,
    /// Forget `<dir>/.riftpipe-host` and mint a new board identity + link
    #[arg(long)]
    new_board: bool,
    /// General-access mode to set at startup (`restricted|viewer|editor`)
    #[arg(long, value_name = "MODE")]
    access: Option<String>,
    /// Peer discovery mode (`n0|dht|both`)
    #[arg(long, value_name = "MODE")]
    discovery: Option<String>,
    /// Custom pkarr relay URL or `none` (repeatable)
    #[arg(long = "pkarr-relay", value_name = "URL|none")]
    pkarr_relays: Vec<String>,
    /// Also put/get the board record on the BitTorrent DHT directly
    #[arg(long)]
    direct_dht: bool,
    /// Also print the secret-bearing ticket to stderr
    #[arg(long)]
    print_ticket: bool,
    /// Separate machine-local state directory from synced content
    #[arg(long, value_name = "PATH")]
    state_dir: Option<String>,
    /// Explicitly treat the target path as a single file
    #[arg(long)]
    file: bool,
    /// Repeatable glob patterns to include even if ignored
    #[arg(long, value_name = "GLOB")]
    include: Vec<String>,
    /// Repeatable glob patterns to exclude from sync
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Disable built-in default ignore rules (alias: `--include-ignored`)
    #[arg(long = "no-default-ignore", alias = "include-ignored")]
    no_default_ignore: bool,
    /// Sync until verified convergence, then exit 0
    #[arg(long)]
    once: bool,
}

#[derive(Args, Debug)]
struct HostArgs {
    /// File or directory to host
    #[arg(value_name = "FILE|DIR")]
    path: String,
    #[command(flatten)]
    common: MeshCommonArgs,
}

#[derive(Args)]
struct ConnectArgs {
    /// `<ticket|browser-link|connection-id> <dir>` (or `<dir>` with `--accept`)
    #[arg(value_name = "ARG")]
    pos: Vec<String>,
    /// Host a gossip-mesh swarm for `<dir>`
    #[arg(long)]
    accept: bool,
    #[command(flatten)]
    common: MeshCommonArgs,
}

impl std::fmt::Debug for ConnectArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_pos: Vec<&str> = self
            .pos
            .iter()
            .enumerate()
            .map(|(idx, val)| {
                if !self.accept && idx == 0 {
                    "[REDACTED]"
                } else {
                    val.as_str()
                }
            })
            .collect();
        f.debug_struct("ConnectArgs")
            .field("pos", &redacted_pos)
            .field("accept", &self.accept)
            .field("common", &self.common)
            .finish()
    }
}

fn parse_where_clause(raw: &str) -> Result<(String, String), String> {
    raw.split_once('=')
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("invalid --where {raw:?}: expected field=value"))
}

#[derive(Args, Debug)]
struct QueryArgs {
    /// Board directory
    #[arg(value_name = "DIR")]
    dir: PathBuf,
    /// Table directory name inside `<DIR>`
    #[arg(value_name = "TABLE")]
    table: String,
    /// Filter rows by `field=value` (repeatable)
    #[arg(long = "where", value_name = "FIELD=VALUE", value_parser = parse_where_clause)]
    filters: Vec<(String, String)>,
    /// Sort by field name
    #[arg(long, value_name = "FIELD")]
    sort: Option<String>,
    /// Sort descending
    #[arg(long)]
    desc: bool,
    /// Limit number of returned rows
    #[arg(long, value_name = "N")]
    limit: Option<usize>,
}

#[derive(Args, Debug)]
#[command(
    after_help = "Required environment (server daemon):\n  ADMIN_TOKEN          Admin bearer token (>= 32 bytes)\n  SERVER_STORAGE_KEY   64-hex (32-byte) key for encrypted storage\n  DATA_DIR or S3_*     Local directory or S3-compatible object storage"
)]
struct ServerArgs {
    /// Keep relay-only sessions open for all enrolled boards and flush dirty state after quiet intervals and on shutdown
    #[arg(long)]
    always_on: bool,
    #[command(subcommand)]
    command: Option<ServerCommand>,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Enroll a board directory with a remote server
    Add {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// Server wake URL
        #[arg(long, value_name = "WAKE_URL")]
        url: String,
        /// Admin bearer token
        #[arg(long, value_name = "ADMIN_TOKEN")]
        token: String,
    },
    /// Remove a board directory from a remote server
    Remove {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// Optional admin bearer token
        #[arg(long, value_name = "ADMIN_TOKEN")]
        token: Option<String>,
    },
    /// Check remote server status for a board directory
    Status {
        /// Board directory
        #[arg(value_name = "DIR")]
        dir: PathBuf,
    },
}

impl std::fmt::Debug for ServerCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerCommand::Add { dir, url, token: _ } => f
                .debug_struct("Add")
                .field("dir", dir)
                .field("url", url)
                .field("token", &"[REDACTED]")
                .finish(),
            ServerCommand::Remove { dir, token } => f
                .debug_struct("Remove")
                .field("dir", dir)
                .field("token", &token.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            ServerCommand::Status { dir } => f
                .debug_struct("Status")
                .field("dir", dir)
                .finish(),
        }
    }
}

/// Internal runtime options shared by `pipe`, `host`, and `connect`.
#[derive(Clone, Default)]
struct Opts {
    pipe: bool,
    memory: bool,
    accept: bool,
    metrics: Option<String>,
    manifest: Option<String>,
    process: Option<String>,
    signal: Option<String>,
    restricted: bool,
    grant: Vec<String>,
    name: Option<String>,
    new_board: bool,
    access: Option<String>,
    discovery: Option<String>,
    pkarr_relays: Vec<String>,
    direct_dht: bool,
    print_ticket: bool,
    state_dir: Option<String>,
    file: bool,
    include: Vec<String>,
    exclude: Vec<String>,
    no_default_ignore: bool,
    once: bool,
}

impl Opts {
    fn from_pipe(common: PipeCommonArgs, print_ticket: bool) -> Self {
        Self {
            pipe: common.pipe,
            memory: common.memory,
            metrics: common.metrics,
            manifest: common.manifest,
            process: common.process,
            print_ticket,
            ..Default::default()
        }
    }

    fn from_mesh(common: MeshCommonArgs, accept: bool) -> Self {
        Self {
            accept,
            metrics: common.metrics,
            manifest: common.manifest,
            process: common.process,
            signal: common.signal,
            restricted: common.restricted,
            grant: common.grant,
            name: common.name,
            new_board: common.new_board,
            access: common.access,
            discovery: common.discovery,
            pkarr_relays: common.pkarr_relays,
            direct_dht: common.direct_dht,
            print_ticket: common.print_ticket,
            state_dir: common.state_dir,
            file: common.file,
            include: common.include,
            exclude: common.exclude,
            no_default_ignore: common.no_default_ignore,
            once: common.once,
            ..Default::default()
        }
    }
}

/// Load the manifest: `--manifest <path>` if given, else `<dir>/riftpipe.toml`,
/// else the default (all-rsync).
fn load_manifest(opts: &Opts, dir: &str) -> riftpipe::net::Result<Manifest> {
    let path = opts
        .manifest
        .clone()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(dir).join("riftpipe.toml"));
    riftpipe::sync::manifest::load_or_default(&path).map_err(anyerr)
}

/// `connect`'s discovery settings from `--discovery` / `--pkarr-relay`.
fn discovery_config(opts: &Opts) -> Result<riftpipe::net::rendezvous::DiscoveryConfig, String> {
    use riftpipe_core::network::rendezvous::{parse_relays, DiscoveryMode};
    let v = opts.discovery.as_deref().unwrap_or("");
    let mode = DiscoveryMode::parse(v).ok_or_else(|| format!("unknown --discovery {v} (expected n0|dht|both)"))?;
    let pkarr_relays = if opts.pkarr_relays.is_empty() {
        None
    } else {
        parse_relays(&opts.pkarr_relays.join(",")).map_err(|p| format!("bad --pkarr-relay {p}"))?
    };
    if mode == DiscoveryMode::N0 && pkarr_relays.is_some() {
        eprintln!("[discovery] --pkarr-relay ignored with --discovery n0");
    }
    if !mode.uses_rendezvous() && opts.direct_dht {
        eprintln!("[discovery] --direct-dht ignored with --discovery n0");
    }
    let direct_dht = mode.uses_rendezvous() && opts.direct_dht;
    Ok(riftpipe::net::rendezvous::DiscoveryConfig { mode, pkarr_relays, direct_dht })
}

/// `riftpipe query <dir> <table> [--where field=value]... [--sort field] [--desc] [--limit n]`:
/// print the table's rows (`<dir>/<table dir>/<id>/row.toml`) as JSON lines, typed by the
/// `[[table]]` hints in `<dir>/riftpipe.toml`. Read-only.
fn query_cmd(args: QueryArgs) {
    use riftpipe::file_types::record::rows::{run_query, scan, Query};
    use riftpipe::sync::manifest::TableSpec;
    if !riftpipe::file_types::record::rows::is_confined_dir(&args.table) {
        eprintln!(
            "[riftpipe] query: table {:?} must be a relative name inside <dir> (not absolute, no '..' or leading '.')",
            args.table
        );
        std::process::exit(2);
    }
    let q = Query {
        filters: args.filters,
        sort: args.sort,
        desc: args.desc,
        limit: args.limit,
    };
    let manifest = riftpipe::sync::manifest::load_or_default(&args.dir.join("riftpipe.toml")).unwrap_or_else(|e| {
        eprintln!("[riftpipe] query: {e}");
        std::process::exit(1);
    });
    let spec = manifest
        .table(&args.table)
        .cloned()
        .unwrap_or_else(|| TableSpec::new(&args.table));
    let rows = scan(&args.dir, &spec).unwrap_or_else(|e| {
        eprintln!("[riftpipe] query: {e}");
        std::process::exit(1);
    });
    for row in run_query(rows, &q) {
        println!("{}", serde_json::to_string(&row).expect("a row serializes"));
    }
}

/// Where the in-memory `process` file goes: `--process <path>`, else `process`
/// when anything can be RAM-backed (`--memory`, or a manifest rule with
/// `backing = "memory"`), else none.
fn process_path(opts: &Opts, manifest: &Manifest) -> Option<String> {
    opts.process
        .clone()
        .or_else(|| (opts.memory || manifest.has_memory_rule()).then(|| "process".to_string()))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let Some(command) = cli.command else {
        let _ = Cli::command().print_help();
        println!();
        return;
    };

    match command {
        Command::Text => demo_text(),
        // Print (creating if absent) the device id for `<dir>/.device` — so a
        // founder can `--grant` it. The seed stays local; only the public id prints.
        Command::DeviceId { dir } => {
            let _ = std::fs::create_dir_all(&dir);
            match riftpipe::sync::mesh::load_or_create_device(std::path::Path::new(&dir)) {
                Ok(key) => {
                    let id: String = key.id().iter().map(|b| format!("{b:02x}")).collect();
                    println!("{id}");
                }
                Err(e) => {
                    eprintln!("[riftpipe] device-id: {dir}/.device: {e}");
                    std::process::exit(1);
                }
            }
        }
        // Live admin commands on a running `connect … --restricted` peer: queue a
        // revoke/grant by appending to <dir>/.riftpipe-control, which the running
        // mesh loop polls once a second (`riftpipe::sync::control`).
        Command::Revoke(a) => cmd_admin_device("revoke", a),
        Command::Grant(a) => cmd_admin_device("grant", a),
        Command::Resync { dir } => {
            match riftpipe::sync::control::request_resync(&dir) {
                Ok(()) => println!("queued `resync` for the running peer on {}", dir.display()),
                Err(e) => {
                    eprintln!("[riftpipe] resync failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::DelegateClaim {
            dir,
            device_id,
            force,
        } => {
            let Some(target) = hex_to_32(&device_id) else {
                eprintln!("[riftpipe] delegate-claim: invalid device-id (expected 64 hex chars)");
                std::process::exit(2);
            };
            match riftpipe::sync::mesh::delegate_claim_dir(&dir, target, force) {
                Ok(token) => println!("{token}"),
                Err(e) => {
                    eprintln!("[riftpipe] delegate-claim: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::Claim { dir, force } => {
            match riftpipe::sync::mesh::claim_dir(&dir, force) {
                Ok(true) => println!("queued claim for the running peer on {}", dir.display()),
                Ok(false) => println!("claimed board in {}", dir.display()),
                Err(e) => {
                    eprintln!("[riftpipe] claim: {e}");
                    std::process::exit(1);
                }
            }
        }
        // Read-only views of a running restricted peer's auth state, written to
        // <dir>/.riftpipe-auth.json by the mesh loop (`riftpipe::sync::control`).
        Command::Requests(a) => cmd_auth_view("requests", a),
        Command::Members(a) => cmd_auth_view("members", a),
        // The general-access dial of a running Admin peer: print it, or queue a change
        // through the same control file `grant`/`revoke` use.
        Command::Access(a) => {
            let pos: Vec<&str> = a.pos.iter().map(String::as_str).collect();
            let (path, mode_arg) = match (a.state_dir, pos.as_slice()) {
                (Some(sd), []) => (sd, None),
                (Some(sd), [m]) if riftpipe_core::security::epoch::AccessMode::parse(m).is_some() => (sd, Some(*m)),
                (Some(sd), [_dir]) => (sd, None),
                (Some(sd), [_dir, m]) => (sd, Some(*m)),
                (None, [dir]) => (PathBuf::from(dir), None),
                (None, [dir, m]) => (PathBuf::from(dir), Some(*m)),
                _ => {
                    eprintln!("usage: riftpipe access [<dir>] [restricted|viewer|editor] [--state-dir <path>]");
                    std::process::exit(2);
                }
            };
            match mode_arg {
                None => match riftpipe::sync::control::read_state(&path) {
                    Some(s) => {
                        if let Some(w) = riftpipe::sync::control::stale_warning(&path, &s) {
                            eprintln!("{w}");
                        }
                        println!("{}", s.get("access").and_then(|v| v.as_str()).unwrap_or("unknown"));
                    }
                    None => {
                        eprintln!(
                            "[riftpipe] no auth state in {} — no peer with a device identity is running on it. A plain link-holder \
                             (`connect <link> <dir>` without --restricted) follows the board's setting and logs `[access] board access is now …`; \
                             the host runs `riftpipe connect --accept … --restricted|--access <mode>`",
                            path.display()
                        );
                        std::process::exit(1);
                    }
                },
                Some(m) if riftpipe_core::security::epoch::AccessMode::parse(m).is_some() => {
                    let state = riftpipe::sync::control::read_state(&path);
                    if state.as_ref().and_then(|s| s.get("role")).and_then(|r| r.as_str()) != Some("admin") {
                        eprintln!("[riftpipe] warning: the peer on {} isn't a running Admin — it will ignore this", path.display());
                    }
                    match riftpipe::sync::control::append(&path, "access", m) {
                        Ok(()) => println!("queued `access {m}` for the running peer on {}", path.display()),
                        Err(e) => {
                            eprintln!("[riftpipe] access failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                Some(m) => {
                    eprintln!("[riftpipe] access: expected restricted, viewer or editor (got {m:?})");
                    std::process::exit(2);
                }
            }
        }
        // Resolve a device id or safety code against the running peer's auth
        // state, then queue it through the same control file `grant`/`revoke` use.
        Command::Approve(a) => {
            let pos: Vec<&str> = a.pos.iter().map(String::as_str).collect();
            let (path, target) = match (a.state_dir, pos.as_slice()) {
                (Some(sd), [t, rest @ ..]) if !rest.is_empty() || riftpipe::sync::control::resolve_approve_target(None, t).is_ok() || hex_to_32(t).is_some() => {
                    if rest.is_empty() {
                        (sd, (*t).to_string())
                    } else if hex_to_32(t).is_some() || t.chars().all(|c| c.is_ascii_digit() || c == '-') {
                        let mut combined = (*t).to_string();
                        for r in rest {
                            combined.push_str(r);
                        }
                        (sd, combined)
                    } else {
                        (sd, rest.concat())
                    }
                }
                (Some(sd), [t]) => (sd, (*t).to_string()),
                (None, [dir, rest @ ..]) if !rest.is_empty() => {
                    (PathBuf::from(dir), rest.concat())
                }
                _ => {
                    eprintln!("usage: riftpipe approve [<dir>] <device-id|safety-code> [--state-dir <path>]");
                    std::process::exit(2);
                }
            };
            let state = riftpipe::sync::control::read_state(&path);
            if let Some(w) = state.as_ref().and_then(|s| riftpipe::sync::control::stale_warning(&path, s)) {
                eprintln!("{w}");
            }
            match riftpipe::sync::control::resolve_approve_target(state.as_ref(), &target) {
                Ok((id, label)) => {
                    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
                    match riftpipe::sync::control::append(&path, "approve", &hex) {
                        Ok(()) => {
                            let suffix = label.map(|l| format!(" {l}")).unwrap_or_default();
                            println!(
                                "queued `approve` for device {hex}{suffix} — the running restricted admin peer on {} grants it and wraps the read key",
                                path.display()
                            );
                        }
                        Err(e) => {
                            eprintln!("[riftpipe] approve failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                Err(m) => {
                    eprintln!("[riftpipe] approve: {m}");
                    std::process::exit(1);
                }
            }
        }
        Command::Share(args) => std::process::exit(share::cmd_share(args).await),
        Command::Join(args) => std::process::exit(share::cmd_join(args).await),
        Command::Shares(args) => std::process::exit(share::cmd_shares(args).await),
        Command::Peers(args) => std::process::exit(share::cmd_peers(args).await),
        Command::Invite(args) => std::process::exit(invite::run(args).await),
        Command::Pipe(args) => std::process::exit(cmd_pipe(args).await),
        Command::Host(args) => {
            let opts = Opts::from_mesh(args.common, true);
            let discovery = match discovery_config(&opts) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("[riftpipe] {e}");
                    std::process::exit(2);
                }
            };
            if opts.once {
                eprintln!("[riftpipe] --once is only supported when joining a board: riftpipe connect <ticket> <dir> --once");
                std::process::exit(2);
            }
            if let Err(e) = connect_accept(&args.path, &opts, discovery).await {
                eprintln!("[riftpipe] host failed: {e}");
                std::process::exit(1);
            }
        }
        Command::Connect(args) => {
            let opts = Opts::from_mesh(args.common, args.accept);
            let discovery = match discovery_config(&opts) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("[riftpipe] {e}");
                    std::process::exit(2);
                }
            };
            if let Err(msg) = validate_connect_opts(&opts) {
                eprintln!("[riftpipe] {msg}");
                std::process::exit(2);
            }
            let res = if opts.accept {
                match args.pos.first() {
                    Some(dir) => connect_accept(dir, &opts, discovery).await,
                    None => {
                        eprintln!("usage: riftpipe connect --accept <dir> [--include <glob>]... [--exclude <glob>]... [--no-default-ignore] [--new-board] [--metrics <path>] [--discovery n0|dht|both] [--pkarr-relay <url>|none]... [--print-ticket]");
                        std::process::exit(2);
                    }
                }
            } else {
                match (args.pos.first(), args.pos.get(1)) {
                    (Some(target), Some(dir)) => connect_dial(target, dir, &opts, discovery).await,
                    _ => {
                        eprintln!("usage: riftpipe connect <ticket|browser-link|connection-id> <dir> [--once] [--include <glob>]... [--exclude <glob>]... [--no-default-ignore] [--signal ws://…] [--metrics <path>] [--discovery n0|dht|both] [--pkarr-relay <url>|none]...");
                        eprintln!("       riftpipe connect --accept <dir> [--include <glob>]... [--exclude <glob>]... [--no-default-ignore] [--new-board] [--metrics <path>] [--discovery n0|dht|both] [--pkarr-relay <url>|none]...");
                        std::process::exit(2);
                    }
                }
            };
            if let Err(e) = res {
                eprintln!("[riftpipe] connect failed: {e}");
                std::process::exit(1);
            }
        }
        Command::Serve { dir, port } => {
            // The HTTP server is synchronous (tiny_http); run it off the async
            // runtime so a future sync task can share the process.
            let res = tokio::task::spawn_blocking(move || serve_dir(&dir, port)).await;
            if let Ok(Err(e)) = res {
                eprintln!("[serve] failed: {e}");
            }
        }
        Command::Signal { port } => {
            if let Err(e) = riftpipe::app::signal::serve(port).await {
                eprintln!("[signal] serve failed: {e}");
            }
        }
        Command::PkarrRelay { port, bind } => {
            use riftpipe::net::pkarr_relay::LocalPkarrRelay;
            let addr = format!("{bind}:{port}");
            if !riftpipe::net::pkarr_relay::is_loopback_bind(&addr) {
                eprintln!(
                    "[pkarr-relay] warning: binding {addr} beyond loopback — this is an in-memory test/self-hosting \
                     relay (no auth, no persistence; anyone who can reach it can store up to {} records and \
                     sees the IPs of peers that use it)",
                    riftpipe::net::pkarr_relay::MAX_ENTRIES
                );
            }
            match LocalPkarrRelay::spawn(&addr) {
                Ok(r) => {
                    println!("{}", r.url());
                    eprintln!("[pkarr-relay] listening on {} (in-memory, no DHT) — ^C to stop", r.url());
                    let _ = tokio::signal::ctrl_c().await;
                }
                Err(e) => {
                    eprintln!("[pkarr-relay] failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        // Cross-stack bridge probe: connect to a browser peer via the signaling
        // server, send a message, print the one received. Used by the e2e test.
        Command::WebrtcEcho { room, signal, send } => {
            use riftpipe::net::Link;
            match riftpipe::net::webrtc::connect_via_signaling(&signal, &room).await {
                Ok(mut link) => {
                    let _ = link.send(send.into_bytes()).await;
                    match link.recv().await {
                        Ok(Some(b)) => println!("GOT:{}", String::from_utf8_lossy(&b)),
                        _ => eprintln!("webrtc-echo: no message"),
                    }
                    // Stay open briefly so our sent message reaches the peer before
                    // we close (otherwise the faster side races the slower's recv).
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                Err(e) => eprintln!("webrtc-echo: connect failed: {e}"),
            }
        }
        Command::Query(args) => query_cmd(args),
        Command::Server(args) => cmd_server(args).await,
    }
}

fn cmd_admin_device(verb: &str, args: AdminDeviceArgs) {
    let pos: Vec<&str> = args.pos.iter().map(String::as_str).collect();
    let parsed = match (args.state_dir, pos.as_slice()) {
        (Some(sd), [id]) if hex_to_32(id).is_some() => Some((sd, *id)),
        (Some(sd), [_, id]) if hex_to_32(id).is_some() => Some((sd, *id)),
        (None, [dir, id]) if hex_to_32(id).is_some() => Some((PathBuf::from(dir), *id)),
        _ => None,
    };
    match parsed {
        Some((path, id)) => match riftpipe::sync::control::append(&path, verb, id) {
            Ok(()) => println!(
                "queued `{verb} {id}` for the running restricted peer on {}",
                path.display()
            ),
            Err(e) => eprintln!("[riftpipe] {verb} failed: {e}"),
        },
        None => eprintln!(
            "usage: riftpipe {verb} [<dir>] <device-id> [--state-dir <path>]   # applied by the running `connect … --restricted` admin peer"
        ),
    }
}

fn cmd_auth_view(verb: &str, args: AuthViewArgs) {
    let path = match (args.state_dir, args.dir) {
        (Some(sd), _) => sd,
        (None, Some(dir)) => dir,
        (None, None) => {
            eprintln!("usage: riftpipe requests|members <dir> [--state-dir <path>] [--json]");
            std::process::exit(2);
        }
    };
    let Some(state) = riftpipe::sync::control::read_state(&path) else {
        eprintln!(
            "[riftpipe] no auth state in {} — run `riftpipe connect … --restricted` on it first",
            path.display()
        );
        std::process::exit(1);
    };
    if let Some(w) = riftpipe::sync::control::stale_warning(&path, &state) {
        eprintln!("{w}");
    }
    if args.json {
        println!("{}", state.get(verb).cloned().unwrap_or(serde_json::json!([])));
    } else if verb == "requests" {
        let lines = riftpipe::sync::control::format_requests(&state);
        if lines.is_empty() {
            eprintln!("no pending requests");
        }
        if riftpipe::sync::control::inbox_overflowed(&state) {
            eprintln!(
                "[riftpipe] warning: the request list overflowed this session — some requests were dropped; \
                 approve by device id, not safety code"
            );
        }
        for line in lines {
            println!("{line}");
        }
    } else {
        for line in riftpipe::sync::control::format_members(&state) {
            println!("{line}");
        }
    }
}

async fn cmd_pipe(args: PipeArgs) -> i32 {
    match args.command {
        PipeCommand::Share {
            file,
            common,
            print_ticket,
        } => {
            let opts = Opts::from_pipe(common, print_ticket);
            if let Err(e) = share(&file, &opts).await {
                eprintln!("[riftpipe] pipe share failed: {e}");
                return 1;
            }
            0
        }
        PipeCommand::Join {
            ticket,
            file,
            common,
        } => {
            let opts = Opts::from_pipe(common, false);
            if let Err(e) = join(&ticket, &file, &opts).await {
                eprintln!("[riftpipe] pipe join failed: {e}");
                return 1;
            }
            0
        }
    }
}

async fn cmd_server(args: ServerArgs) {
    match args.command {
        Some(ServerCommand::Add { dir, url, token }) => {
            let allow_dev = riftpipe::sync::wake_client::allow_dev_urls_from_env();
            match riftpipe::sync::wake_client::server_add_board(&dir, &url, &token, allow_dev).await {
                Ok(res) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "wakeUrl": res.wake_url,
                            "headBaseUrl": res.head_base_url,
                            "deviceId": res.device_id_hex,
                            "topic": res.topic,
                            "headId": res.head_id,
                            "head": res.head_hex,
                            "saved": res.saved,
                        })
                    );
                }
                Err(e) => {
                    eprintln!("[server] add failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(ServerCommand::Remove { dir, token }) => {
            let allow_dev = riftpipe::sync::wake_client::allow_dev_urls_from_env();
            match riftpipe::sync::wake_client::server_remove_board(&dir, token.as_deref(), allow_dev).await {
                Ok(url) => {
                    println!("{}", serde_json::json!({ "removed": true, "wakeUrl": url }));
                }
                Err(e) => {
                    eprintln!("[server] remove failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(ServerCommand::Status { dir }) => {
            let allow_dev = riftpipe::sync::wake_client::allow_dev_urls_from_env();
            match riftpipe::sync::wake_client::server_status_board(&dir, allow_dev).await {
                Ok(rep) => {
                    let state = match rep.head_check {
                        riftpipe_core::sync::head::HeadCheck::UpToDate { .. } => "up_to_date",
                        riftpipe_core::sync::head::HeadCheck::NeedsWake => "needs_wake",
                        riftpipe_core::sync::head::HeadCheck::PendingNoChange => "pending_no_change",
                        riftpipe_core::sync::head::HeadCheck::Unavailable => "unavailable",
                    };
                    println!(
                        "{}",
                        serde_json::json!({
                            "configured": rep.configured,
                            "wakeUrl": rep.wake_url,
                            "headBaseUrl": rep.head_base_url,
                            "deviceId": rep.device_id_hex,
                            "state": state,
                            "lastSyncedMs": rep.last_synced_ms,
                        })
                    );
                }
                Err(e) => {
                    eprintln!("[server] status failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        None => {
            if let Err(e) = riftpipe::server::run_server(args.always_on).await {
                eprintln!("[server] {e}");
                std::process::exit(1);
            }
        }
    }
}

/// Serve a file for live collaboration: go online (so the ticket is dialable from
/// anywhere via relay), write the secret-bearing ticket to `<file>.ticket` (printed
/// only with `--print-ticket`), accept + authenticate one peer, then run.
async fn share(file: &str, opts: &Opts) -> riftpipe::net::Result<()> {
    use std::time::Duration;
    let endpoint = bind_accept().await?;
    // Best-effort: get a relay home so peers on other networks can reach us.
    // Falls back to direct addresses (LAN/loopback) if there's no internet.
    let _ = tokio::time::timeout(Duration::from_secs(5), endpoint.online()).await;
    let addr = local_addr(&endpoint).await;

    let ticket = Ticket::new(addr);
    let secret = ticket.secret;
    let encoded = ticket.encode();
    let sidecar = riftpipe::sync::connect::write_ticket_sidecar(std::path::Path::new(file), &encoded);
    riftpipe::sync::connect::announce_ticket(&encoded, &sidecar, opts.print_ticket, "share this ticket with a peer");
    eprintln!("waiting for a peer to join...");

    // A directory -> folder mode: multiplex every resource over one link, each on
    // the algorithm the manifest assigns (DESIGN.md §17). Reconnects on drop.
    if std::path::Path::new(file).is_dir() {
        let counters = Arc::new(Counters::default());
        let manifest = load_manifest(opts, file)?;
        let process = process_path(opts, &manifest);
        let ws = Workspace::new(file, manifest, opts.memory).map_err(anyerr)?;
        let m = opts.metrics.clone().map(|p| (p, basename(file).to_string()));
        eprintln!("authenticated — live syncing folder {file} (end-to-end encrypted). ^C to stop.");
        return run_folder_reconnecting(
            endpoint, Role::Accept, secret, counters, ws, m, process,
        )
        .await;
    }

    // --pipe gets reconnection (persistent doc, re-dials on drop); file-mirror is
    // single-shot.
    if opts.pipe {
        let counters = Arc::new(Counters::default());
        let m = opts.metrics.clone().map(|p| (p, basename(file).to_string()));
        return run_pipe_reconnecting(endpoint, Role::Accept, secret, counters, m).await;
    }
    let mut link = accept_link(&endpoint).await?;
    authenticate(&mut link, &secret).await?;
    let peer = link.remote_id();
    // `nl` (and its iroh keepalive on a WebRTC upgrade) lives for the whole loop.
    let mut nl = negotiate_link(link).await;
    if let Some(path) = opts.metrics.clone() {
        riftpipe::monitor::metrics::spawn(endpoint.clone(), peer, nl.counters.clone(), path, basename(file).into());
    }
    eprintln!("authenticated — live syncing {file} ({:?}, end-to-end encrypted). ^C to stop.", nl.transport);
    live_file_loop(file, &mut *nl.link).await
}

/// Join a shared file/dir via its ticket: dial, authenticate with the secret, run.
async fn join(ticket: &str, file: &str, opts: &Opts) -> riftpipe::net::Result<()> {
    let ticket = Ticket::decode(ticket)?;
    let endpoint = bind_connect().await?;

    // A directory -> folder mode (see `share`). The joiner discovers the
    // sharer's files as their frames arrive.
    if std::path::Path::new(file).is_dir() {
        let counters = Arc::new(Counters::default());
        let manifest = load_manifest(opts, file)?;
        let process = process_path(opts, &manifest);
        let ws = Workspace::new(file, manifest, opts.memory).map_err(anyerr)?;
        let m = opts.metrics.clone().map(|p| (p, basename(file).to_string()));
        return run_folder_reconnecting(
            endpoint, Role::Connect(ticket.addr), ticket.secret, counters, ws, m, process,
        )
        .await;
    }

    if opts.pipe {
        let counters = Arc::new(Counters::default());
        let m = opts.metrics.clone().map(|p| (p, basename(file).to_string()));
        return run_pipe_reconnecting(endpoint, Role::Connect(ticket.addr), ticket.secret, counters, m).await;
    }
    let mut link = connect_link(&endpoint, ticket.addr).await?;
    authenticate(&mut link, &ticket.secret).await?;
    let peer = link.remote_id();
    // `nl` (and its iroh keepalive on a WebRTC upgrade) lives for the whole loop.
    let mut nl = negotiate_link(link).await;
    if let Some(path) = opts.metrics.clone() {
        riftpipe::monitor::metrics::spawn(endpoint.clone(), peer, nl.counters.clone(), path, basename(file).into());
    }
    eprintln!("authenticated — live syncing {file} ({:?}, end-to-end encrypted). ^C to stop.", nl.transport);
    live_file_loop(file, &mut *nl.link).await
}

fn to_connect_options(
    opts: &Opts,
    discovery: riftpipe::net::rendezvous::DiscoveryConfig,
) -> riftpipe::sync::connect::ConnectOptions {
    riftpipe::sync::connect::ConnectOptions {
        manifest: opts.manifest.as_ref().map(std::path::PathBuf::from),
        metrics: opts.metrics.as_ref().map(std::path::PathBuf::from),
        signal: opts.signal.clone(),
        restricted: opts.restricted,
        grant: opts.grant.clone(),
        name: opts.name.clone(),
        new_board: opts.new_board,
        access: opts.access.clone(),
        discovery,
        print_ticket: opts.print_ticket,
        state_dir: opts.state_dir.as_ref().map(std::path::PathBuf::from),
        file: opts.file,
        include: opts.include.clone(),
        exclude: opts.exclude.clone(),
        no_default_ignore: opts.no_default_ignore,
        once: opts.once,
    }
}

async fn connect_dial(
    target: &str,
    dir: &str,
    opts: &Opts,
    discovery: riftpipe::net::rendezvous::DiscoveryConfig,
) -> riftpipe::net::Result<()> {
    let connect_opts = to_connect_options(opts, discovery);
    riftpipe::sync::connect::run_connect_dial(
        target,
        std::path::Path::new(dir),
        &connect_opts,
        None,
        None,
    )
    .await
}

/// Parse 64 hex chars into a 32-byte array (a device id or a seed).
fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

async fn connect_accept(
    dir: &str,
    opts: &Opts,
    discovery: riftpipe::net::rendezvous::DiscoveryConfig,
) -> riftpipe::net::Result<()> {
    let connect_opts = to_connect_options(opts, discovery);
    riftpipe::sync::connect::run_connect_accept(
        std::path::Path::new(dir),
        &connect_opts,
        None,
        None,
    )
    .await
}



/// `riftpipe serve`: static-host `dir` (with SPA index.html fallback) plus SSE
/// change events at `/events` — share/join a folder in another process and
/// `serve` it here for a live-updating static site. Blocks.
fn serve_dir(dir: &str, port: u16) -> Result<(), String> {
    use riftpipe::app::host::Host;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let host = Host::new(dir);
    // Canonicalize so watcher event paths (which come back canonical, e.g.
    // /private/var on macOS) strip cleanly to relative paths.
    let root = std::fs::canonicalize(dir).map_err(|e| e.to_string())?;
    host.watch(root.clone(), move |p| {
        let rel = p.strip_prefix(&root).ok()?.to_string_lossy().replace('\\', "/");
        // Dot-paths are machine-local (same rule as sync) — don't announce them.
        if rel.is_empty() || rel.split('/').any(|c| c.starts_with('.')) {
            return None;
        }
        Some(serde_json::json!({ "type": "change", "path": rel }))
    });
    let server = tiny_http::Server::http(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    eprintln!("[serve] hosting {dir} on http://localhost:{port}  (change events at /events)");
    for request in server.incoming_requests() {
        let host = host.clone();
        // One thread per request: SSE connections block their thread for life.
        std::thread::spawn(move || {
            let path = request.url().split('?').next().unwrap_or("").to_string();
            let r = if path == "/events" {
                host.sse(request)
            } else {
                host.serve_static(request, &path)
            };
            if let Err(e) = r {
                eprintln!("[serve] request error: {e}");
            }
        });
    }
    Ok(())
}

/// Short label for the HUD (file name, not the whole path).
fn basename(p: &str) -> &str {
    std::path::Path::new(p)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(p)
}

/// The shared round loop (file-mirror mode): read the file, run a text-pipe
/// round, write back the merged result. Works over any `Link`.
async fn live_file_loop(file: &str, link: &mut dyn riftpipe::net::Link) -> riftpipe::net::Result<()> {
    use std::time::Duration;
    let mut peer = TextPeer::new(file);
    loop {
        let snapshot = std::fs::read_to_string(file).unwrap_or_default();
        if let Some(merged) = peer.round(link, &snapshot).await? {
            std::fs::write(file, &merged).map_err(riftpipe::net::anyerr)?;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// --------------------------------------------------------------------------
// Offline demos
// --------------------------------------------------------------------------

fn demo_text() {
    let mut a = EgWalkerText::new("alice");
    a.edit_to("hello world");
    let seed = a.encode_full();
    let mut b = EgWalkerText::new("bob");
    let _ = b.merge(&seed);

    let (ba, bb) = (a.version(), b.version());
    a.edit_to("hello brave world");
    b.edit_to("hello world!!!");
    let (da, db) = (a.encode_delta(&ba), b.encode_delta(&bb));
    let _ = a.merge(&db);
    let _ = b.merge(&da);

    println!("riftpipe :: eg-walker text convergence (diamond-types)\n");
    println!("  alice: {:?}", a.content());
    println!("  bob:   {:?}", b.content());
    println!(
        "  converged: {}",
        if a.content() == b.content() { "YES" } else { "NO" }
    );
}

fn validate_connect_opts(opts: &Opts) -> Result<(), &'static str> {
    if opts.accept && opts.once {
        return Err("--once is only supported when joining a board: riftpipe connect <ticket> <dir> --once");
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use riftpipe_core::sync::progress::{InFlightFile, PeerProgress, SyncProgressSnapshot, TransferDirection};
    use riftpipe_core::sync::telemetry::ConnKind;

    #[test]
    fn verify_cli_invariants() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parse_ergonomics_flags_and_aliases() {
        let cli = Cli::try_parse_from([
            "riftpipe",
            "connect",
            "t2.abc",
            "/tmp/dst",
            "--include",
            "*.env",
            "--include",
            "dist/**",
            "--exclude",
            "*.bak",
            "--no-default-ignore",
            "--once",
        ])
        .unwrap();
        let Some(Command::Connect(a)) = cli.command else {
            panic!("expected Connect");
        };
        assert_eq!(a.pos, vec!["t2.abc", "/tmp/dst"]);
        assert_eq!(a.common.include, vec!["*.env", "dist/**"]);
        assert_eq!(a.common.exclude, vec!["*.bak"]);
        assert!(a.common.no_default_ignore);
        assert!(a.common.once);

        let alias = Cli::try_parse_from([
            "riftpipe",
            "connect",
            "t2.abc",
            "/tmp/dst",
            "--include-ignored",
        ])
        .unwrap();
        let Some(Command::Connect(a)) = alias.command else {
            panic!("expected Connect");
        };
        assert!(a.common.no_default_ignore);
        assert!(!a.common.once);
    }

    #[test]
    fn validate_connect_opts_rejects_accept_with_once() {
        let parse_connect = |argv: &[&str]| {
            let cli = Cli::try_parse_from(argv).unwrap();
            let Some(Command::Connect(a)) = cli.command else {
                panic!("expected Connect");
            };
            Opts::from_mesh(a.common, a.accept)
        };
        let bad = parse_connect(&["riftpipe", "connect", "--accept", "/tmp/src", "--once"]);
        assert!(validate_connect_opts(&bad).is_err());

        let ok_join = parse_connect(&["riftpipe", "connect", "t2.abc", "/tmp/dst", "--once"]);
        assert!(validate_connect_opts(&ok_join).is_ok());

        let ok_accept = parse_connect(&["riftpipe", "connect", "--accept", "/tmp/src"]);
        assert!(validate_connect_opts(&ok_accept).is_ok());
    }

    #[test]
    fn format_progress_line_renders_in_flight_and_peer_kind() {
        assert_eq!(riftpipe::sync::connect::format_progress_line(&SyncProgressSnapshot::default()), None);
        let snap = SyncProgressSnapshot {
            files_received: 2,
            bytes_received: 18 * 1024 * 1024,
            in_flight: vec![InFlightFile {
                path: "assets/model.bin".to_string(),
                direction: TransferDirection::Receiving,
                total_bytes: 52 * 1024 * 1024,
                transferred_bytes: 18 * 1024 * 1024,
                chunks_done: 37,
                chunks_total: 104,
            }],
            peers: vec![PeerProgress {
                peer_id: [1u8; 32],
                conn_kind: ConnKind::Direct,
                bytes_sent: 0,
                bytes_received: 18 * 1024 * 1024,
                in_sync: false,
            }],
            ..SyncProgressSnapshot::default()
        };
        let line = riftpipe::sync::connect::format_progress_line(&snap).expect("progress line");
        assert!(line.contains("↓2 files (18.0 MiB)"), "line was {line}");
        assert!(line.contains("assets/model.bin 34% (37/104 chunks)"), "line was {line}");
        assert!(line.contains("1 peer (direct)"), "line was {line}");
    }

    #[test]
    fn parse_slice_preserves_pipe_share_and_join_flags() {
        let share_cli = Cli::try_parse_from([
            "riftpipe",
            "pipe",
            "share",
            "notes.md",
            "--pipe",
            "--print-ticket",
            "--metrics",
            "/tmp/a.metrics",
            "--memory",
            "--manifest",
            "/tmp/riftpipe.toml",
            "--process",
            "/tmp/proc",
        ])
        .unwrap();
        let Some(Command::Pipe(PipeArgs {
            command:
                PipeCommand::Share {
                    file,
                    common,
                    print_ticket,
                },
        })) = share_cli.command
        else {
            panic!("expected Pipe Share");
        };
        let share_opts = Opts::from_pipe(common, print_ticket);
        assert_eq!(file, "notes.md");
        assert!(share_opts.pipe);
        assert!(share_opts.print_ticket);
        assert!(share_opts.memory);
        assert_eq!(share_opts.metrics.as_deref(), Some("/tmp/a.metrics"));
        assert_eq!(share_opts.manifest.as_deref(), Some("/tmp/riftpipe.toml"));
        assert_eq!(share_opts.process.as_deref(), Some("/tmp/proc"));

        let join_cli = Cli::try_parse_from([
            "riftpipe",
            "pipe",
            "join",
            "TICKET123",
            "notes.md",
            "--pipe",
            "--metrics",
            "/tmp/b.metrics",
        ])
        .unwrap();
        let Some(Command::Pipe(PipeArgs {
            command: PipeCommand::Join { ticket, file, common },
        })) = join_cli.command
        else {
            panic!("expected Pipe Join");
        };
        let join_opts = Opts::from_pipe(common, false);
        assert_eq!(ticket, "TICKET123");
        assert_eq!(file, "notes.md");
        assert!(join_opts.pipe);
        assert_eq!(join_opts.metrics.as_deref(), Some("/tmp/b.metrics"));
    }

    #[test]
    fn cmd_pipe_help_and_error_exit_codes() {
        let exit_code = |args: &[&str]| {
            let mut argv = vec!["riftpipe", "pipe"];
            argv.extend_from_slice(args);
            Cli::try_parse_from(argv).unwrap_err().exit_code()
        };
        assert_eq!(exit_code(&["-h"]), 0);
        assert_eq!(exit_code(&["--help"]), 0);
        assert_eq!(exit_code(&[]), 2);
        assert_eq!(exit_code(&["unknown"]), 2);
        assert_eq!(exit_code(&["share"]), 2);
        assert_eq!(exit_code(&["join"]), 2);
        assert_eq!(exit_code(&["join", "only-ticket"]), 2);
    }

    #[test]
    fn parse_server_args_and_help() {
        let bare = Cli::try_parse_from(["riftpipe", "server"]).unwrap();
        let Some(Command::Server(s)) = bare.command else {
            panic!("expected Server");
        };
        assert!(!s.always_on);
        assert!(s.command.is_none());

        let always_on = Cli::try_parse_from(["riftpipe", "server", "--always-on"]).unwrap();
        let Some(Command::Server(s)) = always_on.command else {
            panic!("expected Server");
        };
        assert!(s.always_on);
        assert!(s.command.is_none());

        let add = Cli::try_parse_from([
            "riftpipe",
            "server",
            "add",
            "/tmp/board",
            "--url",
            "https://wake.example.com",
            "--token",
            "secret-admin-token-1",
        ])
        .unwrap();
        let Some(Command::Server(ServerArgs {
            command: Some(ServerCommand::Add { dir, url, token }),
            ..
        })) = add.command
        else {
            panic!("expected Server Add");
        };
        assert_eq!(dir, PathBuf::from("/tmp/board"));
        assert_eq!(url, "https://wake.example.com");
        assert_eq!(token, "secret-admin-token-1");

        let remove = Cli::try_parse_from([
            "riftpipe",
            "server",
            "remove",
            "/tmp/board",
            "--token",
            "secret-remove-token-2",
        ])
        .unwrap();
        let Some(Command::Server(ServerArgs {
            command: Some(ServerCommand::Remove { dir, token }),
            ..
        })) = remove.command
        else {
            panic!("expected Server Remove");
        };
        assert_eq!(dir, PathBuf::from("/tmp/board"));
        assert_eq!(token.as_deref(), Some("secret-remove-token-2"));

        let status = Cli::try_parse_from(["riftpipe", "server", "status", "/tmp/board"]).unwrap();
        let Some(Command::Server(ServerArgs {
            command: Some(ServerCommand::Status { dir }),
            ..
        })) = status.command
        else {
            panic!("expected Server Status");
        };
        assert_eq!(dir, PathBuf::from("/tmp/board"));

        let help = Cli::try_parse_from(["riftpipe", "server", "--help"])
            .unwrap_err()
            .to_string();
        assert!(help.contains("riftpipe server"), "help was:\n{help}");
        assert!(help.contains("Required environment"), "help was:\n{help}");
    }

    #[test]
    fn parse_query_access_and_approve_args() {
        let q = Cli::try_parse_from([
            "riftpipe",
            "query",
            "/tmp/board",
            "tasks",
            "--where",
            "status=open",
            "--where",
            "owner=alice",
            "--sort",
            "updated",
            "--desc",
            "--limit",
            "10",
        ])
        .unwrap();
        let Some(Command::Query(qa)) = q.command else {
            panic!("expected Query");
        };
        assert_eq!(qa.dir, PathBuf::from("/tmp/board"));
        assert_eq!(qa.table, "tasks");
        assert_eq!(
            qa.filters,
            vec![
                ("status".to_string(), "open".to_string()),
                ("owner".to_string(), "alice".to_string()),
            ]
        );
        assert_eq!(qa.sort.as_deref(), Some("updated"));
        assert!(qa.desc);
        assert_eq!(qa.limit, Some(10));
        assert!(Cli::try_parse_from(["riftpipe", "query", "/tmp/board", "tasks", "--where", "noequals"]).is_err());

        let acc = Cli::try_parse_from([
            "riftpipe",
            "access",
            "/tmp/board",
            "editor",
            "--state-dir",
            "/tmp/sd",
        ])
        .unwrap();
        let Some(Command::Access(aa)) = acc.command else {
            panic!("expected Access");
        };
        assert_eq!(aa.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(aa.pos, vec!["/tmp/board", "editor"]);

        let app = Cli::try_parse_from([
            "riftpipe",
            "approve",
            "/tmp/board",
            "123456",
            "--state-dir",
            "/tmp/sd",
        ])
        .unwrap();
        let Some(Command::Approve(ap)) = app.command else {
            panic!("expected Approve");
        };
        assert_eq!(ap.state_dir, Some(PathBuf::from("/tmp/sd")));
        assert_eq!(ap.pos, vec!["/tmp/board", "123456"]);
    }

    #[test]
    fn debug_redacts_secrets_in_server_pipe_and_connect() {
        let server_add = Cli::try_parse_from([
            "riftpipe",
            "server",
            "add",
            "/tmp/board",
            "--url",
            "https://wake.example.com",
            "--token",
            "super-secret-add-token",
        ])
        .unwrap();
        let dbg_add = format!("{server_add:?}");
        assert!(
            !dbg_add.contains("super-secret-add-token"),
            "ServerCommand::Add Debug leaked token: {dbg_add}"
        );
        assert!(dbg_add.contains("[REDACTED]"), "expected redacted marker: {dbg_add}");

        let server_rm = Cli::try_parse_from([
            "riftpipe",
            "server",
            "remove",
            "/tmp/board",
            "--token",
            "super-secret-rm-token",
        ])
        .unwrap();
        let dbg_rm = format!("{server_rm:?}");
        assert!(
            !dbg_rm.contains("super-secret-rm-token"),
            "ServerCommand::Remove Debug leaked token: {dbg_rm}"
        );
        assert!(dbg_rm.contains("[REDACTED]"), "expected redacted marker: {dbg_rm}");

        let pipe_join = Cli::try_parse_from([
            "riftpipe",
            "pipe",
            "join",
            "super-secret-pipe-ticket",
            "notes.md",
        ])
        .unwrap();
        let dbg_pipe = format!("{pipe_join:?}");
        assert!(
            !dbg_pipe.contains("super-secret-pipe-ticket"),
            "PipeCommand::Join Debug leaked ticket: {dbg_pipe}"
        );
        assert!(dbg_pipe.contains("[REDACTED]"), "expected redacted marker: {dbg_pipe}");

        let connect_join = Cli::try_parse_from([
            "riftpipe",
            "connect",
            "t2.super-secret-connect-ticket",
            "/tmp/dst",
        ])
        .unwrap();
        let dbg_conn = format!("{connect_join:?}");
        assert!(
            !dbg_conn.contains("t2.super-secret-connect-ticket"),
            "ConnectArgs Debug leaked ticket: {dbg_conn}"
        );
        assert!(dbg_conn.contains("[REDACTED]"), "expected redacted marker: {dbg_conn}");
    }
}

