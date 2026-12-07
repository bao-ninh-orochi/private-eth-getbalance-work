//! `risepir-rpc` binary — two deployments behind one JSON-RPC front end:
//!
//! ```text
//! risepir-rpc mock    [--chain-id <u64>] [--rpc-port <u16>] [--pir-port <u16>] [--proxy-upstream <url>]
//!                     [--allow-host <name>]... [--allow-origin <origin>]... [--web <dir>]
//! risepir-rpc mainnet [--snapshot <csv[.gz]>]... [--snapshot-block <N>] [--snapshot-accounts <N>]
//!                     [--snapshot-rewind <N>] [--snapshot-audit-samples <N>]
//!                     [--hard-refresh <file>] [--refresh-url <url>]...
//!                     [--state <file>] [--state-key-file <path>] [--save-interval <secs>]
//!                     [--partial] [--partial-capacity <N>]
//!                     [--feed-url <url>]... [--confirm-url <url>]
//!                     [--rpc-port <u16>] [--pir-port <u16>] [--proxy-upstream <url>]
//!                     [--allow-host <name>]... [--allow-origin <origin>]...
//!                     [--prefetch <k>]
//!                     [--reconcile-every <blocks>] [--reconcile-samples <N>] [--lwe-dim <N>]
//!                     [--web <dir>]
//! risepir-rpc time-setup --state <file> [--state-key-file <path>] [--out <json-path>]
//! risepir-rpc state-sign   --state <file> --state-key-file <path>
//! risepir-rpc state-verify --state <file> --state-key-file <path> [--journal]
//! risepir-rpc probe   --pir-url <url> --queries-csv <path> --blocks-csv <path>
//!                     [--confirm-url <url>] [--no-confirm] [--resolve <host:port:ip>]...
//!                     [--addresses-file <path>] [--batch-size <n>] [--batches <k>]
//!                     [--batch-interval-secs <s>] [--trial-gap-ms <ms>]
//!                     [--follow-secs <s>] [--poll-secs <s>] [--absent-fraction <f>]
//!                     [--rss-every <n>] [--chain-id <u64>]
//! ```
//!
//! `--snapshot-rewind`/`--snapshot-audit-samples`/`--hard-refresh` are the
//! three ADR-0040 mechanisms for `docs/deploy.md` §2.1's finding that the
//! BigQuery snapshot export is measurably not exact at its own declared
//! block: the first narrows the bootstrap's exposure by re-deriving a
//! window from the chain itself, the second measures and discloses
//! whatever residual error remains, and the third is the general-purpose
//! quorum-verified correction tool for any known-suspect address list.
//!
//! `mock` is the Stage-0 demo (synthetic chain, small LWE dim, seeded
//! demo accounts). `mainnet` is the real thing (`docs/deploy.md`):
//! snapshot/state/partial bootstrap, live `finalized` follow over public
//! RPC, cross-provider reconciliation, default LWE parameters.

use risepir_rpc::demo::{self, DemoConfig};
use risepir_rpc::front::{self, FrontConfig};
use risepir_rpc::logln;
use risepir_rpc::mainnet::{self, MainnetConfig};
use risepir_rpc::probe::{self, ProbeConfig, ResolveOverride};
use risepir_rpc::state_mac::StateKey;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("mock") => run_mock(parse_mock(&args[2..])).await,
        Some("mainnet") => run_mainnet(parse_mainnet(&args[2..])).await,
        Some("client") => run_client(parse_client(&args[2..])).await,
        Some("time-setup") => {
            let cfg = parse_time_setup(&args[2..]);
            std::process::exit(risepir_rpc::time_setup::run(
                &cfg.state,
                cfg.out.as_deref(),
                cfg.key.as_ref(),
            ));
        }
        Some("state-sign") => std::process::exit(run_state_sign(&args[2..])),
        Some("state-verify") => std::process::exit(run_state_verify(&args[2..])),
        Some("probe") => run_probe(parse_probe(&args[2..])).await,
        Some("--help" | "-h") => {
            print_usage();
        }
        // Back-compat: the Stage-0.4 binary took mock's flags with no
        // subcommand. Keep that working, with a pointer to the new form.
        Some(flag) if flag.starts_with("--") => {
            eprintln!("risepir-rpc: note: no subcommand given; assuming `mock` (see --help)");
            run_mock(parse_mock(&args[1..])).await;
        }
        Some(other) => {
            eprintln!("risepir-rpc: unknown subcommand: {other}");
            print_usage();
            std::process::exit(2);
        }
        None => {
            eprintln!("risepir-rpc: note: no subcommand given; assuming `mock` (see --help)");
            run_mock(DemoConfig::default()).await;
        }
    }
}

async fn run_mock(cfg: DemoConfig) {
    if let Some(url) = &cfg.proxy_upstream {
        print_proxy_warning(url);
    }
    let handle = demo::spawn(cfg).await;

    println!("RisePIR private eth_getBalance — mock demo");
    println!("  PIR HTTP transport: http://{}", handle.pir_addr);
    println!("  JSON-RPC:           http://{}", handle.rpc_addr);
    if handle.web_served {
        println!(
            "  Web front end:      http://{}/   <- open this in a browser",
            handle.pir_addr
        );
    }
    println!();
    println!("Demo accounts (deterministic, wei-exact — query any of them):");
    for (addr, balance) in &handle.demo_accounts {
        println!("  0x{}  =>  {balance} wei", hex(addr));
    }
    println!();
    println!("Try:");
    if let Some((addr, _)) = handle.demo_accounts.first() {
        println!(
            "  cast balance 0x{} --rpc-url http://{}",
            hex(addr),
            handle.rpc_addr
        );
    }
    println!("  cast chain-id --rpc-url http://{}", handle.rpc_addr);
    println!("  cast block-number --rpc-url http://{}", handle.rpc_addr);
    println!();

    // Every server runs as a detached tokio task; keep the runtime alive.
    std::future::pending::<()>().await;
}

async fn run_mainnet(cfg: MainnetConfig) {
    if let Some(url) = &cfg.proxy_upstream {
        print_proxy_warning(url);
    }
    if let Some(key) = &cfg.state_key {
        if cfg.state.is_none() {
            eprintln!(
                "risepir-rpc mainnet: warning: --state-key-file given without --state: there is no \
                 state file to authenticate, so the key is unused"
            );
        } else {
            logln!(
                "risepir-rpc mainnet: state authentication ON (key_id {}): the state file, journal \
                 and quarantine sidecar must verify under it (ADR-0069)",
                key.key_id().iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
    }
    let state_path = cfg.state.clone();
    let save_interval = cfg.save_interval_secs;
    let save_interval_explicit = cfg.save_interval_explicit;
    let journal_restore = cfg.journal_restore;
    let handle = mainnet::spawn(cfg).await;

    println!("RisePIR private eth_getBalance — Ethereum mainnet");
    println!("  PIR HTTP transport: http://{}", handle.pir_addr);
    println!("  JSON-RPC:           http://{}", handle.rpc_addr);
    println!(
        "  data set:           {}",
        if handle.complete {
            "COMPLETE nonzero-balance set (not-found answers 0x0)"
        } else {
            "PARTIAL (only accounts touched since bootstrap; not-found ERRORS, never 0x0)"
        }
    );
    println!(
        "  serving from block: {} (follows finalized, ~13 min behind head)",
        handle.head_at_start
    );
    if handle.web_served {
        println!(
            "  Web front end:      http://{}/   <- open this in a browser",
            handle.pir_addr
        );
    }
    println!();
    println!("Try:");
    println!(
        "  cast balance <address> --rpc-url http://{}",
        handle.rpc_addr
    );
    println!("  cast block-number --rpc-url http://{}", handle.rpc_addr);
    if state_path.is_some() {
        println!();
        if save_interval > 0 {
            // ADR-0037: the effective value always prints, and whether it
            // came from the operator or from --journal-restore's own
            // setting — a silent default is exactly what made deploy.md
            // and CLAUDE.md go stale the first time this coupling shipped.
            let provenance = if save_interval_explicit {
                "explicit --save-interval".to_string()
            } else {
                format!(
                    "default for --journal-restore {} — pass --save-interval to override",
                    if journal_restore { "on" } else { "off" }
                )
            };
            println!("State autosave: every {save_interval}s while following ({provenance}; 0 disables).");
            println!("Ctrl-C also saves state before exiting.");
        } else {
            println!("State autosave: DISABLED (--save-interval 0). Ctrl-C still saves state before exiting.");
        }
    }

    shutdown_signal().await;
    // The final save goes through the same StateSaver the follow loop's
    // periodic saves use (ADR-0025): its mutex is what stops this save
    // from writing `<path>.tmp` concurrently with an in-flight autosave —
    // interleaved writers would produce garbage and rename it over the
    // previous good file. `save_now` waits for any running save, then
    // always writes the current state.
    if let Some(saver) = &handle.saver {
        // Timestamped (`logln!`, not `eprintln!`): these three are the
        // lines an operator actually waits on during a stop, and "how long
        // did the shutdown save take" is exactly the question a bare
        // message cannot answer. The CLI's usage/argument errors below stay
        // plain — those are interactive feedback, not log records.
        logln!("risepir-rpc mainnet: shutdown signal — saving state ...");
        match saver.save_now(&handle.node, "shutdown").await {
            // ADR-0054: a halted node writes nothing — the state file and
            // journal stay at what was last saved before the halt, and the
            // `<state>.halted` marker keeps the next start from resuming
            // on the suspect store.
            Ok(risepir_rpc::autosave::SaveOutcome::Halted) => logln!(
                "risepir-rpc mainnet: integrity halt: state NOT saved (the in-memory state may be \
                 wrong); exiting"
            ),
            Ok(_) => logln!("risepir-rpc mainnet: state saved; exiting"),
            Err(e) => logln!("risepir-rpc mainnet: WARNING: state save failed: {e}"),
        }
    }
    std::process::exit(0);
}

/// Resolves on SIGINT (Ctrl-C) *or* — on unix — SIGTERM. Handling SIGTERM
/// matters because it is what `systemd`, `docker stop`, and most process
/// managers send by default: without this, a bare SIGTERM would kill the
/// process with **no state save**, silently discarding the fast-restart
/// file (the systemd unit's `KillSignal=SIGINT` papers over it, but the
/// binary should not depend on every supervisor being configured that
/// way).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            r = tokio::signal::ctrl_c() => r.expect("install Ctrl-C handler"),
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .expect("install Ctrl-C handler");
}

async fn run_client(cfg: FrontConfig) {
    if let Some(url) = &cfg.proxy_upstream {
        print_proxy_warning(url);
    }
    let pir_url = cfg.pir_url.clone();
    let handle = front::spawn(cfg).await;

    println!("RisePIR private eth_getBalance — remote front end");
    println!("  PIR server:  {pir_url}");
    println!(
        "  JSON-RPC:    http://{}   (local — point your wallet here)",
        handle.rpc_addr
    );
    println!(
        "  data set:    {}",
        if handle.complete {
            "COMPLETE nonzero-balance set (not-found answers 0x0)"
        } else {
            "PARTIAL (only accounts touched since the server's bootstrap; not-found ERRORS)"
        }
    );
    println!(
        "  hint pinned: block {} (the rewind serves the server's head regardless)",
        handle.pinned_block
    );
    println!();
    println!(
        "The queried address is never sent to the server in the clear — it sees only LWE query vectors."
    );
    println!();
    println!(
        "Try:  cast balance <address> --rpc-url http://{}",
        handle.rpc_addr
    );

    std::future::pending::<()>().await;
}

/// Run one measurement campaign and print its summary.
///
/// Exits `1` on a fatal probe failure and `3` when the run completed but
/// found at least one provider mismatch — a distinct code, because a
/// mismatch is a **correctness defect** and a campaign script must be
/// able to tell it apart from "the probe itself broke".
async fn run_probe(cfg: ProbeConfig) {
    println!("RisePIR private eth_getBalance — client measurement probe");
    println!("  PIR transport:      {}", cfg.pir_url);
    println!(
        "  independent check:  {}",
        if cfg.no_confirm {
            "DISABLED (--no-confirm)".to_string()
        } else {
            cfg.confirm_url.clone()
        }
    );
    println!("  queries CSV:        {}", cfg.queries_csv.display());
    println!("  blocks CSV:         {}", cfg.blocks_csv.display());
    println!(
        "  schedule:           {} batches of {} every {}s, {}ms between trials, {}s lifetime",
        cfg.batches, cfg.batch_size, cfg.batch_interval_secs, cfg.trial_gap_ms, cfg.follow_secs
    );
    println!();
    println!("The PIR server is never sent the queried address: it sees only LWE query vectors,");
    println!("exactly as in `client` mode (hiding it holds against an honest-but-curious server).");
    if cfg.no_confirm {
        println!("--no-confirm is set, so the address reaches no network peer at all in any form.");
    } else {
        println!("The independent check is the one exception, and it is the point of the check:");
        println!(
            "each successful trial asks {} for eth_getBalance(address, block) in PLAINTEXT,",
            cfg.confirm_url
        );
        println!("after the trial's clock has stopped. That operator is deliberately a different");
        println!("one from the PIR server, so neither sees both halves. --no-confirm disables it.");
    }
    println!(
        "Neither CSV ever records the address or the balance — only `found`, `provider_match`"
    );
    println!("and `provider_hex_match`, one bit each.");
    println!();

    let mismatches = match probe::run(cfg).await {
        Ok(summary) => {
            probe::print_summary(&summary);
            summary.provider_mismatched
        }
        Err(e) => {
            logln!("risepir-rpc probe: fatal: {e}");
            std::process::exit(1);
        }
    };
    if mismatches > 0 {
        std::process::exit(3);
    }
}

// ─── flag parsing (hand-rolled; see the Stage-0.4 note in git history) ──

fn parse_mock(args: &[String]) -> DemoConfig {
    let mut cfg = DemoConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain-id" => cfg.chain_id = parse_next(args, &mut i, "--chain-id"),
            "--rpc-port" => cfg.rpc_port = parse_next(args, &mut i, "--rpc-port"),
            "--pir-port" => cfg.pir_port = parse_next(args, &mut i, "--pir-port"),
            "--bind" => cfg.bind = parse_next(args, &mut i, "--bind"),
            "--proxy-upstream" => {
                cfg.proxy_upstream = Some(next_value(args, &mut i, "--proxy-upstream"))
            }
            "--allow-host" => {
                let v = next_value(args, &mut i, "--allow-host");
                cfg.rpc_guard
                    .add_allow_host(&v)
                    .unwrap_or_else(|e| bad_value("--allow-host", &v, &e));
            }
            "--allow-origin" => {
                let v = next_value(args, &mut i, "--allow-origin");
                cfg.rpc_guard
                    .add_allow_origin(&v)
                    .unwrap_or_else(|e| bad_value("--allow-origin", &v, &e));
            }
            "--web" => cfg.web_dir = Some(next_value(args, &mut i, "--web").into()),
            "--answer-timing-header" => {
                cfg.answer_timing_header = true;
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => unknown(other),
        }
    }
    cfg
}

fn parse_client(args: &[String]) -> FrontConfig {
    let mut cfg = FrontConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pir-url" => cfg.pir_url = next_value(args, &mut i, "--pir-url"),
            "--rpc-port" => cfg.rpc_port = parse_next(args, &mut i, "--rpc-port"),
            "--bind" => cfg.bind = parse_next(args, &mut i, "--bind"),
            "--chain-id" => cfg.chain_id = parse_next(args, &mut i, "--chain-id"),
            "--proxy-upstream" => {
                cfg.proxy_upstream = Some(next_value(args, &mut i, "--proxy-upstream"))
            }
            "--allow-host" => {
                let v = next_value(args, &mut i, "--allow-host");
                cfg.rpc_guard
                    .add_allow_host(&v)
                    .unwrap_or_else(|e| bad_value("--allow-host", &v, &e));
            }
            "--allow-origin" => {
                let v = next_value(args, &mut i, "--allow-origin");
                cfg.rpc_guard
                    .add_allow_origin(&v)
                    .unwrap_or_else(|e| bad_value("--allow-origin", &v, &e));
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => unknown(other),
        }
    }
    cfg
}

/// `risepir-rpc probe` — the client-side measurement probe
/// ([`risepir_rpc::probe`]).
///
/// `--resolve` is repeatable (one override per host); every other flag
/// is last-wins, like the rest of this parser.
fn parse_probe(args: &[String]) -> ProbeConfig {
    let mut cfg = ProbeConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pir-url" => cfg.pir_url = next_value(args, &mut i, "--pir-url"),
            "--confirm-url" => cfg.confirm_url = next_value(args, &mut i, "--confirm-url"),
            "--no-confirm" => {
                cfg.no_confirm = true;
                i += 1;
            }
            "--resolve" => {
                let raw = next_value(args, &mut i, "--resolve");
                match ResolveOverride::parse(&raw) {
                    Ok(r) => cfg.resolve.push(r),
                    Err(e) => {
                        eprintln!("risepir-rpc: {e}");
                        std::process::exit(2);
                    }
                }
            }
            "--queries-csv" => cfg.queries_csv = next_value(args, &mut i, "--queries-csv").into(),
            "--blocks-csv" => cfg.blocks_csv = next_value(args, &mut i, "--blocks-csv").into(),
            "--addresses-file" => {
                cfg.addresses_file = Some(next_value(args, &mut i, "--addresses-file").into())
            }
            "--batch-size" => cfg.batch_size = parse_next(args, &mut i, "--batch-size"),
            "--batches" => cfg.batches = parse_next(args, &mut i, "--batches"),
            "--batch-interval-secs" => {
                cfg.batch_interval_secs = parse_next(args, &mut i, "--batch-interval-secs")
            }
            "--trial-gap-ms" => cfg.trial_gap_ms = parse_next(args, &mut i, "--trial-gap-ms"),
            "--follow-secs" => cfg.follow_secs = parse_next(args, &mut i, "--follow-secs"),
            "--poll-secs" => cfg.poll_secs = parse_next(args, &mut i, "--poll-secs"),
            "--absent-fraction" => {
                cfg.absent_fraction = parse_next(args, &mut i, "--absent-fraction");
                if !(0.0..=1.0).contains(&cfg.absent_fraction) {
                    eprintln!("risepir-rpc: --absent-fraction must be in [0, 1]");
                    std::process::exit(2);
                }
            }
            "--rss-every" => cfg.rss_every = parse_next(args, &mut i, "--rss-every"),
            "--chain-id" => cfg.chain_id = parse_next(args, &mut i, "--chain-id"),
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => unknown(other),
        }
    }
    cfg
}

fn parse_mainnet(args: &[String]) -> MainnetConfig {
    let mut cfg = MainnetConfig::default();
    // `--feed-url` is repeatable and ordered. The first occurrence
    // *replaces* the built-in list rather than appending to it — an
    // operator naming their own endpoint must not silently keep ours
    // ahead of or behind it — and subsequent occurrences append, building
    // the fallback chain left to right.
    let mut feed_url_seen = false;
    // Tracked separately from `cfg.save_interval_secs` itself so the
    // default can be resolved *after* every flag has been read (ADR-0037):
    // the effective default depends on where `cfg.journal_restore` ends
    // up, and that flag may appear before or after `--save-interval` on
    // the command line — resolving eagerly would make the two flags'
    // relative order matter, which they must not.
    let mut save_interval_explicit = false;
    // `--refresh-url` (ADR-0040) follows the identical replace-then-append
    // convention as `--feed-url` above, for the identical reason.
    let mut refresh_url_seen = false;
    let mut state_key_file: Option<std::path::PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--snapshot" => cfg
                .snapshot
                .push(next_value(args, &mut i, "--snapshot").into()),
            "--snapshot-block" => {
                cfg.snapshot_block = Some(parse_next(args, &mut i, "--snapshot-block"))
            }
            "--snapshot-accounts" => {
                cfg.snapshot_accounts = Some(parse_next(args, &mut i, "--snapshot-accounts"))
            }
            "--snapshot-rewind" => {
                cfg.snapshot_rewind = parse_next(args, &mut i, "--snapshot-rewind")
            }
            "--snapshot-audit-samples" => {
                cfg.snapshot_audit_samples = parse_next(args, &mut i, "--snapshot-audit-samples")
            }
            "--hard-refresh" => {
                cfg.hard_refresh = Some(next_value(args, &mut i, "--hard-refresh").into())
            }
            "--refresh-url" => {
                let url = next_value(args, &mut i, "--refresh-url");
                if !refresh_url_seen {
                    cfg.refresh_urls.clear();
                    refresh_url_seen = true;
                }
                cfg.refresh_urls.push(url);
            }
            "--state" => cfg.state = Some(next_value(args, &mut i, "--state").into()),
            "--state-key-file" => {
                state_key_file = Some(next_value(args, &mut i, "--state-key-file").into())
            }
            "--save-interval" => {
                cfg.save_interval_secs = parse_next(args, &mut i, "--save-interval");
                save_interval_explicit = true;
            }
            "--journal-restore" => {
                // Kept accepted, and bare — a no-op now that this is the
                // default (ADR-0037) — for scripts that already pass it
                // and for operators who want to say so explicitly.
                cfg.journal_restore = true;
                i += 1;
            }
            "--no-journal-restore" => {
                cfg.journal_restore = false;
                i += 1;
            }
            "--partial" => {
                cfg.partial = true;
                i += 1;
            }
            "--partial-capacity" => {
                cfg.partial_capacity = parse_next(args, &mut i, "--partial-capacity")
            }
            "--feed-url" => {
                let url = next_value(args, &mut i, "--feed-url");
                if !feed_url_seen {
                    cfg.feed_urls.clear();
                    feed_url_seen = true;
                }
                cfg.feed_urls.push(url);
            }
            "--confirm-url" => cfg.confirm_url = next_value(args, &mut i, "--confirm-url"),
            "--rpc-port" => cfg.rpc_port = parse_next(args, &mut i, "--rpc-port"),
            "--pir-port" => cfg.pir_port = parse_next(args, &mut i, "--pir-port"),
            "--bind" => cfg.bind = parse_next(args, &mut i, "--bind"),
            "--proxy-upstream" => {
                cfg.proxy_upstream = Some(next_value(args, &mut i, "--proxy-upstream"))
            }
            "--allow-host" => {
                let v = next_value(args, &mut i, "--allow-host");
                cfg.rpc_guard
                    .add_allow_host(&v)
                    .unwrap_or_else(|e| bad_value("--allow-host", &v, &e));
            }
            "--allow-origin" => {
                let v = next_value(args, &mut i, "--allow-origin");
                cfg.rpc_guard
                    .add_allow_origin(&v)
                    .unwrap_or_else(|e| bad_value("--allow-origin", &v, &e));
            }
            "--prefetch" => {
                cfg.prefetch = parse_next(args, &mut i, "--prefetch");
                // 0 would be a follow loop that fetches nothing; above the
                // cap is a request storm against someone else's keyless
                // endpoint (ADR-0047, ADR-0024). Both are refused by name
                // rather than silently clamped — an operator who typed a
                // number should learn it was not the number used.
                if cfg.prefetch == 0 {
                    eprintln!(
                        "risepir-rpc: --prefetch must be >= 1 (1 = one block fetched at a time, the default)"
                    );
                    std::process::exit(2);
                }
                if cfg.prefetch > mainnet::MAX_PREFETCH {
                    eprintln!(
                        "risepir-rpc: --prefetch must be <= {} (it bounds concurrent requests to the feed provider)",
                        mainnet::MAX_PREFETCH
                    );
                    std::process::exit(2);
                }
            }
            "--reconcile-every" => {
                cfg.reconcile_every = parse_next(args, &mut i, "--reconcile-every")
            }
            "--reconcile-samples" => {
                cfg.reconcile_samples = parse_next(args, &mut i, "--reconcile-samples");
                // 0 would make every non-empty block a zero-attempt "Dark"
                // checkpoint (violating that variant's own >= 1 invariant)
                // and escalate a false "provider unavailable" CRITICAL at
                // the threshold — refuse it and name the real off switch.
                if cfg.reconcile_samples == 0 {
                    eprintln!(
                        "risepir-rpc: --reconcile-samples must be >= 1; to disable reconciliation use --reconcile-every 0"
                    );
                    std::process::exit(2);
                }
            }
            "--lwe-dim" => cfg.lwe_dim = Some(parse_next(args, &mut i, "--lwe-dim")),
            "--web" => cfg.web_dir = Some(next_value(args, &mut i, "--web").into()),
            "--block-metrics-csv" => {
                cfg.block_metrics_csv = Some(next_value(args, &mut i, "--block-metrics-csv").into())
            }
            "--answer-timing-header" => {
                cfg.answer_timing_header = true;
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => unknown(other),
        }
    }
    // Resolve --save-interval's default only now that every flag has been
    // read (ADR-0037): --journal-restore/--no-journal-restore may have
    // appeared before or after --save-interval, in either order, with
    // identical results either way. An explicit --save-interval always
    // wins over the default, whichever way --journal-restore ended up.
    cfg.state_key = resolve_state_key(state_key_file);
    cfg.save_interval_explicit = save_interval_explicit;
    if !save_interval_explicit {
        cfg.save_interval_secs = if cfg.journal_restore { 21_600 } else { 1_800 };
    }
    cfg
}

/// Flags for `risepir-rpc time-setup` (C13) — see [`risepir_rpc::time_setup::run`].
struct TimeSetupConfig {
    state: std::path::PathBuf,
    out: Option<std::path::PathBuf>,
    key: Option<StateKey>,
}

/// The environment variable that names the state key file when
/// `--state-key-file` is not given (ADR-0069). The key itself is never taken
/// from the command line or the environment: argv shows up in `ps` and shell
/// history, so only a *path* can be passed.
const STATE_KEY_ENV: &str = "RISEPIR_STATE_KEY_FILE";

/// Loads the state key named by `flag`, else by [`STATE_KEY_ENV`] (an empty
/// value counts as unset), or exits with a usage error: a key file that is
/// unreadable, the wrong length or group/world-accessible is never ignored,
/// since ignoring it would silently run unauthenticated.
fn resolve_state_key(flag: Option<std::path::PathBuf>) -> Option<StateKey> {
    let path = flag.or_else(|| {
        std::env::var_os(STATE_KEY_ENV)
            .filter(|v| !v.is_empty())
            .map(Into::into)
    })?;
    match StateKey::from_file(&path) {
        Ok(k) => Some(k),
        Err(e) => {
            eprintln!("risepir-rpc: {e}");
            std::process::exit(2);
        }
    }
}

/// `state-sign` / `state-verify` flags: `--state`, the key file (also
/// accepted as `--key-file`), and for verify `--journal`.
fn parse_state_tool(
    name: &str,
    args: &[String],
    allow_journal: bool,
) -> (std::path::PathBuf, StateKey, bool) {
    let mut state = None;
    let mut key_file = None;
    let mut journal = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state = Some(next_value(args, &mut i, "--state").into()),
            "--state-key-file" | "--key-file" => {
                key_file = Some(next_value(args, &mut i, "--state-key-file").into())
            }
            "--journal" if allow_journal => {
                journal = true;
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => unknown(other),
        }
    }
    let Some(state) = state else {
        eprintln!("risepir-rpc {name}: --state <file> is required");
        std::process::exit(2);
    };
    let Some(key) = resolve_state_key(key_file) else {
        eprintln!(
            "risepir-rpc {name}: a key file is required (--state-key-file <path> or ${STATE_KEY_ENV})"
        );
        std::process::exit(2);
    };
    (state, key, journal)
}

fn run_state_sign(args: &[String]) -> i32 {
    let (state, key, _) = parse_state_tool("state-sign", args, false);
    match risepir_rpc::state_mac::sign_all(&key, &state) {
        Ok(r) => {
            println!(
                "signed {}: {} bytes, xxh3 {:016x}, HMAC {}; quarantine sidecar authenticated ({} \
                 key(s))",
                state.display(),
                r.entry.len,
                r.entry.xxh3,
                r.entry
                    .mac
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                r.quarantined
            );
            0
        }
        Err(e) => {
            eprintln!("risepir-rpc state-sign: fatal: {e}");
            1
        }
    }
}

fn run_state_verify(args: &[String]) -> i32 {
    let (state, key, journal) = parse_state_tool("state-verify", args, true);
    match risepir_rpc::state_mac::verify_all(&key, &state, journal) {
        Ok(r) => {
            println!(
                "OK {}: {} bytes, xxh3 {:016x}, HMAC verified; quarantine sidecar verified ({} \
                 key(s))",
                state.display(),
                r.entry.len,
                r.entry.xxh3,
                r.quarantined
            );
            if let Some(j) = r.journal {
                println!(
                    "OK journal: {} record(s) from block {}, every tag verified, bound to this state file",
                    j.records, j.base_block
                );
            } else if journal {
                println!("journal: none present");
            }
            0
        }
        Err(e) => {
            eprintln!("risepir-rpc state-verify: FAILED: {e}");
            1
        }
    }
}

fn parse_time_setup(args: &[String]) -> TimeSetupConfig {
    let mut state = None;
    let mut out = None;
    let mut key_file = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state = Some(next_value(args, &mut i, "--state").into()),
            "--out" => out = Some(next_value(args, &mut i, "--out").into()),
            "--state-key-file" => {
                key_file = Some(next_value(args, &mut i, "--state-key-file").into())
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => unknown(other),
        }
    }
    let Some(state) = state else {
        eprintln!("risepir-rpc time-setup: --state <file> is required");
        print_usage();
        std::process::exit(2);
    };
    TimeSetupConfig {
        state,
        out,
        key: resolve_state_key(key_file),
    }
}

/// Reads and parses the value following flag `name`, advancing past both.
fn parse_next<T: std::str::FromStr>(args: &[String], i: &mut usize, name: &str) -> T {
    let v = next_value(args, i, name);
    v.parse().unwrap_or_else(|_| {
        eprintln!("risepir-rpc: {name} got an unparseable value {v:?}");
        std::process::exit(2);
    })
}

/// Reads the value following flag `name` (i.e. `args[*i + 1]`), advancing
/// `*i` past both the flag and its value — or exits with a usage error.
fn next_value(args: &[String], i: &mut usize, name: &str) -> String {
    let Some(v) = args.get(*i + 1) else {
        eprintln!("risepir-rpc: {name} requires a value");
        std::process::exit(2);
    };
    let v = v.clone();
    *i += 2;
    v
}

fn bad_value(flag: &str, value: &str, why: &str) -> ! {
    eprintln!("risepir-rpc: {flag} {value:?}: {why}");
    std::process::exit(2);
}

fn unknown(flag: &str) -> ! {
    eprintln!("risepir-rpc: unknown argument: {flag}");
    print_usage();
    std::process::exit(2);
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  risepir-rpc mock    [--chain-id <u64>] [--rpc-port <u16>] [--pir-port <u16>] [--bind <ip>] [--proxy-upstream <url>]");
    eprintln!("                      [--allow-host <name>]... [--allow-origin <origin>]...");
    eprintln!("                      [--web <dir>] [--answer-timing-header]");
    eprintln!("  risepir-rpc mainnet [--snapshot <csv[.gz]>]... [--snapshot-block <N>] [--snapshot-accounts <N>]");
    eprintln!("                      [--snapshot-rewind <N>] [--snapshot-audit-samples <N>]");
    eprintln!("                      [--hard-refresh <file>] [--refresh-url <url>]...");
    eprintln!(
        "                      [--state <file>] [--state-key-file <path>] [--save-interval <secs>]"
    );
    eprintln!("                      [--journal-restore] [--no-journal-restore]");
    eprintln!("                      [--partial] [--partial-capacity <N>]");
    eprintln!("                      [--feed-url <url>]... [--confirm-url <url>]");
    eprintln!("                      [--rpc-port <u16>] [--pir-port <u16>] [--bind <ip>] [--proxy-upstream <url>]");
    eprintln!("                      [--allow-host <name>]... [--allow-origin <origin>]...");
    eprintln!("                      [--prefetch <k>]");
    eprintln!("                      [--reconcile-every <blocks>] [--reconcile-samples <N>] [--lwe-dim <N>] [--web <dir>]");
    eprintln!("                      [--block-metrics-csv <path>] [--answer-timing-header]");
    eprintln!(
        "  risepir-rpc client  --pir-url <http://server:8645> [--rpc-port <u16>] [--bind <ip>]"
    );
    eprintln!("                      [--chain-id <u64>] [--proxy-upstream <url>]");
    eprintln!("                      [--allow-host <name>]... [--allow-origin <origin>]...");
    eprintln!(
        "  risepir-rpc time-setup --state <file> [--state-key-file <path>] [--out <json-path>]"
    );
    eprintln!("  risepir-rpc state-sign   --state <file> --state-key-file <path>");
    eprintln!("  risepir-rpc state-verify --state <file> --state-key-file <path> [--journal]");
    eprintln!("  risepir-rpc probe   --pir-url <url> --queries-csv <path> --blocks-csv <path>");
    eprintln!(
        "                      [--confirm-url <url>] [--no-confirm] [--resolve <host:port:ip>]..."
    );
    eprintln!("                      [--addresses-file <path>] [--batch-size <n>] [--batches <k>]");
    eprintln!("                      [--batch-interval-secs <s>] [--trial-gap-ms <ms>]");
    eprintln!(
        "                      [--follow-secs <s>] [--poll-secs <s>] [--absent-fraction <f>]"
    );
    eprintln!("                      [--rss-every <n>] [--chain-id <u64>]");
    eprintln!();
    eprintln!(
        "mainnet needs one data source: --snapshot (+ --snapshot-block), --state, or --partial."
    );
    eprintln!(
        "--state-key-file (or ${STATE_KEY_ENV}) names a file of 64 hex characters, mode 0400/0600:"
    );
    eprintln!(
        "state, journal and quarantine sidecar are then authenticated by HMAC-SHA256 (ADR-0069);"
    );
    eprintln!(
        "a file without a valid tag is refused. The key is never accepted on the command line."
    );
    eprintln!(
        "state-sign authenticates an existing set once (server stopped); state-verify checks a"
    );
    eprintln!("transferred set before starting.");
    eprintln!(
        "--state also always writes a <state>.journal delta sidecar once a first full save exists"
    );
    eprintln!("(ADR-0026): one small per-block delta, appended and fsynced as each block applies.");
    eprintln!(
        "--journal-restore (default ON, ADR-0037) replays it at startup, resuming above the last"
    );
    eprintln!(
        "full save instead of at it; --no-journal-restore turns that off, falling back to only"
    );
    eprintln!(
        "*scanning* and reporting the journal (`journal intact: N records ...`, the original"
    );
    eprintln!(
        "ADR-0026 soak signal) without replaying it. --journal-restore itself stays accepted as a"
    );
    eprintln!("bare flag — a no-op now that it is the default — for scripts and explicitness.");
    eprintln!(
        "--save-interval (0 = off) bounds how far the --state file can fall behind the running"
    );
    eprintln!(
        "server: the follow loop rewrites it that many seconds after the previous save finished."
    );
    eprintln!(
        "Its default is coupled to --journal-restore (ADR-0037): 21600 (6h) when restore is on,"
    );
    eprintln!(
        "since the journal then bounds an ungraceful kill's replay cost, not the full save; 1800"
    );
    eprintln!(
        "(30 min, ADR-0025) when restore is off, since the full save is what bounds it there. An"
    );
    eprintln!("explicit --save-interval always wins over either default.");
    eprintln!(
        "--snapshot-rewind (default 2000, 0 disables) treats the snapshot as exact N blocks before"
    );
    eprintln!(
        "--snapshot-block instead of exactly at it, so the ordinary replay re-derives the rewind"
    );
    eprintln!(
        "window from the chain's own absolute post-state (ADR-0040) — narrows the boundary error,"
    );
    eprintln!(
        "does not close it, and does not fix relative withdrawal credits (--hard-refresh does)."
    );
    eprintln!(
        "--snapshot-audit-samples (default 512, 0 disables) reservoir-samples that many addresses"
    );
    eprintln!(
        "during ingest and verifies them against --refresh-url's quorum after setup, reporting a"
    );
    eprintln!("measured disagreement rate (with a Wilson 95% CI) instead of assuming the export is exact.");
    eprintln!("--hard-refresh <file> quorum-verifies a newline-delimited address list against --refresh-url");
    eprintln!(
        "(repeatable; default two independent providers) and corrects the store only where every"
    );
    eprintln!("configured provider agrees on a value differing from what is stored — runs in the background,");
    eprintln!("never blocking serving or following; corrections drain into blocks 2000 at a time (ADR-0040).");
    eprintln!(
        "--reconcile-every <N> (default 8; 0 = off) is a MEAN interval (ADR-0059): every applied block"
    );
    eprintln!(
        "independently runs a checkpoint with probability 1/N, so the checked blocks are unpredictable"
    );
    eprintln!(
        "(1 = every block). --reconcile-samples <K> (default 2) accounts are drawn uniformly from the"
    );
    eprintln!(
        "block's touched set, plus one withdrawal recipient on a complete set, and compared with"
    );
    eprintln!("--confirm-url at the same height; a confirmed mismatch halts the deployment.");
    eprintln!(
        "--prefetch <k> (default 1, max 32) fetches up to k blocks concurrently while applying them"
    );
    eprintln!(
        "in strictly increasing block order, never past finalized (ADR-0047) — a catch-up accelerator:"
    );
    eprintln!(
        "a replay waits ~1-2 s per block on the feed against a ~4 ms apply. 1 keeps the old call"
    );
    eprintln!(
        "sequence and retry semantics (a panicking fetch is now contained and retried, not fatal)."
    );
    eprintln!(
        "client runs the JSON-RPC front end + rewind client on THIS machine against a remote"
    );
    eprintln!(
        "PIR server (started with --bind 0.0.0.0) — the queried address is never sent in the clear."
    );
    eprintln!(
        "--web <dir> serves the browser front end (ADR-0019) on the PIR port: the same rewind"
    );
    eprintln!("client, compiled to wasm and running in the page, so the address is not sent in the clear.");
    eprintln!("Build its wasm first: cargo run -p xtask --release -- web");
    eprintln!(
        "--block-metrics-csv <path> (mainnet, off by default) appends one row per applied block"
    );
    eprintln!("to a CSV file (mutation counts, apply/store/fold/patch timings, delta bytes — see");
    eprintln!("crate::block_metrics_csv for the exact columns) — a measurement-campaign aid.");
    eprintln!(
        "--answer-timing-header (mock/mainnet, off by default) adds x-risepir-answer-compute-ns"
    );
    eprintln!("and x-risepir-answer-handler-ns response headers to POST /answer; both are");
    eprintln!("data-independent by construction (ADR-0039's timing-side-channel analysis).");
    eprintln!(
        "time-setup loads --state exactly like mainnet does, times a full PIR setup recompute over"
    );
    eprintln!(
        "it (C13, setup_seconds), and exactly reproduces the persisted hints from the persisted"
    );
    eprintln!(
        "seed and the store's cells, asserting byte-for-byte equality against what is actually"
    );
    eprintln!(
        "persisted (persisted_hints_exact_match, exits non-zero if false) — see time_setup's own"
    );
    eprintln!("module docs for the full derivation and the two (non-gating) decode diagnostics.");
    eprintln!(
        "probe runs ONE long-lived product session against a deployment and measures it from"
    );
    eprintln!(
        "the client: end-to-end latency, query build, wire time, server-reported answer time,"
    );
    eprintln!(
        "decode broken into ADR-0003's four rewind steps, bytes each way, per-block delta cost,"
    );
    eprintln!(
        "hint size, and client RSS — with every trial's decoded balance compared byte-exactly"
    );
    eprintln!("against --confirm-url at the SAME explicit block height (never latest-vs-latest,");
    eprintln!("ADR-0007). The address never leaves the machine and never enters either CSV.");
    eprintln!("--resolve host:port:ip is curl-style DNS override (TLS validation stays ON), so a");
    eprintln!("deployment can be measured while its public DNS record still points elsewhere.");
    eprintln!(
        "--follow-secs is the run's total lifetime: no new batch starts after it and following"
    );
    eprintln!(
        "ends at it, but a batch already in flight always finishes, so --follow-secs 0 means"
    );
    eprintln!("\"run the batches back to back, do not follow\" rather than \"do nothing\".");
    eprintln!("Exit 3 means the run finished but at least one answer disagreed with the provider.");
    eprintln!("See docs/deploy.md for the full runbook.");
}

/// `scheme://host[:port]` of an operator-supplied URL: userinfo, path and
/// query are dropped, because API keys live there (`https://user:pw@host/v3/KEY`).
/// An input that is not `scheme://...` is not echoed at all (ADR-0067).
fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<unparseable URL>".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    format!("{scheme}://{host}")
}

/// The loud, multi-line startup warning `docs/plan.md` ADR-0012 requires
/// whenever `--proxy-upstream` is set: this is the one configuration that
/// makes this deployment leak exactly the information PIR exists to hide,
/// so the trade must be impossible to miss at the moment it is taken.
fn print_proxy_warning(url: &str) {
    eprintln!("################################################################");
    eprintln!("# WARNING: --proxy-upstream is set to: {}", redact_url(url));
    eprintln!("#");
    eprintln!("# Every JSON-RPC method OTHER than eth_getBalance / eth_chainId /");
    eprintln!("# net_version / eth_blockNumber will now be forwarded VERBATIM to");
    eprintln!("# that upstream node. This LEAKS exactly the information private");
    eprintln!("# eth_getBalance exists to hide: e.g. eth_call / eth_getLogs /");
    eprintln!("# eth_sendRawTransaction reveal to the upstream operator which");
    eprintln!("# account(s) you are interested in.");
    eprintln!("#");
    eprintln!("# eth_getBalance itself always stays private, proxy or not.");
    eprintln!("#");
    eprintln!("# Only run with --proxy-upstream if you understand and accept");
    eprintln!("# this trade-off (docs/plan.md ADR-0012).");
    eprintln!("################################################################");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    /// The startup banner must never carry an API key (#73, ADR-0067).
    #[test]
    fn redact_url_keeps_only_scheme_and_host() {
        assert_eq!(
            redact_url("https://user:pw@host/v3/KEY?x=1"),
            "https://host"
        );
        assert_eq!(
            redact_url("https://eth.example/v3/KEY"),
            "https://eth.example"
        );
        assert_eq!(redact_url("http://127.0.0.1:8545"), "http://127.0.0.1:8545");
        assert_eq!(redact_url("https://host?apikey=KEY"), "https://host");
        assert_eq!(redact_url("https://host#KEY"), "https://host");
        assert_eq!(redact_url("https://a@b@host/x@y"), "https://host");
        assert_eq!(redact_url("not-a-url-KEY"), "<unparseable URL>");
    }

    #[test]
    fn allow_flags_are_repeatable_and_reach_the_guard() {
        let cfg = parse_client(&args(&[
            "--allow-host",
            "rpc.example",
            "--allow-host",
            "other.example",
            "--allow-origin",
            "http://localhost:3000",
        ]));
        assert_eq!(cfg.rpc_guard.allow_hosts, ["rpc.example", "other.example"]);
        assert_eq!(cfg.rpc_guard.allow_origins, ["http://localhost:3000"]);
        let cfg = parse_mock(&args(&["--allow-origin", "https://app.example"]));
        assert_eq!(cfg.rpc_guard.allow_origins, ["https://app.example"]);
        assert!(parse_mainnet(&args(&["--partial"]))
            .rpc_guard
            .allow_hosts
            .is_empty());
    }

    /// The built-in feed list is ordered and has a fallback: a lone
    /// endpoint wedges the follow loop permanently the first time a
    /// provider refuses one heavy block on a plan limit (see
    /// `RpcFeed::new_multi`).
    #[test]
    fn default_feed_list_is_ordered_with_a_fallback() {
        let cfg = parse_mainnet(&args(&["--partial"]));
        assert!(
            cfg.feed_urls.len() >= 2,
            "a single default endpoint is a permanent single point of failure"
        );
        assert_eq!(
            cfg.feed_urls[0], "https://eth.drpc.org",
            "primary must stay dRPC"
        );
    }

    /// One `--feed-url` must *replace* the built-ins, not prepend to or
    /// append to them: an operator naming an endpoint gets exactly that
    /// endpoint, with no surprise third party still in the chain.
    #[test]
    fn one_feed_url_replaces_the_defaults() {
        let cfg = parse_mainnet(&args(&[
            "--partial",
            "--feed-url",
            "https://example.test/rpc",
        ]));
        assert_eq!(cfg.feed_urls, vec!["https://example.test/rpc".to_string()]);
    }

    /// Repeats build the fallback chain left to right.
    #[test]
    fn repeated_feed_urls_build_the_chain_in_order() {
        let cfg = parse_mainnet(&args(&[
            "--partial",
            "--feed-url",
            "https://a.test",
            "--feed-url",
            "https://b.test",
            "--feed-url",
            "https://c.test",
        ]));
        assert_eq!(
            cfg.feed_urls,
            vec![
                "https://a.test".to_string(),
                "https://b.test".to_string(),
                "https://c.test".to_string()
            ]
        );
    }

    /// `--save-interval` parses explicit values, including the `0`
    /// (disable) sentinel — an accidental change here would silently
    /// reintroduce the unbounded-staleness behavior this flag exists to
    /// bound. What it defaults to when *omitted* is coupled to
    /// `--journal-restore` since ADR-0037 — see
    /// `save_interval_default_is_coupled_to_journal_restore_but_explicit_always_wins`.
    #[test]
    fn save_interval_parses_explicit_values_including_zero() {
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--save-interval", "60"])).save_interval_secs,
            60
        );
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--save-interval", "0"])).save_interval_secs,
            0
        );
    }

    /// `--journal-restore` is a bare flag, default **on** (ADR-0037 flips
    /// ADR-0026's original opt-in-behind-a-soak default now that the soak
    /// evidence has held up). Kept accepted — a no-op now — for scripts
    /// that already pass it and for explicitness.
    #[test]
    fn journal_restore_is_a_bare_flag_defaulting_on() {
        assert!(parse_mainnet(&args(&["--partial"])).journal_restore);
        assert!(parse_mainnet(&args(&["--partial", "--journal-restore"])).journal_restore);
        // Must not consume a following value as its own argument.
        let cfg = parse_mainnet(&args(&["--journal-restore", "--partial-capacity", "42"]));
        assert!(cfg.journal_restore);
        assert_eq!(cfg.partial_capacity, 42);
    }

    /// `--no-journal-restore` is the new off switch (ADR-0037) — also a
    /// bare flag, consuming no value, exactly like `--journal-restore`.
    #[test]
    fn no_journal_restore_is_a_bare_flag_that_turns_it_off() {
        assert!(!parse_mainnet(&args(&["--partial", "--no-journal-restore"])).journal_restore);
        // Must not consume a following value as its own argument either.
        let cfg = parse_mainnet(&args(&["--no-journal-restore", "--partial-capacity", "42"]));
        assert!(!cfg.journal_restore);
        assert_eq!(cfg.partial_capacity, 42);
    }

    /// `--save-interval`'s default is coupled to `--journal-restore`
    /// (ADR-0037): restore on (the new default) widens it to 6 h, since
    /// the journal — not the full save — now bounds replay after an
    /// ungraceful kill; restore off keeps ADR-0025's original 30 min. An
    /// explicit `--save-interval` always wins over either default, and
    /// the resolution must not depend on which of the two flags appears
    /// first on the command line. All four combinations pinned here.
    #[test]
    fn save_interval_default_is_coupled_to_journal_restore_but_explicit_always_wins() {
        // 1. journal-restore ON (default) + no explicit --save-interval -> 6h.
        let cfg = parse_mainnet(&args(&["--partial"]));
        assert!(cfg.journal_restore);
        assert!(!cfg.save_interval_explicit);
        assert_eq!(cfg.save_interval_secs, 21_600);

        // 2. journal-restore OFF + no explicit --save-interval -> 30 min.
        let cfg = parse_mainnet(&args(&["--partial", "--no-journal-restore"]));
        assert!(!cfg.journal_restore);
        assert!(!cfg.save_interval_explicit);
        assert_eq!(cfg.save_interval_secs, 1_800);

        // 3. journal-restore ON + explicit --save-interval -> explicit wins.
        let cfg = parse_mainnet(&args(&["--partial", "--save-interval", "300"]));
        assert!(cfg.journal_restore);
        assert!(cfg.save_interval_explicit);
        assert_eq!(cfg.save_interval_secs, 300);

        // 4. journal-restore OFF + explicit --save-interval -> explicit wins.
        let cfg = parse_mainnet(&args(&[
            "--partial",
            "--no-journal-restore",
            "--save-interval",
            "300",
        ]));
        assert!(!cfg.journal_restore);
        assert!(cfg.save_interval_explicit);
        assert_eq!(cfg.save_interval_secs, 300);

        // Order must not matter: --save-interval given *before*
        // --no-journal-restore must resolve identically to combination 4.
        let cfg = parse_mainnet(&args(&[
            "--partial",
            "--save-interval",
            "300",
            "--no-journal-restore",
        ]));
        assert!(!cfg.journal_restore);
        assert!(cfg.save_interval_explicit);
        assert_eq!(cfg.save_interval_secs, 300);
    }

    /// The repeatable flag must not have disturbed its neighbours.
    #[test]
    fn confirm_url_is_still_single_valued() {
        let cfg = parse_mainnet(&args(&[
            "--partial",
            "--feed-url",
            "https://a.test",
            "--confirm-url",
            "https://independent.test",
        ]));
        assert_eq!(cfg.confirm_url, "https://independent.test");
        assert_eq!(cfg.feed_urls, vec!["https://a.test".to_string()]);
    }

    // ── ADR-0040: --hard-refresh / --refresh-url / --snapshot-rewind /
    // --snapshot-audit-samples ──────────────────────────────────────────

    /// `--hard-refresh` is unset by default, and takes exactly one path
    /// value.
    #[test]
    fn hard_refresh_defaults_off_and_parses_a_path() {
        assert!(parse_mainnet(&args(&["--partial"])).hard_refresh.is_none());
        let cfg = parse_mainnet(&args(&["--partial", "--hard-refresh", "addresses.txt"]));
        assert_eq!(
            cfg.hard_refresh,
            Some(std::path::PathBuf::from("addresses.txt"))
        );
    }

    /// The built-in default is two distinct providers — the floor
    /// `hard_refresh::validate_refresh_urls` requires, satisfied without
    /// any flag at all.
    #[test]
    fn default_refresh_urls_are_two_distinct_providers() {
        let cfg = parse_mainnet(&args(&["--partial"]));
        assert_eq!(cfg.refresh_urls.len(), 2);
        assert_ne!(cfg.refresh_urls[0], cfg.refresh_urls[1]);
    }

    /// `--refresh-url` follows the identical replace-then-append
    /// convention `--feed-url` already established: the first occurrence
    /// replaces the built-in pair, later occurrences extend it.
    #[test]
    fn refresh_url_replaces_defaults_then_appends() {
        let cfg = parse_mainnet(&args(&["--partial", "--refresh-url", "https://a.test"]));
        assert_eq!(cfg.refresh_urls, vec!["https://a.test".to_string()]);

        let cfg = parse_mainnet(&args(&[
            "--partial",
            "--refresh-url",
            "https://a.test",
            "--refresh-url",
            "https://b.test",
        ]));
        assert_eq!(
            cfg.refresh_urls,
            vec!["https://a.test".to_string(), "https://b.test".to_string()]
        );
    }

    /// `--snapshot-rewind` parses and defaults to 2000 (ADR-0040) — an
    /// accidental `0` default would silently disable the mitigation.
    #[test]
    fn snapshot_rewind_parses_and_defaults_to_2000() {
        assert_eq!(parse_mainnet(&args(&["--partial"])).snapshot_rewind, 2_000);
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--snapshot-rewind", "500"])).snapshot_rewind,
            500
        );
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--snapshot-rewind", "0"])).snapshot_rewind,
            0
        );
    }

    // ── ADR-0059: --reconcile-every is a mean interval ──────────────────

    /// The defaults are the ADR-0059 budget (8 / 2), and `1` (every block) parses.
    #[test]
    fn reconcile_defaults_are_the_adr_0059_mean_interval() {
        let cfg = parse_mainnet(&args(&["--partial"]));
        assert_eq!((cfg.reconcile_every, cfg.reconcile_samples), (8, 2));
        let cfg = parse_mainnet(&args(&["--partial", "--reconcile-every", "1"]));
        assert_eq!(cfg.reconcile_every, 1);
    }

    // ── ADR-0047: --prefetch ────────────────────────────────────────────

    /// `--prefetch` defaults to **1** — the pre-ADR-0047 follow loop, one
    /// block fetched at a time. A default above 1 would silently change
    /// how every existing deployment talks to its feed provider, so this
    /// pins it: prefetching is opt-in.
    #[test]
    fn prefetch_defaults_to_one_and_parses_a_depth() {
        assert_eq!(parse_mainnet(&args(&["--partial"])).prefetch, 1);
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--prefetch", "8"])).prefetch,
            8
        );
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--prefetch", "32"])).prefetch,
            mainnet::MAX_PREFETCH
        );
    }

    /// The cap is a real bound on concurrent requests to a third party's
    /// keyless endpoint, so it lives next to the flag that has to respect
    /// it — an accidentally-huge `MAX_PREFETCH` is a request storm.
    #[test]
    fn prefetch_cap_is_small_enough_to_be_a_bound() {
        assert!((1..=32).contains(&mainnet::MAX_PREFETCH));
    }

    /// `--snapshot-audit-samples` parses and defaults to 512 (ADR-0040).
    #[test]
    fn snapshot_audit_samples_parses_and_defaults_to_512() {
        assert_eq!(
            parse_mainnet(&args(&["--partial"])).snapshot_audit_samples,
            512
        );
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--snapshot-audit-samples", "1000"]))
                .snapshot_audit_samples,
            1_000
        );
        assert_eq!(
            parse_mainnet(&args(&["--partial", "--snapshot-audit-samples", "0"]))
                .snapshot_audit_samples,
            0
        );
    }
}
