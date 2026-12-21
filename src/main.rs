mod blake3_raw;
mod check;
mod config;
mod nodes;
mod reality;
mod tproxy;
mod udp;
mod vision;
mod vless;
mod vless_enc;

use check::{probe_node, probe_nodes_concurrent, CheckOutcome, DEFAULT_CHECK_TARGET, DEFAULT_CHECK_TIMEOUT_SECS};
use config::Config;
use nodes::{parse_vless_uris, NodeStore, DEFAULT_NODES_PATH};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use vless_enc::{connect_transport, VlessEncClient};

const DEFAULT_CONFIG_PATH: &str = "/etc/mini-vless/config.toml";
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:10800";
const DEFAULT_UDP_LISTEN_ADDR: &str = "0.0.0.0:10801";
const MAX_CONCURRENT_CONNS: usize = 2048;

enum CliAction {
    Run {
        config_path: String,
    },
    ImportLegacy {
        uri: String,
        output_path: String,
        listen: String,
        udp_listen: String,
        workers: usize,
    },
    Import {
        uri: String,
        config_path: String,
        nodes_path: String,
        replace: bool,
        activate_first: bool,
        custom_name: Option<String>,
        listen: Option<String>,
        udp_listen: Option<String>,
        workers: Option<usize>,
    },
    List {
        config_path: String,
        nodes_path: String,
    },
    Use {
        selector: String,
        config_path: String,
        nodes_path: String,
    },
    Remove {
        selector: String,
        config_path: String,
        nodes_path: String,
    },
    Check {
        selector: Option<String>,
        check_all: bool,
        config_path: String,
        nodes_path: String,
        target: SocketAddr,
        timeout_secs: u64,
    },
}

fn print_usage() {
    eprintln!(
        "mini-vless {}\n\
         Usage:\n  \
           mini-vless [-c <config.toml>]\n  \
           mini-vless import <vless://...|file|-> [--replace|-r|--overwrite] [--use|-u] [--name <name>] [--nodes <nodes.toml>] [-c <config.toml>]\n  \
           mini-vless list [--nodes <nodes.toml>] [-c <config.toml>]\n  \
           mini-vless use <index|name> [--nodes <nodes.toml>] [-c <config.toml>]\n  \
           mini-vless remove <index|name> [--nodes <nodes.toml>] [-c <config.toml>]\n  \
           mini-vless check [index|name|all] [--all|-a] [--timeout <secs>] [--target <ip:port>] [--nodes <nodes.toml>] [-c <config.toml>]\n  \
           mini-vless --from-uri <vless://...|file|-> [-o <config.toml|->] [--listen <addr:port>] [--udp-listen <addr:port>] [--workers <n>]\n  \
           mini-vless [-h] [-v]",
        env!("CARGO_PKG_VERSION")
    );
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, i32> {
    args.next().ok_or_else(|| {
        eprintln!("missing value after {flag}");
        2
    })
}

fn parse_import_cmd(args: &mut impl Iterator<Item = String>) -> Result<CliAction, i32> {
    let mut uri: Option<String> = None;
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut nodes_path = DEFAULT_NODES_PATH.to_string();
    let mut replace = false;
    let mut activate_first = false;
    let mut custom_name: Option<String> = None;
    let mut listen: Option<String> = None;
    let mut udp_listen: Option<String> = None;
    let mut workers: Option<usize> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--replace" | "-r" | "--overwrite" => replace = true,
            "--use" | "-u" => activate_first = true,
            "--name" => custom_name = Some(next_arg(args, &arg)?),
            "--nodes" => nodes_path = next_arg(args, &arg)?,
            "-c" | "--config" | "-o" | "--output" => config_path = next_arg(args, &arg)?,
            "--listen" => listen = Some(next_arg(args, &arg)?),
            "--udp-listen" => udp_listen = Some(next_arg(args, &arg)?),
            "--workers" => {
                let val = next_arg(args, &arg)?;
                let n: usize = val.parse().map_err(|_| {
                    eprintln!("invalid --workers value: {val}");
                    2
                })?;
                workers = Some(n);
            }
            "-h" | "--help" => {
                print_usage();
                return Err(0);
            }
            "-" => {
                if uri.is_some() {
                    eprintln!("unexpected extra argument: -");
                    return Err(2);
                }
                uri = Some("-".to_string());
            }
            other if other.starts_with('-') => {
                eprintln!("unknown import option: {other}");
                print_usage();
                return Err(2);
            }
            positional => {
                if uri.is_some() {
                    eprintln!("unexpected extra argument: {positional}");
                    return Err(2);
                }
                uri = Some(positional.to_string());
            }
        }
    }

    let uri = uri.ok_or_else(|| {
        eprintln!("Usage: mini-vless import <vless://...|file|-> [--replace] [--use] [--name <name>]");
        2
    })?;

    Ok(CliAction::Import {
        uri,
        config_path,
        nodes_path,
        replace,
        activate_first,
        custom_name,
        listen,
        udp_listen,
        workers,
    })
}

fn parse_nodes_only_cmd(
    args: &mut impl Iterator<Item = String>,
    usage: &str,
) -> Result<(String, String), i32> {
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut nodes_path = DEFAULT_NODES_PATH.to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--nodes" => nodes_path = next_arg(args, &arg)?,
            "-c" | "--config" => config_path = next_arg(args, &arg)?,
            "-h" | "--help" => {
                eprintln!("{usage}");
                return Err(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                eprintln!("{usage}");
                return Err(2);
            }
        }
    }
    Ok((config_path, nodes_path))
}

fn parse_selector_cmd(
    args: &mut impl Iterator<Item = String>,
    usage: &str,
) -> Result<(String, String, String), i32> {
    let mut selector: Option<String> = None;
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut nodes_path = DEFAULT_NODES_PATH.to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--nodes" => nodes_path = next_arg(args, &arg)?,
            "-c" | "--config" => config_path = next_arg(args, &arg)?,
            "-h" | "--help" => {
                eprintln!("{usage}");
                return Err(0);
            }
            other if other.starts_with('-') => {
                eprintln!("unknown option: {other}");
                eprintln!("{usage}");
                return Err(2);
            }
            pos => {
                if selector.is_some() {
                    eprintln!("unexpected extra argument: {pos}");
                    return Err(2);
                }
                selector = Some(pos.to_string());
            }
        }
    }
    let selector = selector.ok_or_else(|| {
        eprintln!("{usage}");
        2
    })?;
    Ok((selector, config_path, nodes_path))
}

fn parse_check_cmd(args: &mut impl Iterator<Item = String>) -> Result<CliAction, i32> {
    let mut selector: Option<String> = None;
    let mut check_all = false;
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut nodes_path = DEFAULT_NODES_PATH.to_string();
    let mut target_str = DEFAULT_CHECK_TARGET.to_string();
    let mut timeout_secs = DEFAULT_CHECK_TIMEOUT_SECS;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--all" | "-a" => check_all = true,
            "--nodes" => nodes_path = next_arg(args, &arg)?,
            "-c" | "--config" => config_path = next_arg(args, &arg)?,
            "--target" => target_str = next_arg(args, &arg)?,
            "--timeout" => {
                let val = next_arg(args, &arg)?;
                timeout_secs = val.parse().map_err(|_| {
                    eprintln!("invalid --timeout value: {val}");
                    2
                })?;
                if timeout_secs == 0 {
                    eprintln!("--timeout must be >= 1");
                    return Err(2);
                }
            }
            "-h" | "--help" => {
                print_usage();
                return Err(0);
            }
            other if other.starts_with('-') => {
                eprintln!("unknown check option: {other}");
                print_usage();
                return Err(2);
            }
            pos => {
                if pos.eq_ignore_ascii_case("all") {
                    check_all = true;
                } else if selector.is_some() {
                    eprintln!("unexpected extra argument: {pos}");
                    return Err(2);
                } else {
                    selector = Some(pos.to_string());
                }
            }
        }
    }

    let target: SocketAddr = target_str.parse().map_err(|e| {
        eprintln!("invalid --target '{target_str}': {e} (expected IP:PORT, e.g. 1.0.0.1:80)");
        2
    })?;

    Ok(CliAction::Check {
        selector,
        check_all,
        config_path,
        nodes_path,
        target,
        timeout_secs,
    })
}

fn parse_args() -> Result<CliAction, i32> {
    let mut args = env::args().skip(1).peekable();

    if let Some(first) = args.peek().map(|s| s.as_str()) {
        match first {
            "import" => {
                args.next();
                return parse_import_cmd(&mut args);
            }
            "list" | "ls" => {
                args.next();
                let (config_path, nodes_path) = parse_nodes_only_cmd(
                    &mut args,
                    "Usage: mini-vless list [--nodes <nodes.toml>] [-c <config.toml>]",
                )?;
                return Ok(CliAction::List {
                    config_path,
                    nodes_path,
                });
            }
            "use" | "switch" => {
                args.next();
                let (selector, config_path, nodes_path) = parse_selector_cmd(
                    &mut args,
                    "Usage: mini-vless use <index|name> [--nodes <nodes.toml>] [-c <config.toml>]",
                )?;
                return Ok(CliAction::Use {
                    selector,
                    config_path,
                    nodes_path,
                });
            }
            "remove" | "rm" | "del" => {
                args.next();
                let (selector, config_path, nodes_path) = parse_selector_cmd(
                    &mut args,
                    "Usage: mini-vless remove <index|name> [--nodes <nodes.toml>] [-c <config.toml>]",
                )?;
                return Ok(CliAction::Remove {
                    selector,
                    config_path,
                    nodes_path,
                });
            }
            "check" | "test" | "ping" => {
                args.next();
                return parse_check_cmd(&mut args);
            }
            _ => {}
        }
    }

    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut from_uri: Option<String> = None;
    let mut output_path = DEFAULT_CONFIG_PATH.to_string();
    let mut listen = DEFAULT_LISTEN_ADDR.to_string();
    let mut udp_listen = DEFAULT_UDP_LISTEN_ADDR.to_string();
    let mut workers: usize = 0;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => config_path = next_arg(&mut args, &arg)?,
            "-u" | "--from-uri" => from_uri = Some(next_arg(&mut args, &arg)?),
            "-o" | "--output" => output_path = next_arg(&mut args, &arg)?,
            "--listen" => listen = next_arg(&mut args, &arg)?,
            "--udp-listen" => udp_listen = next_arg(&mut args, &arg)?,
            "--workers" => {
                let val = next_arg(&mut args, &arg)?;
                workers = val.parse().map_err(|_| {
                    eprintln!("invalid --workers value: {val}");
                    2
                })?;
            }
            "-h" | "--help" => {
                print_usage();
                return Err(0);
            }
            "-v" | "--version" => {
                println!("mini-vless {}", env!("CARGO_PKG_VERSION"));
                return Err(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_usage();
                return Err(2);
            }
        }
    }

    if let Some(uri) = from_uri {
        Ok(CliAction::ImportLegacy {
            uri,
            output_path,
            listen,
            udp_listen,
            workers,
        })
    } else {
        Ok(CliAction::Run { config_path })
    }
}

fn read_uri_input(uri: &str) -> Result<String, String> {
    if uri == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read URI from stdin: {e}"))?;
        Ok(buf)
    } else if !uri
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("vless://")
        && Path::new(uri).is_file()
    {
        fs::read_to_string(uri).map_err(|e| format!("failed to read URI file {uri}: {e}"))
    } else {
        Ok(uri.to_string())
    }
}

fn print_check_outcome(idx: Option<usize>, active: bool, r: &CheckOutcome) {
    let marker = if active { "*" } else { " " };
    let idx_str = idx.map(|i| format!("{i:>2}.")).unwrap_or_default();
    let status = if r.ok { "OK  " } else { "FAIL" };
    let hs = r
        .handshake_ms
        .map(|m| format!("{m}ms"))
        .unwrap_or_else(|| "-".to_string());
    let total = r
        .total_ms
        .map(|m| format!("{m}ms"))
        .unwrap_or_else(|| "-".to_string());

    if r.ok {
        let mut detail = Vec::new();
        if let Some(ip) = &r.exit_ip {
            detail.push(format!("exit={ip}"));
        }
        if let Some(loc) = &r.loc {
            detail.push(format!("loc={loc}"));
        }
        if let Some(colo) = &r.colo {
            detail.push(format!("colo={colo}"));
        }
        if detail.is_empty() {
            if let Some(code) = r.http_status {
                detail.push(format!("http={code}"));
            }
        }
        println!(
            "{marker}{idx_str} {status}  hs={hs:<6} total={total:<6} {} ({}:{})  {}",
            r.name,
            r.server,
            r.port,
            detail.join(" ")
        );
    } else {
        let err = r.error.as_deref().unwrap_or("unknown error");
        println!(
            "{marker}{idx_str} {status}  hs={hs:<6} total={total:<6} {} ({}:{})  error: {err}",
            r.name, r.server, r.port
        );
    }
}

fn is_self_loop(orig_dst: SocketAddr, listen_addr: SocketAddr, local_addr: SocketAddr) -> bool {
    if orig_dst == listen_addr || orig_dst == local_addr {
        return true;
    }
    orig_dst.ip().is_loopback() && orig_dst.port() == listen_addr.port()
}

async fn handle_client(
    stream: TcpStream,
    config: Arc<Config>,
    enc_client: Option<Arc<VlessEncClient>>,
) -> io::Result<()> {
    let local_addr = stream.local_addr()?;
    let orig_dst = tproxy::get_original_dst(&stream)?;

    if is_self_loop(orig_dst, config.listen, local_addr) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing redirect loop to {orig_dst}"),
        ));
    }

    let connect_timeout = Duration::from_secs(config.connect_timeout_secs);
    let idle_timeout = Duration::from_secs(config.idle_timeout_secs);

    let transport = tokio::time::timeout(connect_timeout, connect_transport(&config, enc_client))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "transport handshake timeout"))??;

    vision::proxy_vless_vision(
        stream,
        transport,
        orig_dst,
        config.uuid,
        &config.flow,
        idle_timeout,
    )
    .await
}

async fn run_server(config: Arc<Config>) -> io::Result<()> {
    let enc_client = match config.vless_enc.as_ref() {
        Some(ve) => Some(Arc::new(VlessEncClient::from_config(ve)?)),
        None => None,
    };

    let listener = TcpListener::bind(config.listen).await?;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    eprintln!(
        "mini-vless listening on {}, udp={:?}, server={}:{}, sni={}, fp={}, flow={}, enc={}, pqv={}",
        config.listen,
        config.udp_listen,
        config.server,
        config.port,
        config.sni,
        config.fingerprint,
        if config.flow.is_empty() { "none" } else { &config.flow },
        if config.vless_enc.is_some() { "mlkem768x25519plus" } else { "none" },
        config.mldsa65_verify.is_some(),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if let Some(udp_addr) = config.udp_listen {
        let cfg = Arc::clone(&config);
        let enc = enc_client.clone();
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) = udp::run_udp_tproxy(udp_addr, cfg, enc, rx).await {
                eprintln!("UDP TPROXY error: {e}");
            }
        });
    }

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                eprintln!("mini-vless shutting down");
                let _ = shutdown_tx.send(true);
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let cfg = Arc::clone(&config);
                        let enc = enc_client.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(err) = handle_client(stream, cfg, enc).await {
                                if !matches!(
                                    err.kind(),
                                    io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::UnexpectedEof
                                ) {
                                    eprintln!("conn {peer_addr} error: {err}");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn main() {
    let action = match parse_args() {
        Ok(a) => a,
        Err(code) => std::process::exit(code),
    };

    let config_path = match action {
        CliAction::Run { config_path } => config_path,
        CliAction::ImportLegacy {
            uri,
            output_path,
            listen,
            udp_listen,
            workers,
        } => {
            let uri_input = read_uri_input(&uri).unwrap_or_else(|e| die(&e));
            let (toml_str, cfg) = config::toml_from_vless_uri(&uri_input, &listen, &udp_listen, workers)
                .unwrap_or_else(|e| die(&format!("URI import error: {e}")));
            if output_path == "-" {
                print!("{toml_str}");
            } else {
                nodes::write_file_atomic(Path::new(&output_path), &toml_str)
                    .unwrap_or_else(|e| die(&e));
                println!(
                    "Imported config to {} (server={}:{}, sni={}, flow={}, enc={}, pqv={})",
                    output_path,
                    cfg.server,
                    cfg.port,
                    cfg.sni,
                    if cfg.flow.is_empty() { "none" } else { &cfg.flow },
                    if cfg.vless_enc.is_some() { "mlkem768x25519plus" } else { "none" },
                    cfg.mldsa65_verify.is_some(),
                );
            }
            return;
        }
        CliAction::Import {
            uri,
            config_path,
            nodes_path,
            replace,
            activate_first,
            custom_name,
            listen,
            udp_listen,
            workers,
        } => {
            let uri_input = read_uri_input(&uri).unwrap_or_else(|e| die(&e));
            let mut entries = parse_vless_uris(&uri_input)
                .unwrap_or_else(|e| die(&format!("URI import error: {e}")));
            if let Some(name) = custom_name {
                if entries.len() != 1 {
                    die("--name can only be used when importing a single URI");
                }
                entries[0].name = name;
            }

            let mut store = if replace {
                let mut base = NodeStore::load_or_seed(&nodes_path, &config_path)
                    .unwrap_or_else(|_| NodeStore::default());
                base.nodes.clear();
                base.active.clear();
                base
            } else {
                NodeStore::load_or_seed(&nodes_path, &config_path).unwrap_or_else(|e| die(&e))
            };
            if let Some(l) = listen {
                store.listen = l;
            }
            if let Some(ul) = udp_listen {
                store.udp_listen = ul;
            }
            if let Some(w) = workers {
                store.workers = w;
            }

            let summary = store
                .import_entries(entries, replace, activate_first)
                .unwrap_or_else(|e| die(&format!("URI import error: {e}")));
            store.save_atomic(&nodes_path).unwrap_or_else(|e| die(&e));
            store
                .save_active_config_atomic(&config_path)
                .unwrap_or_else(|e| die(&e));

            let mode = if summary.replaced { "replaced" } else { "merged" };
            println!(
                "Imported nodes ({mode}): added={}, updated={}, total={}, active='{}' (nodes={}, config={})",
                summary.added, summary.updated, summary.total, summary.active, nodes_path, config_path
            );
            return;
        }
        CliAction::List {
            config_path,
            nodes_path,
        } => {
            let store =
                NodeStore::load_or_seed(&nodes_path, &config_path).unwrap_or_else(|e| die(&e));
            if store.nodes.is_empty() {
                println!("No nodes configured (use 'mini-vless import <uri|file|->').");
                return;
            }
            println!(
                "{:<4} {:<20} {:<22} {:<9} {:<4} {}",
                "ID", "NAME", "SERVER:PORT", "ENC", "PQV", "SNI"
            );
            for (i, n) in store.nodes.iter().enumerate() {
                let mark = if n.name == store.active { "*" } else { " " };
                let id_col = format!("{mark}{}", i + 1);
                let host_port = format!("{}:{}", n.server, n.port);
                println!(
                    "{:<4} {:<20} {:<22} {:<9} {:<4} {}",
                    id_col,
                    n.name,
                    host_port,
                    n.short_enc(),
                    if n.has_pqv() { "yes" } else { "no" },
                    n.sni
                );
            }
            return;
        }
        CliAction::Use {
            selector,
            config_path,
            nodes_path,
        } => {
            let mut store =
                NodeStore::load_or_seed(&nodes_path, &config_path).unwrap_or_else(|e| die(&e));
            let active_info = {
                let entry = store.use_node(&selector).unwrap_or_else(|e| die(&e));
                (entry.name.clone(), entry.server.clone(), entry.port)
            };
            store.save_atomic(&nodes_path).unwrap_or_else(|e| die(&e));
            store
                .save_active_config_atomic(&config_path)
                .unwrap_or_else(|e| die(&e));
            println!(
                "Switched active node to '{}' ({}:{}) -> {}",
                active_info.0, active_info.1, active_info.2, config_path
            );
            return;
        }
        CliAction::Remove {
            selector,
            config_path,
            nodes_path,
        } => {
            let mut store =
                NodeStore::load_or_seed(&nodes_path, &config_path).unwrap_or_else(|e| die(&e));
            let (removed, new_active) = store.remove_node(&selector).unwrap_or_else(|e| die(&e));
            store.save_atomic(&nodes_path).unwrap_or_else(|e| die(&e));
            if let Some(next_name) = new_active {
                store
                    .save_active_config_atomic(&config_path)
                    .unwrap_or_else(|e| die(&e));
                println!(
                    "Removed node '{}' ({}:{}); active switched to '{}'",
                    removed.name, removed.server, removed.port, next_name
                );
            } else if store.nodes.is_empty() {
                println!(
                    "Removed last node '{}' ({}:{}); node pool is now empty (stop service or import a new node)",
                    removed.name, removed.server, removed.port
                );
            } else {
                println!(
                    "Removed node '{}' ({}:{}); active remains '{}'",
                    removed.name, removed.server, removed.port, store.active
                );
            }
            return;
        }
        CliAction::Check {
            selector,
            check_all,
            config_path,
            nodes_path,
            target,
            timeout_secs,
        } => {
            let timeout = Duration::from_secs(timeout_secs);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(1024 * 1024)
                .enable_all()
                .build()
                .expect("failed to build tokio runtime");

            if check_all {
                let store =
                    NodeStore::load_or_seed(&nodes_path, &config_path).unwrap_or_else(|e| die(&e));
                if store.nodes.is_empty() {
                    die("No nodes configured to check.");
                }
                let active_name = store.active.clone();
                let mut items = Vec::with_capacity(store.nodes.len());
                for n in &store.nodes {
                    let cfg = store.config_for_entry(n).unwrap_or_else(|e| die(&e));
                    items.push((n.name.clone(), cfg));
                }
                let results = rt.block_on(probe_nodes_concurrent(items, target, timeout));
                let mut ok_count = 0usize;
                for (i, r) in results.iter().enumerate() {
                    if r.ok {
                        ok_count += 1;
                    }
                    print_check_outcome(Some(i + 1), r.name == active_name, r);
                }
                println!("Summary: {}/{} reachable (target={})", ok_count, results.len(), target);
                if ok_count == 0 {
                    std::process::exit(1);
                }
                return;
            }

            let (idx_opt, is_active, name, cfg) = if let Some(sel) = selector {
                let store =
                    NodeStore::load_or_seed(&nodes_path, &config_path).unwrap_or_else(|e| die(&e));
                let idx = store.resolve_index(&sel).unwrap_or_else(|e| die(&e));
                let entry = &store.nodes[idx];
                let cfg = store.config_for_entry(entry).unwrap_or_else(|e| die(&e));
                (
                    Some(idx + 1),
                    entry.name == store.active,
                    entry.name.clone(),
                    cfg,
                )
            } else if Path::new(&nodes_path).is_file() {
                let store = NodeStore::load_file(&nodes_path).unwrap_or_else(|e| die(&e));
                if let Some(idx) = store.active_index() {
                    let entry = &store.nodes[idx];
                    let cfg = store.config_for_entry(entry).unwrap_or_else(|e| die(&e));
                    (Some(idx + 1), true, entry.name.clone(), cfg)
                } else {
                    let cfg = Config::from_file(&config_path).unwrap_or_else(|e| die(&e));
                    let name = format!("{}:{}", cfg.server, cfg.port);
                    (None, true, name, cfg)
                }
            } else {
                let cfg = Config::from_file(&config_path).unwrap_or_else(|e| die(&e));
                let name = format!("{}:{}", cfg.server, cfg.port);
                (None, true, name, cfg)
            };

            let res = rt.block_on(probe_node(name, cfg, target, timeout));
            print_check_outcome(idx_opt, is_active, &res);
            if !res.ok {
                std::process::exit(1);
            }
            return;
        }
    };

    let config = match Config::from_file(&config_path) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(1);
        }
    };

    let workers = config.resolved_workers();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");

    if let Err(e) = rt.block_on(run_server(config)) {
        eprintln!("fatal error: {e}");
        std::process::exit(1);
    }
}
