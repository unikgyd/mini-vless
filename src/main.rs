mod blake3_raw;
mod config;
mod reality;
mod tproxy;
mod udp;
mod vision;
mod vless;
mod vless_enc;

use config::Config;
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
    ImportUri {
        uri: String,
        output_path: String,
        listen: String,
        udp_listen: String,
        workers: usize,
    },
}

fn print_usage() {
    eprintln!(
        "mini-vless {}\n\
         Usage:\n  \
           mini-vless [-c <config.toml>]\n  \
           mini-vless --from-uri <vless://...|file|-> [-o <config.toml|->] [--listen <addr:port>] [--udp-listen <addr:port>] [--workers <n>]\n  \
           mini-vless [-h] [-v]",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_args() -> Result<CliAction, i32> {
    let mut args = env::args().skip(1);
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut from_uri: Option<String> = None;
    let mut output_path = DEFAULT_CONFIG_PATH.to_string();
    let mut listen = DEFAULT_LISTEN_ADDR.to_string();
    let mut udp_listen = DEFAULT_UDP_LISTEN_ADDR.to_string();
    let mut workers: usize = 0;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                config_path = args.next().ok_or_else(|| {
                    eprintln!("missing path after {arg}");
                    2
                })?;
            }
            "-u" | "--from-uri" => {
                from_uri = Some(args.next().ok_or_else(|| {
                    eprintln!("missing URI after {arg}");
                    2
                })?);
            }
            "-o" | "--output" => {
                output_path = args.next().ok_or_else(|| {
                    eprintln!("missing path after {arg}");
                    2
                })?;
            }
            "--listen" => {
                listen = args.next().ok_or_else(|| {
                    eprintln!("missing address after {arg}");
                    2
                })?;
            }
            "--udp-listen" => {
                udp_listen = args.next().ok_or_else(|| {
                    eprintln!("missing address after {arg}");
                    2
                })?;
            }
            "--workers" => {
                let val = args.next().ok_or_else(|| {
                    eprintln!("missing number after {arg}");
                    2
                })?;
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
        Ok(CliAction::ImportUri {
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

fn main() {
    let config_path = match parse_args() {
        Ok(CliAction::Run { config_path }) => config_path,
        Ok(CliAction::ImportUri {
            uri,
            output_path,
            listen,
            udp_listen,
            workers,
        }) => {
            let uri_input = if uri == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("failed to read URI from stdin: {e}");
                    std::process::exit(1);
                }
                buf
            } else if !uri.trim_start().to_ascii_lowercase().starts_with("vless://")
                && Path::new(&uri).is_file()
            {
                match fs::read_to_string(&uri) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to read URI file {uri}: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                uri
            };

            let (toml_str, cfg) =
                match config::toml_from_vless_uri(&uri_input, &listen, &udp_listen, workers) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("URI import error: {e}");
                        std::process::exit(1);
                    }
                };
            if output_path == "-" {
                print!("{toml_str}");
            } else {
                if let Some(parent) = Path::new(&output_path).parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            eprintln!("failed to create directory {}: {e}", parent.display());
                            std::process::exit(1);
                        }
                    }
                }
                if let Err(e) = fs::write(&output_path, &toml_str) {
                    eprintln!("failed to write {output_path}: {e}");
                    std::process::exit(1);
                }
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
        Err(code) => std::process::exit(code),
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
