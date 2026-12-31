use crate::config::Config;
use crate::vision::{self, TrafficState};
use crate::vless;
use crate::vless_enc::{connect_transport, VlessEncClient};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const DEFAULT_CHECK_TARGET: &str = "1.0.0.1:80";
pub const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 8;
const MAX_PROBE_BYTES: usize = 8192;
const MAX_CHECK_CONCURRENCY: usize = 6;

#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub ok: bool,
    pub handshake_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub exit_ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProbeHttp {
    pub status: u16,
    pub exit_ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
}

pub fn parse_http_probe_response(raw: &[u8]) -> Result<ParsedProbeHttp, String> {
    let text = String::from_utf8_lossy(raw);
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response".to_string())?;
    let status: u16 = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: '{first_line}'"))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code in: '{first_line}'"))?;

    let body = if let Some((_, b)) = text.split_once("\r\n\r\n") {
        b
    } else if let Some((_, b)) = text.split_once("\n\n") {
        b
    } else {
        ""
    };

    let mut exit_ip = None;
    let mut loc = None;
    let mut colo = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ip=") {
            if !v.is_empty() {
                exit_ip = Some(v.to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("loc=") {
            if !v.is_empty() {
                loc = Some(v.to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("colo=") {
            if !v.is_empty() {
                colo = Some(v.to_string());
            }
        }
    }

    if !(200..=399).contains(&status) {
        return Err(format!("unexpected HTTP status {status}"));
    }

    Ok(ParsedProbeHttp {
        status,
        exit_ip,
        loc,
        colo,
    })
}

fn has_complete_trace(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    if let Some((_, body)) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
    {
        return body.contains("ip=") && body.contains("loc=");
    }
    false
}

async fn probe_inner(
    config: &Config,
    target: SocketAddr,
    timeout: Duration,
) -> Result<(u64, u64, ParsedProbeHttp), (Option<u64>, io::Error)> {
    let enc_client = match config.vless_enc.as_ref() {
        Some(ve) => Some(Arc::new(
            VlessEncClient::from_config(ve).map_err(|e| (None, e))?,
        )),
        None => None,
    };

    let started = Instant::now();
    let deadline = started + timeout;

    let remain = deadline.saturating_duration_since(Instant::now());
    let transport = tokio::time::timeout(remain, connect_transport(config, enc_client))
        .await
        .map_err(|_| {
            (
                None,
                io::Error::new(io::ErrorKind::TimedOut, "handshake timeout"),
            )
        })?
        .map_err(|e| (None, e))?;

    let handshake_ms = started.elapsed().as_millis() as u64;
    let (mut reader, mut writer) = transport.into_split();

    let is_vision = config.flow == "xtls-rprx-vision";
    let mut state = TrafficState::new(config.uuid);
    let mut write_once_uuid = if is_vision { Some(config.uuid) } else { None };

    let host_hdr = if target.ip().to_string() == "1.0.0.1" && target.port() == 80 {
        "cp.cloudflare.com".to_string()
    } else {
        target.ip().to_string()
    };
    let http_req = format!(
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: mini-vless\r\nConnection: close\r\n\r\n"
    );

    let mut out = Vec::with_capacity(http_req.len() + 256);
    vless::encode_request_header(&mut out, &config.uuid, target, &config.flow);
    if is_vision {
        let switch = vision::process_uplink_padding(
            http_req.as_bytes(),
            &mut state,
            &mut write_once_uuid,
            &mut out,
        );
        writer
            .write_data(&out)
            .await
            .map_err(|e| (Some(handshake_ms), e))?;
        if switch {
            writer.enable_direct_copy();
        }
    } else {
        out.extend_from_slice(http_req.as_bytes());
        writer
            .write_data(&out)
            .await
            .map_err(|e| (Some(handshake_ms), e))?;
    }

    let remain = deadline.saturating_duration_since(Instant::now());
    let initial = tokio::time::timeout(remain, vless::read_response_header(&mut reader))
        .await
        .map_err(|_| {
            (
                Some(handshake_ms),
                io::Error::new(io::ErrorKind::TimedOut, "VLESS response timeout"),
            )
        })?
        .map_err(|e| (Some(handshake_ms), e))?;

    let mut body = Vec::with_capacity(512);
    let mut decoded = Vec::new();
    let push_chunk = |chunk: &[u8],
                      is_vision: bool,
                      st: &mut TrafficState,
                      r: &mut crate::vless_enc::TransportReader,
                      body: &mut Vec<u8>,
                      decoded: &mut Vec<u8>| {
        if is_vision {
            let newly_direct = vision::process_downlink_chunk(chunk, st, decoded);
            body.extend_from_slice(decoded);
            if newly_direct {
                let extra = r.enable_direct_copy();
                if !extra.is_empty() {
                    body.extend_from_slice(&extra);
                }
            }
        } else {
            body.extend_from_slice(chunk);
        }
    };

    if !initial.is_empty() {
        push_chunk(&initial, is_vision, &mut state, &mut reader, &mut body, &mut decoded);
    }

    while body.len() < MAX_PROBE_BYTES && !has_complete_trace(&body) {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, reader.read_record_bytes()).await {
            Ok(Ok(chunk)) if chunk.is_empty() => break,
            Ok(Ok(chunk)) => push_chunk(&chunk, is_vision, &mut state, &mut reader, &mut body, &mut decoded),
            Ok(Err(e)) => {
                if !body.is_empty() {
                    break;
                }
                return Err((Some(handshake_ms), e));
            }
            Err(_) => {
                if !body.is_empty() {
                    break;
                }
                return Err((
                    Some(handshake_ms),
                    io::Error::new(io::ErrorKind::TimedOut, "HTTP response timeout"),
                ));
            }
        }
    }

    let _ = writer.shutdown().await;
    let total_ms = started.elapsed().as_millis() as u64;
    let parsed = parse_http_probe_response(&body)
        .map_err(|e| (Some(handshake_ms), io::Error::new(io::ErrorKind::InvalidData, e)))?;

    Ok((handshake_ms, total_ms, parsed))
}

pub async fn probe_node(
    name: String,
    config: Config,
    target: SocketAddr,
    timeout: Duration,
) -> CheckOutcome {
    let server = config.server.clone();
    let port = config.port;
    match probe_inner(&config, target, timeout).await {
        Ok((hs, total, parsed)) => CheckOutcome {
            name,
            server,
            port,
            ok: true,
            handshake_ms: Some(hs),
            total_ms: Some(total),
            http_status: Some(parsed.status),
            exit_ip: parsed.exit_ip,
            loc: parsed.loc,
            colo: parsed.colo,
            error: None,
        },
        Err((hs, err)) => CheckOutcome {
            name,
            server,
            port,
            ok: false,
            handshake_ms: hs,
            total_ms: None,
            http_status: None,
            exit_ip: None,
            loc: None,
            colo: None,
            error: Some(err.to_string()),
        },
    }
}

pub async fn probe_nodes_concurrent(
    items: Vec<(String, Config)>,
    target: SocketAddr,
    timeout: Duration,
) -> Vec<CheckOutcome> {
    let sem = Arc::new(Semaphore::new(MAX_CHECK_CONCURRENCY));
    let mut handles = Vec::with_capacity(items.len());
    for (name, cfg) in items {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok();
            probe_node(name, cfg, target, timeout).await
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cloudflare_trace() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfl=1329f1\nh=1.0.0.1\nip=203.0.113.42\ncolo=MNL\nloc=PH\n";
        let p = parse_http_probe_response(raw).expect("valid trace");
        assert_eq!(p.status, 200);
        assert_eq!(p.exit_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(p.loc.as_deref(), Some("PH"));
        assert_eq!(p.colo.as_deref(), Some("MNL"));
        assert!(has_complete_trace(raw));
    }

    #[test]
    fn reject_bad_http_status() {
        let raw = b"HTTP/1.1 502 Bad Gateway\r\n\r\nerror";
        assert!(parse_http_probe_response(raw).is_err());
        assert!(parse_http_probe_response(b"").is_err());
    }
}
