use crate::blake3_raw;
use crate::config::Config;
use crate::tproxy;
use crate::vision::{process_downlink_chunk, process_uplink_padding, TrafficState};
use crate::vless;
use crate::vless_enc::{connect_transport, VlessEncClient};
use rand::RngCore;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::Interest;
use tokio::sync::{mpsc, watch};

const MAX_UDP_SESSIONS: usize = 512;
const UDP_BUF_SIZE: usize = 4096;

pub fn encode_xudp_packet(
    out: &mut Vec<u8>,
    is_new: bool,
    dest: SocketAddr,
    global_id: &[u8; 8],
    payload: &[u8],
) {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0]); // meta_len (2B) + Mux Session ID (2B)
    if is_new {
        out.push(1); // StatusNew
        out.push(1); // OptionData
        out.push(2); // Network UDP
        write_addr_port(out, dest);
        out.extend_from_slice(global_id);
    } else {
        out.push(2); // StatusKeep
        out.push(1); // OptionData
        out.push(2); // Network UDP
        write_addr_port(out, dest);
    }
    let meta_len = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

fn write_addr_port(out: &mut Vec<u8>, addr: SocketAddr) {
    out.extend_from_slice(&addr.port().to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(vless::ADDR_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(vless::ADDR_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
}

pub struct XudpDecoder {
    buf: Vec<u8>,
}

impl XudpDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn next_packet(&mut self) -> io::Result<Option<(Option<SocketAddr>, Vec<u8>)>> {
        loop {
            if self.buf.len() < 2 {
                return Ok(None);
            }
            let meta_len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
            if meta_len < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid XUDP meta length {meta_len}"),
                ));
            }
            let meta_end = 2 + meta_len;
            if self.buf.len() < meta_end {
                return Ok(None);
            }

            let meta = &self.buf[2..meta_end];
            let status = meta[2];
            let opt = meta[3];

            let mut discard = false;
            let mut reply_src = None;
            match status {
                2 => {
                    if meta_len > 4 && meta[4] == 2 {
                        reply_src = parse_addr_port(&meta[5..])?;
                    }
                }
                4 => {
                    discard = true;
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected XUDP frame status {other}"),
                    ));
                }
            }

            if opt == 1 {
                if self.buf.len() < meta_end + 2 {
                    return Ok(None);
                }
                let payload_len =
                    u16::from_be_bytes([self.buf[meta_end], self.buf[meta_end + 1]]) as usize;
                let frame_end = meta_end + 2 + payload_len;
                if self.buf.len() < frame_end {
                    return Ok(None);
                }
                let payload = self.buf[meta_end + 2..frame_end].to_vec();
                self.buf.drain(..frame_end);
                if !discard && !payload.is_empty() {
                    return Ok(Some((reply_src, payload)));
                }
            } else {
                self.buf.drain(..meta_end);
            }
        }
    }
}

fn parse_addr_port(data: &[u8]) -> io::Result<Option<SocketAddr>> {
    if data.len() < 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP addr truncated"));
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let atype = data[2];
    match atype {
        1 => {
            if data.len() < 7 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP IPv4 truncated"));
            }
            let ip = Ipv4Addr::new(data[3], data[4], data[5], data[6]);
            Ok(Some(SocketAddr::V4(SocketAddrV4::new(ip, port))))
        }
        3 => {
            if data.len() < 19 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP IPv6 truncated"));
            }
            let octets: [u8; 16] = data[3..19].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            Ok(Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))))
        }
        2 => Ok(None), // Domain reply address not used for TPROXY source binding
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown XUDP addr type {other}"),
        )),
    }
}

async fn run_udp_session(
    client_src: SocketAddr,
    first_dst: SocketAddr,
    first_payload: Vec<u8>,
    global_id: [u8; 8],
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    config: Arc<Config>,
    enc_client: Option<Arc<VlessEncClient>>,
) -> io::Result<()> {
    let connect_timeout = Duration::from_secs(config.connect_timeout_secs);
    let idle_timeout = Duration::from_secs(config.udp_timeout_secs);

    let transport = tokio::time::timeout(connect_timeout, connect_transport(&config, enc_client))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP transport handshake timeout"))??;

    let (mut t_reader, mut t_writer) = transport.into_split();
    let is_vision = config.flow == "xtls-rprx-vision";
    let state = Arc::new(Mutex::new(TrafficState::new(config.uuid)));
    let mut write_once_uuid = if is_vision { Some(config.uuid) } else { None };

    let uplink_state = Arc::clone(&state);
    let uplink = async move {
        let mut first_xudp = Vec::with_capacity(first_payload.len() + 64);
        encode_xudp_packet(&mut first_xudp, true, first_dst, &global_id, &first_payload);

        let mut first_wire = Vec::with_capacity(first_xudp.len() + 128);
        vless::encode_mux_request_header(&mut first_wire, &config.uuid, &config.flow);
        if is_vision {
            let mut st = uplink_state.lock().unwrap();
            let _ = process_uplink_padding(
                &first_xudp,
                &mut st,
                &mut write_once_uuid,
                &mut first_wire,
            );
        } else {
            first_wire.extend_from_slice(&first_xudp);
        }
        t_writer.write_data(&first_wire).await?;

        let mut xudp_buf = Vec::with_capacity(2048);
        let mut out_buf = Vec::with_capacity(2048);
        loop {
            let next = tokio::time::timeout(idle_timeout, rx.recv()).await;
            let Some((dst, payload)) = (match next {
                Ok(v) => v,
                Err(_) => break,
            }) else {
                break;
            };

            xudp_buf.clear();
            encode_xudp_packet(&mut xudp_buf, false, dst, &global_id, &payload);

            if !is_vision {
                t_writer.write_data(&xudp_buf).await?;
                continue;
            }

            let is_padding = {
                let mut st = uplink_state.lock().unwrap();
                if st.uplink_is_padding {
                    out_buf.clear();
                    let _ = process_uplink_padding(
                        &xudp_buf,
                        &mut st,
                        &mut write_once_uuid,
                        &mut out_buf,
                    );
                    true
                } else {
                    false
                }
            };

            if is_padding {
                t_writer.write_data(&out_buf).await?;
            } else {
                t_writer.write_data(&xudp_buf).await?;
            }
        }

        let _ = t_writer.shutdown().await;
        Ok::<(), io::Error>(())
    };

    let downlink_state = Arc::clone(&state);
    let downlink = async move {
        let initial_rem =
            tokio::time::timeout(idle_timeout, vless::read_response_header(&mut t_reader))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP response timeout"))??;

        let mut decoder = XudpDecoder::new();
        let mut unpad_buf = Vec::with_capacity(4096);
        let mut reply_sockets: HashMap<SocketAddr, tokio::net::UdpSocket> = HashMap::new();

        if !initial_rem.is_empty() {
            if is_vision {
                {
                    let mut st = downlink_state.lock().unwrap();
                    let _ = process_downlink_chunk(&initial_rem, &mut st, &mut unpad_buf);
                }
                decoder.push(&unpad_buf);
            } else {
                decoder.push(&initial_rem);
            }
            while let Some((reply_src, payload)) = decoder.next_packet()? {
                send_transparent_reply(
                    &mut reply_sockets,
                    reply_src.unwrap_or(first_dst),
                    client_src,
                    &payload,
                )
                .await?;
            }
        }

        loop {
            let chunk = match tokio::time::timeout(idle_timeout, t_reader.read_record_bytes()).await
            {
                Ok(res) => res?,
                Err(_) => break,
            };
            if chunk.is_empty() {
                break;
            }
            if is_vision {
                {
                    let mut st = downlink_state.lock().unwrap();
                    let _ = process_downlink_chunk(&chunk, &mut st, &mut unpad_buf);
                }
                if !unpad_buf.is_empty() {
                    decoder.push(&unpad_buf);
                }
            } else {
                decoder.push(&chunk);
            }

            while let Some((reply_src, payload)) = decoder.next_packet()? {
                send_transparent_reply(
                    &mut reply_sockets,
                    reply_src.unwrap_or(first_dst),
                    client_src,
                    &payload,
                )
                .await?;
            }
        }

        Ok::<(), io::Error>(())
    };

    tokio::select! {
        r = uplink => r,
        r = downlink => r,
    }
}

async fn send_transparent_reply(
    cache: &mut HashMap<SocketAddr, tokio::net::UdpSocket>,
    src_addr: SocketAddr,
    client_dst: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    if !cache.contains_key(&src_addr) {
        if cache.len() >= 32 {
            cache.clear();
        }
        let std_sock = tproxy::bind_transparent_reply_socket(src_addr)?;
        let tokio_sock = tokio::net::UdpSocket::from_std(std_sock)?;
        cache.insert(src_addr, tokio_sock);
    }
    let sock = cache.get(&src_addr).unwrap();
    sock.send_to(payload, client_dst).await?;
    Ok(())
}

pub async fn run_udp_tproxy(
    listen_addr: SocketAddr,
    config: Arc<Config>,
    enc_client: Option<Arc<VlessEncClient>>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let std_sock = tproxy::bind_tproxy_udp_listener(listen_addr)?;
    let udp_sock = tokio::net::UdpSocket::from_std(std_sock)?;

    let mut base_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut base_key);

    let sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; UDP_BUF_SIZE];

    eprintln!("mini-vless UDP TPROXY listening on {listen_addr}");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            ready = udp_sock.readable() => {
                ready?;
                loop {
                    let res = udp_sock.try_io(Interest::READABLE, || {
                        tproxy::recv_tproxy_udp(udp_sock.as_raw_fd(), &mut buf)
                    });
                    let (n, client_src, orig_dst) = match res {
                        Ok(v) => v,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            eprintln!("UDP recv_tproxy error: {e}");
                            break;
                        }
                    };
                    if n == 0 || orig_dst.port() == 0 {
                        continue;
                    }
                    let mut payload = buf[..n].to_vec();

                    let existing_tx = {
                        let map = sessions.lock().unwrap();
                        map.get(&client_src).cloned()
                    };

                    if let Some(tx) = existing_tx {
                        match tx.try_send((orig_dst, payload)) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed((_, returned))) => {
                                let mut map = sessions.lock().unwrap();
                                if map.get(&client_src).is_some_and(|s| s.is_closed()) {
                                    map.remove(&client_src);
                                }
                                payload = returned;
                            }
                        }
                    }

                    let (tx, rx) = mpsc::channel(64);
                    {
                        let mut map = sessions.lock().unwrap();
                        map.retain(|_, s| !s.is_closed());
                        if map.len() >= MAX_UDP_SESSIONS {
                            continue;
                        }
                        map.insert(client_src, tx);
                    }

                    let h = blake3_raw::keyed_hash(&base_key, client_src.to_string().as_bytes());
                    let mut global_id = [0u8; 8];
                    global_id.copy_from_slice(&h[..8]);

                    let cfg = Arc::clone(&config);
                    let enc = enc_client.clone();
                    let sessions_ref = Arc::clone(&sessions);
                    tokio::spawn(async move {
                        if let Err(e) = run_udp_session(
                            client_src,
                            orig_dst,
                            payload,
                            global_id,
                            rx,
                            cfg,
                            enc,
                        )
                        .await
                        {
                            if !matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::UnexpectedEof
                            ) {
                                eprintln!("udp {client_src} -> {orig_dst} error: {e}");
                            }
                        }
                        let mut map = sessions_ref.lock().unwrap();
                        if map.get(&client_src).is_some_and(|s| s.is_closed()) {
                            map.remove(&client_src);
                        }
                    });
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_encode_and_fragmented_decode() {
        let gid = [1, 2, 3, 4, 5, 6, 7, 8];
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut wire = Vec::new();
        encode_xudp_packet(&mut wire, true, dst, &gid, b"dns-query");
        encode_xudp_packet(&mut wire, false, dst, &gid, b"dns-query-2");

        // Verify StatusNew frame layout: 2(sid)+1(new)+1(opt)+1(udp)+2(port)+1(v4)+4(ip)+8(gid) = 20
        assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 20);
        assert_eq!(wire[4], 1); // New

        // Simulate server Keep reply frames and feed byte-by-byte
        let mut reply_wire = Vec::new();
        encode_xudp_packet(&mut reply_wire, false, dst, &gid, b"dns-resp-1");
        // Add a KeepAlive frame (status=4, opt=0, no payload)
        reply_wire.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x04, 0x00]);
        encode_xudp_packet(&mut reply_wire, false, dst, &gid, b"dns-resp-2");

        let mut dec = XudpDecoder::new();
        let mut decoded = Vec::new();
        for b in reply_wire.chunks(1) {
            dec.push(b);
            while let Some(pkt) = dec.next_packet().unwrap() {
                decoded.push(pkt);
            }
        }
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], (Some(dst), b"dns-resp-1".to_vec()));
        assert_eq!(decoded[1], (Some(dst), b"dns-resp-2".to_vec()));
    }
}
