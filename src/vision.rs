use crate::vless;
use crate::vless_enc::TransportStream;
use rand::{Rng, RngCore};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BUF_SIZE: usize = 8192;
const TESTSEED: [u32; 4] = [900, 500, 900, 256];

const CMD_CONTINUE: u8 = 0x00;
const CMD_END: u8 = 0x01;
const CMD_DIRECT: u8 = 0x02;

const TLS_CLIENT_HS_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HS_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APP_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

#[derive(Debug)]
pub struct TrafficState {
    pub user_uuid: [u8; 16],
    pub number_of_packet_to_filter: i32,
    pub enable_xtls: bool,
    pub is_tls12_or_above: bool,
    pub is_tls: bool,
    pub cipher: u16,
    pub remaining_server_hello: i32,

    // Uplink padding state
    pub uplink_is_padding: bool,

    // Downlink unpadding state
    pub downlink_within_padding: bool,
    pub downlink_direct_copy: bool,
    pub remaining_command: i32,
    pub remaining_content: i32,
    pub remaining_padding: i32,
    pub current_command: i32,
    pub uuid_prefix_buf: Vec<u8>,
}

impl TrafficState {
    pub fn new(user_uuid: [u8; 16]) -> Self {
        Self {
            user_uuid,
            number_of_packet_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            uplink_is_padding: true,
            downlink_within_padding: true,
            downlink_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            uuid_prefix_buf: Vec::new(),
        }
    }
}

fn is_xtls_allowed_cipher(cipher: u16) -> bool {
    // All TLS 1.3 cipher suites except TLS_AES_128_CCM_8_SHA256 (0x1305)
    matches!(cipher, 0x1301 | 0x1302 | 0x1303 | 0x1304)
}

pub fn xtls_filter_tls(chunks: &[&[u8]], state: &mut TrafficState) {
    for &b in chunks {
        if b.is_empty() {
            continue;
        }
        state.number_of_packet_to_filter -= 1;
        if b.len() >= 6 {
            if b[0..3] == TLS_SERVER_HS_START && b[5] == 0x02 {
                state.remaining_server_hello = ((b[3] as i32) << 8 | (b[4] as i32)) + 5;
                state.is_tls12_or_above = true;
                state.is_tls = true;
                if b.len() >= 79 && state.remaining_server_hello >= 79 {
                    let sid_len = b[43] as usize;
                    if 43 + sid_len + 3 <= b.len() {
                        state.cipher =
                            ((b[43 + sid_len + 1] as u16) << 8) | (b[43 + sid_len + 2] as u16);
                    }
                }
            } else if b[0..2] == TLS_CLIENT_HS_START && b[5] == 0x01 {
                state.is_tls = true;
            }
        }
        if state.remaining_server_hello > 0 {
            let end = (state.remaining_server_hello as usize).min(b.len());
            state.remaining_server_hello -= b.len() as i32;
            if b[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
                && is_xtls_allowed_cipher(state.cipher)
            {
                state.enable_xtls = true;
            }
        }
    }
}

pub fn is_complete_record(chunks: &[&[u8]]) -> bool {
    let mut header_len: usize = 5;
    let mut record_len: usize = 0;

    for &chunk in chunks {
        let mut i = 0;
        while i < chunk.len() {
            if header_len > 0 {
                let data = chunk[i];
                i += 1;
                match header_len {
                    5 => {
                        if data != 0x17 {
                            return false;
                        }
                    }
                    4 | 3 => {
                        if data != 0x03 {
                            return false;
                        }
                    }
                    2 => record_len = (data as usize) << 8,
                    1 => record_len |= data as usize,
                    _ => unreachable!(),
                }
                header_len -= 1;
            } else if record_len > 0 {
                let remaining = chunk.len() - i;
                if remaining < record_len {
                    record_len -= remaining;
                    i = chunk.len();
                } else {
                    i += record_len;
                    record_len = 0;
                    header_len = 5;
                }
            } else {
                return false;
            }
        }
    }
    header_len == 5 && record_len == 0
}

fn reshape_slice<'a>(data: &'a [u8]) -> Vec<&'a [u8]> {
    if data.len() < BUF_SIZE - 21 {
        return vec![data];
    }
    let split_idx = data
        .windows(3)
        .rposition(|w| w == TLS_APP_DATA_START)
        .filter(|&idx| idx >= 21 && idx <= BUF_SIZE - 21)
        .unwrap_or(BUF_SIZE / 2);

    let (first, second) = data.split_at(split_idx);
    let mut out = Vec::with_capacity(3);
    if first.len() >= BUF_SIZE - 21 {
        let (a, b) = first.split_at(BUF_SIZE / 2);
        out.push(a);
        out.push(b);
    } else {
        out.push(first);
    }
    if second.len() >= BUF_SIZE - 21 {
        let (a, b) = second.split_at(BUF_SIZE / 2);
        out.push(a);
        out.push(b);
    } else {
        out.push(second);
    }
    out
}

pub fn xtls_padding(
    out: &mut Vec<u8>,
    content: &[u8],
    command: u8,
    write_once_uuid: &mut Option<[u8; 16]>,
    long_padding: bool,
) {
    let content_len = content.len() as i32;
    let mut rng = rand::thread_rng();
    let mut padding_len: i32 = if content_len < TESTSEED[0] as i32 && long_padding {
        rng.gen_range(0..TESTSEED[1] as i32) + TESTSEED[2] as i32 - content_len
    } else {
        rng.gen_range(0..TESTSEED[3] as i32)
    };
    let max_pad = (BUF_SIZE as i32) - 21 - content_len;
    if padding_len > max_pad {
        padding_len = max_pad;
    }
    if padding_len < 0 {
        padding_len = 0;
    }
    let padding_usize = padding_len as usize;

    if let Some(uuid) = write_once_uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(command);
    out.push(((content_len >> 8) & 0xff) as u8);
    out.push((content_len & 0xff) as u8);
    out.push(((padding_len >> 8) & 0xff) as u8);
    out.push((padding_len & 0xff) as u8);
    out.extend_from_slice(content);

    let start = out.len();
    out.resize(start + padding_usize, 0);
    rng.fill_bytes(&mut out[start..]);
}

pub fn xtls_unpadding(input: &[u8], state: &mut TrafficState, out: &mut Vec<u8>) {
    if input.is_empty() {
        return;
    }

    let owned_combined;
    let mut b: &[u8] = if !state.uuid_prefix_buf.is_empty() {
        state.uuid_prefix_buf.extend_from_slice(input);
        owned_combined = std::mem::take(&mut state.uuid_prefix_buf);
        &owned_combined
    } else {
        input
    };

    if state.remaining_command == -1
        && state.remaining_content == -1
        && state.remaining_padding == -1
    {
        if b.len() < 21 {
            // Wait until enough bytes arrive to check the 16-byte UUID + 5-byte Vision header
            state.uuid_prefix_buf.extend_from_slice(b);
            return;
        }
        if b[..16] == state.user_uuid {
            b = &b[16..];
            state.remaining_command = 5;
        } else {
            out.extend_from_slice(b);
            return;
        }
    }

    let mut pos = 0;
    while pos < b.len() {
        if state.remaining_command > 0 {
            let data = b[pos];
            pos += 1;
            match state.remaining_command {
                5 => state.current_command = data as i32,
                4 => state.remaining_content = (data as i32) << 8,
                3 => state.remaining_content |= data as i32,
                2 => state.remaining_padding = (data as i32) << 8,
                1 => state.remaining_padding |= data as i32,
                _ => unreachable!(),
            }
            state.remaining_command -= 1;
        } else if state.remaining_content > 0 {
            let take = (state.remaining_content as usize).min(b.len() - pos);
            out.extend_from_slice(&b[pos..pos + take]);
            pos += take;
            state.remaining_content -= take as i32;
        } else {
            let take = (state.remaining_padding as usize).min(b.len() - pos);
            pos += take;
            state.remaining_padding -= take as i32;
        }

        if state.remaining_command <= 0
            && state.remaining_content <= 0
            && state.remaining_padding <= 0
        {
            if state.current_command == 0 {
                state.remaining_command = 5;
            } else {
                state.remaining_command = -1;
                state.remaining_content = -1;
                state.remaining_padding = -1;
                if pos < b.len() {
                    out.extend_from_slice(&b[pos..]);
                }
                break;
            }
        }
    }
}

pub fn process_uplink_padding(
    payload: &[u8],
    state: &mut TrafficState,
    write_once_uuid: &mut Option<[u8; 16]>,
    out: &mut Vec<u8>,
) -> bool {
    let chunks = reshape_slice(payload);
    if state.number_of_packet_to_filter > 0 {
        xtls_filter_tls(&chunks, state);
    }

    let is_complete = is_complete_record(&chunks);
    let mut long_padding = state.is_tls;
    let mut switch_to_direct_after_write = false;

    for (idx, &chunk) in chunks.iter().enumerate() {
        if state.is_tls
            && chunk.len() >= 6
            && chunk[..3] == TLS_APP_DATA_START
            && is_complete
        {
            if state.enable_xtls {
                switch_to_direct_after_write = true;
            }
            let cmd = if idx == chunks.len() - 1 {
                if state.enable_xtls {
                    CMD_DIRECT
                } else {
                    CMD_END
                }
            } else {
                CMD_CONTINUE
            };
            xtls_padding(out, chunk, cmd, write_once_uuid, true);
            state.uplink_is_padding = false;
            long_padding = false;
            continue;
        } else if !state.is_tls12_or_above && state.number_of_packet_to_filter <= 1 {
            state.uplink_is_padding = false;
            xtls_padding(out, chunk, CMD_END, write_once_uuid, long_padding);
            // Any remaining chunks (if reshaped) should be written unpadded
            for &rem in &chunks[idx + 1..] {
                out.extend_from_slice(rem);
            }
            break;
        }

        let cmd = if idx == chunks.len() - 1 && !state.uplink_is_padding {
            if state.enable_xtls {
                CMD_DIRECT
            } else {
                CMD_END
            }
        } else {
            CMD_CONTINUE
        };
        xtls_padding(out, chunk, cmd, write_once_uuid, long_padding);
    }

    switch_to_direct_after_write
}

pub fn process_downlink_chunk(
    chunk: &[u8],
    state: &mut TrafficState,
    out: &mut Vec<u8>,
) -> bool {
    out.clear();
    let mut newly_direct = false;

    if state.downlink_within_padding || state.number_of_packet_to_filter > 0 {
        xtls_unpadding(chunk, state, out);
        if state.remaining_content > 0
            || state.remaining_padding > 0
            || state.current_command == 0
        {
            state.downlink_within_padding = true;
        } else if state.current_command == 1 {
            state.downlink_within_padding = false;
        } else if state.current_command == 2 {
            state.downlink_within_padding = false;
            if !state.downlink_direct_copy {
                state.downlink_direct_copy = true;
                newly_direct = true;
            }
        }
    } else {
        out.extend_from_slice(chunk);
    }

    if state.number_of_packet_to_filter > 0 && !out.is_empty() {
        let slice = out.as_slice();
        xtls_filter_tls(&[slice], state);
    }

    newly_direct
}

pub async fn proxy_vless_vision(
    local: TcpStream,
    transport: TransportStream,
    target: SocketAddr,
    uuid: [u8; 16],
    flow: &str,
    idle_timeout: Duration,
) -> io::Result<()> {
    let _ = local.set_nodelay(true);
    let (mut local_read, mut local_write) = local.into_split();
    let (mut reality_reader, mut reality_writer) = transport.into_split();

    let is_vision = flow == "xtls-rprx-vision";
    let state = Arc::new(Mutex::new(TrafficState::new(uuid)));

    // Uplink task
    let uplink_state = Arc::clone(&state);
    let mut write_once_uuid = if is_vision { Some(uuid) } else { None };

    let uplink = async move {
        let mut first_out = Vec::with_capacity(BUF_SIZE + 128);
        vless::encode_request_header(&mut first_out, &uuid, target, flow);

        let mut buf = vec![0u8; BUF_SIZE];
        let mut uplink_direct_copy = false;

        // Wait briefly for initial client bytes so VLESS header + first packet coalesce
        match tokio::time::timeout(Duration::from_millis(100), local_read.read(&mut buf)).await {
            Ok(Ok(0)) => {
                // Client closed immediately before sending data
                if is_vision {
                    xtls_padding(&mut first_out, &[], CMD_CONTINUE, &mut write_once_uuid, true);
                }
                reality_writer.write_data(&first_out).await?;
                reality_writer.shutdown().await?;
                return Ok::<(), io::Error>(());
            }
            Ok(Ok(n)) => {
                if is_vision {
                    let switch = {
                        let mut st = uplink_state.lock().unwrap();
                        process_uplink_padding(
                            &buf[..n],
                            &mut st,
                            &mut write_once_uuid,
                            &mut first_out,
                        )
                    };
                    reality_writer.write_data(&first_out).await?;
                    if switch {
                        reality_writer.enable_direct_copy();
                        uplink_direct_copy = true;
                    }
                } else {
                    first_out.extend_from_slice(&buf[..n]);
                    reality_writer.write_data(&first_out).await?;
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                // Server-speaks-first protocol: send VLESS header + long Vision padding now
                if is_vision {
                    xtls_padding(&mut first_out, &[], CMD_CONTINUE, &mut write_once_uuid, true);
                }
                reality_writer.write_data(&first_out).await?;
            }
        }

        let mut out_buf = Vec::with_capacity(BUF_SIZE + 64);
        loop {
            let n = tokio::time::timeout(idle_timeout, local_read.read(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "uplink idle timeout"))??;
            if n == 0 {
                break;
            }
            if !is_vision || uplink_direct_copy {
                reality_writer.write_data(&buf[..n]).await?;
                continue;
            }

            let (is_padding, switch_after) = {
                let mut st = uplink_state.lock().unwrap();
                if st.uplink_is_padding {
                    out_buf.clear();
                    let sw = process_uplink_padding(
                        &buf[..n],
                        &mut st,
                        &mut write_once_uuid,
                        &mut out_buf,
                    );
                    (true, sw)
                } else {
                    (false, false)
                }
            };

            if is_padding {
                reality_writer.write_data(&out_buf).await?;
                if switch_after {
                    reality_writer.enable_direct_copy();
                    uplink_direct_copy = true;
                }
            } else {
                reality_writer.write_data(&buf[..n]).await?;
            }
        }

        reality_writer.shutdown().await?;
        Ok(())
    };

    // Downlink task
    let downlink_state = Arc::clone(&state);
    let downlink = async move {
        let initial_remainder =
            tokio::time::timeout(idle_timeout, vless::read_response_header(&mut reality_reader))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "VLESS response header timeout")
                })??;

        let mut out_buf = Vec::with_capacity(BUF_SIZE + 64);
        let mut downlink_direct_copy = false;

        if !initial_remainder.is_empty() {
            if is_vision {
                let newly_direct = {
                    let mut st = downlink_state.lock().unwrap();
                    process_downlink_chunk(&initial_remainder, &mut st, &mut out_buf)
                };
                if !out_buf.is_empty() {
                    local_write.write_all(&out_buf).await?;
                }
                if newly_direct {
                    downlink_direct_copy = true;
                    let trailing = reality_reader.enable_direct_copy();
                    if !trailing.is_empty() {
                        local_write.write_all(&trailing).await?;
                    }
                }
            } else {
                local_write.write_all(&initial_remainder).await?;
            }
        }

        loop {
            let chunk = tokio::time::timeout(idle_timeout, reality_reader.read_record_bytes())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "downlink idle timeout"))??;
            if chunk.is_empty() {
                break;
            }

            if !is_vision || downlink_direct_copy {
                local_write.write_all(&chunk).await?;
                continue;
            }

            let newly_direct = {
                let mut st = downlink_state.lock().unwrap();
                process_downlink_chunk(&chunk, &mut st, &mut out_buf)
            };
            if !out_buf.is_empty() {
                local_write.write_all(&out_buf).await?;
            }
            if newly_direct {
                downlink_direct_copy = true;
                let trailing = reality_reader.enable_direct_copy();
                if !trailing.is_empty() {
                    local_write.write_all(&trailing).await?;
                }
            }
        }

        local_write.shutdown().await?;
        Ok::<(), io::Error>(())
    };

    let (up_res, down_res) = tokio::join!(uplink, downlink);
    up_res?;
    down_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_and_unpadding_roundtrip_fragmented() {
        let uuid = [0x5a; 16];
        let mut write_uuid = Some(uuid);
        let mut wire = Vec::new();
        xtls_padding(&mut wire, b"hello ", CMD_CONTINUE, &mut write_uuid, true);
        assert!(write_uuid.is_none());
        xtls_padding(&mut wire, b"world!", CMD_DIRECT, &mut write_uuid, false);

        // Feed 1 byte at a time into xtls_unpadding to stress state machine
        let mut state = TrafficState::new(uuid);
        let mut decoded = Vec::new();
        for byte in wire.chunks(1) {
            let mut part = Vec::new();
            xtls_unpadding(byte, &mut state, &mut part);
            decoded.extend_from_slice(&part);
        }
        assert_eq!(&decoded, b"hello world!");
        assert_eq!(state.current_command, CMD_DIRECT as i32);
    }

    #[test]
    fn filter_tls_detects_tls13_and_tls12_and_plaintext() {
        let uuid = [0u8; 16];
        let mut st13 = TrafficState::new(uuid);
        // Synthetic TLS 1.3 ServerHello (>= 79 bytes) with cipher 0x1301 and supported_versions ext
        let mut sh = vec![0u8; 86];
        sh[0..3].copy_from_slice(&[0x16, 0x03, 0x03]);
        sh[3..5].copy_from_slice(&(81u16).to_be_bytes());
        sh[5] = 0x02; // ServerHello
        sh[43] = 32; // session_id_len = 32
        sh[43 + 32 + 1] = 0x13;
        sh[43 + 32 + 2] = 0x01; // TLS_AES_128_GCM_SHA256
        sh[80..86].copy_from_slice(&TLS13_SUPPORTED_VERSIONS);
        xtls_filter_tls(&[&sh], &mut st13);
        assert!(st13.is_tls);
        assert!(st13.is_tls12_or_above);
        assert_eq!(st13.cipher, 0x1301);
        assert!(st13.enable_xtls);

        // Plaintext HTTP
        let mut st_http = TrafficState::new(uuid);
        xtls_filter_tls(&[b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"], &mut st_http);
        assert!(!st_http.is_tls);
        assert!(!st_http.is_tls12_or_above);
        assert!(!st_http.enable_xtls);
    }

    #[test]
    fn complete_record_detection() {
        let mut rec = vec![0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        assert!(is_complete_record(&[&rec]));
        rec.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 5, 6]);
        assert!(!is_complete_record(&[&rec]));
        rec.extend_from_slice(&[7, 8]);
        assert!(is_complete_record(&[&rec]));
    }
}
