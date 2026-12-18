use crate::vless_enc::TransportReader;
use std::io;
use std::net::SocketAddr;

pub const VLESS_VERSION: u8 = 0;
pub const CMD_TCP: u8 = 1;
pub const CMD_MUX: u8 = 3;
pub const ADDR_IPV4: u8 = 1;
pub const ADDR_IPV6: u8 = 3;

/// Encode a VLESS TCP request header into `out`.
///
/// Format:
/// - `version` (1 byte, 0x00)
/// - `uuid` (16 bytes)
/// - `addons_len` (1 byte) + protobuf `Addons` (`field 1: string Flow`)
/// - `command` (1 byte, 0x01 = TCP)
/// - `port` (2 bytes, big-endian)
/// - `addr_type` (1 byte: 0x01 IPv4 / 0x03 IPv6) + raw address bytes
pub fn encode_request_header(
    out: &mut Vec<u8>,
    uuid: &[u8; 16],
    target: SocketAddr,
    flow: &str,
) {
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid);

    if flow.is_empty() {
        out.push(0);
    } else {
        // Protobuf message Addons { string Flow = 1; }
        // Tag 1 (wire type 2 = length-delimited): 0x0a, length varint (flow.len() < 128), utf8 bytes.
        debug_assert!(flow.len() < 128);
        let addons_len = 2 + flow.len();
        out.push(addons_len as u8);
        out.push(0x0a);
        out.push(flow.len() as u8);
        out.extend_from_slice(flow.as_bytes());
    }

    out.push(CMD_TCP);
    out.extend_from_slice(&target.port().to_be_bytes());

    match target {
        SocketAddr::V4(v4) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
}

/// Encode a VLESS Mux (`CMD_MUX = 0x03`, used by XUDP) request header into `out`.
pub fn encode_mux_request_header(out: &mut Vec<u8>, uuid: &[u8; 16], flow: &str) {
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid);

    if flow.is_empty() {
        out.push(0);
    } else {
        debug_assert!(flow.len() < 128);
        let addons_len = 2 + flow.len();
        out.push(addons_len as u8);
        out.push(0x0a);
        out.push(flow.len() as u8);
        out.extend_from_slice(flow.as_bytes());
    }

    out.push(CMD_MUX);
}

/// Read the VLESS response header (`version` + `addons_len` + `addons`) from `reader`.
///
/// Returns any remaining decrypted bytes from the same TLS record(s) so callers
/// (e.g. Vision downlink unpadding) never lose coalesced payload data.
pub async fn read_response_header(reader: &mut TransportReader) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    while buf.len() < 2 {
        let chunk = reader.read_record_bytes().await?;
        if chunk.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before VLESS response header",
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    if buf[0] != VLESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected VLESS response version: {}", buf[0]),
        ));
    }

    let addons_len = buf[1] as usize;
    let total_header_len = 2 + addons_len;
    while buf.len() < total_header_len {
        let chunk = reader.read_record_bytes().await?;
        if chunk.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside VLESS response addons",
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf.split_off(total_header_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn encode_v4_vision_header() {
        let uuid = [0xaa; 16];
        let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443));
        let mut out = Vec::new();
        encode_request_header(&mut out, &uuid, dst, "xtls-rprx-vision");

        // 1 (ver) + 16 (uuid) + 1 (addons len=18) + 18 (0x0a 0x10 "xtls-rprx-vision")
        // + 1 (cmd=1) + 2 (port=443) + 1 (atype=1) + 4 (1.1.1.1) = 44 bytes
        assert_eq!(out.len(), 44);
        assert_eq!(out[0], 0);
        assert_eq!(&out[1..17], &uuid);
        assert_eq!(out[17], 18);
        assert_eq!(&out[18..20], &[0x0a, 16]);
        assert_eq!(&out[20..36], b"xtls-rprx-vision");
        assert_eq!(out[36], 1);
        assert_eq!(&out[37..39], &[0x01, 0xbb]);
        assert_eq!(out[39], 1);
        assert_eq!(&out[40..44], &[1, 1, 1, 1]);
    }

    #[test]
    fn encode_v6_plain_header() {
        let uuid = [0x11; 16];
        let dst = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, 0, 0));
        let mut out = Vec::new();
        encode_request_header(&mut out, &uuid, dst, "");
        assert_eq!(out.len(), 1 + 16 + 1 + 1 + 2 + 1 + 16);
        assert_eq!(out[17], 0);
        assert_eq!(out[18], 1);
        assert_eq!(&out[19..21], &[0x00, 0x50]);
        assert_eq!(out[21], 3);
    }
}
