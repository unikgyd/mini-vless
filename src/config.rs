use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct VlessEncConfig {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u8,
    pub enable_0rtt: bool,
    pub padding: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub udp_listen: Option<SocketAddr>,
    pub workers: usize,
    pub server: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub sni: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub mldsa65_verify: Option<Vec<u8>>,
    pub vless_enc: Option<VlessEncConfig>,
    pub fingerprint: String,
    pub flow: String,
    pub connect_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub udp_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawConfig {
    #[serde(default = "default_listen")]
    pub(crate) listen: String,
    #[serde(default = "default_udp_listen")]
    pub(crate) udp_listen: String,
    #[serde(default)]
    pub(crate) workers: usize,
    pub(crate) server: String,
    #[serde(default = "default_port")]
    pub(crate) port: u16,
    pub(crate) uuid: String,
    #[serde(default)]
    pub(crate) sni: String,
    pub(crate) public_key: String,
    #[serde(default)]
    pub(crate) short_id: String,
    #[serde(default)]
    pub(crate) mldsa65_verify: String,
    #[serde(default = "default_encryption")]
    pub(crate) encryption: String,
    #[serde(default = "default_fingerprint")]
    pub(crate) fingerprint: String,
    #[serde(default = "default_flow")]
    pub(crate) flow: String,
    #[serde(default = "default_connect_timeout")]
    pub(crate) connect_timeout_secs: u64,
    #[serde(default = "default_idle_timeout")]
    pub(crate) idle_timeout_secs: u64,
    #[serde(default = "default_udp_timeout")]
    pub(crate) udp_timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedUriFields {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    pub public_key: String,
    pub short_id: String,
    pub encryption: String,
    pub fingerprint: String,
    pub flow: String,
    pub mldsa65_verify: String,
    pub name: Option<String>,
}

pub(crate) fn parse_raw_config(s: &str) -> Result<RawConfig, String> {
    toml::from_str(s).map_err(|e| format!("invalid TOML config: {e}"))
}

fn default_listen() -> String {
    "0.0.0.0:10800".to_string()
}

fn default_udp_listen() -> String {
    "0.0.0.0:10801".to_string()
}

fn default_port() -> u16 {
    443
}

fn default_encryption() -> String {
    "none".to_string()
}

fn default_fingerprint() -> String {
    "chrome140".to_string()
}

fn default_flow() -> String {
    "xtls-rprx-vision".to_string()
}

fn default_connect_timeout() -> u64 {
    10
}

fn default_idle_timeout() -> u64 {
    300
}

fn default_udp_timeout() -> u64 {
    60
}

impl Config {
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read config {}: {e}", path.as_ref().display()))?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let raw: RawConfig = toml::from_str(s).map_err(|e| format!("invalid TOML config: {e}"))?;
        let listen: SocketAddr = raw
            .listen
            .parse()
            .map_err(|e| format!("invalid listen address '{}': {e}", raw.listen))?;

        let udp_listen_trimmed = raw.udp_listen.trim();
        let udp_listen = if udp_listen_trimmed.is_empty() {
            None
        } else {
            Some(
                udp_listen_trimmed
                    .parse()
                    .map_err(|e| format!("invalid udp_listen address '{}': {e}", raw.udp_listen))?,
            )
        };

        let server = raw.server.trim().to_string();
        if server.is_empty() {
            return Err("server must not be empty".to_string());
        }
        if raw.port == 0 {
            return Err("port must be non-zero".to_string());
        }

        let sni = if raw.sni.trim().is_empty() {
            server.clone()
        } else {
            raw.sni.trim().to_string()
        };

        let uuid = parse_uuid(&raw.uuid)?;
        let public_key = parse_public_key(&raw.public_key)?;
        let short_id = parse_short_id(&raw.short_id)?;
        let mldsa65_verify = if raw.mldsa65_verify.trim().is_empty() {
            None
        } else {
            Some(parse_mldsa65_verify(&raw.mldsa65_verify)?)
        };

        let encryption = if raw.encryption.trim().is_empty() {
            "none".to_string()
        } else {
            raw.encryption.trim().to_string()
        };
        let vless_enc = if encryption == "none" {
            None
        } else {
            Some(parse_vless_encryption(&encryption)?)
        };

        let fp = raw.fingerprint.trim().to_ascii_lowercase();
        if !is_supported_fingerprint(&fp) {
            return Err(format!(
                "unsupported fingerprint '{}': expected chrome/chrome140/edge/firefox/safari/ios/random/randomized",
                raw.fingerprint
            ));
        }

        let flow = match raw.flow.trim() {
            "" => String::new(),
            "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => "xtls-rprx-vision".to_string(),
            other => {
                return Err(format!(
                    "unsupported flow '{other}': expected 'xtls-rprx-vision' or empty"
                ));
            }
        };

        Ok(Config {
            listen,
            udp_listen,
            workers: raw.workers,
            server,
            port: raw.port,
            uuid,
            sni,
            public_key,
            short_id,
            mldsa65_verify,
            vless_enc,
            fingerprint: fp,
            flow,
            connect_timeout_secs: raw.connect_timeout_secs.max(1),
            idle_timeout_secs: raw.idle_timeout_secs.max(5),
            udp_timeout_secs: raw.udp_timeout_secs.max(5),
        })
    }

    pub fn resolved_workers(&self) -> usize {
        if let Ok(val) = std::env::var("MINI_VLESS_WORKERS") {
            if let Ok(n) = val.trim().parse::<usize>() {
                if n > 0 {
                    return n;
                }
            }
        }
        if self.workers > 0 {
            return self.workers;
        }
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
}

pub(crate) fn decode_b64_flexible(s: &str) -> Result<Vec<u8>, String> {
    let cleaned_owned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && !is_zero_width(*c))
        .collect();
    let cleaned = cleaned_owned.trim_end_matches('=');
    let is_standard = (cleaned.contains('+') || cleaned.contains('/'))
        && !cleaned.contains('-')
        && !cleaned.contains('_');
    let res = if is_standard {
        STANDARD_NO_PAD.decode(cleaned)
    } else {
        URL_SAFE_NO_PAD.decode(cleaned)
    };
    res.map_err(|e| format!("invalid base64 (len={} chars): {e}", cleaned.len()))
}

pub(crate) fn is_supported_fingerprint(fp: &str) -> bool {
    matches!(
        fp,
        "chrome" | "chrome140" | "edge" | "firefox" | "safari" | "ios" | "random" | "randomized"
    )
}

pub(crate) fn is_zero_width(c: char) -> bool {
    matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}')
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let trimmed = s.trim();
    let hex_str: String = if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return Err(format!("invalid UUID hyphen placement: '{trimmed}'"));
        }
        trimmed.replace('-', "")
    } else if trimmed.len() == 32 {
        trimmed.to_string()
    } else {
        return Err(format!(
            "invalid UUID length ({}): expected 36 or 32 hex chars",
            trimmed.len()
        ));
    };

    decode_hex_exact(&hex_str).map_err(|e| format!("invalid UUID '{trimmed}': {e}"))
}

pub fn parse_public_key(s: &str) -> Result<[u8; 32], String> {
    let decoded = decode_b64_flexible(s)
        .map_err(|e| format!("invalid REALITY public_key {e}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "invalid REALITY public_key length: expected 32 bytes, got {}",
            decoded.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn parse_mldsa65_verify(s: &str) -> Result<Vec<u8>, String> {
    let cleaned_len = s.chars().filter(|c| !c.is_ascii_whitespace()).count();
    let decoded = decode_b64_flexible(s).map_err(|e| {
        format!(
            "invalid ML-DSA-65 verify key (pqv): {e} (expected 1952 bytes / 2603 Base64Url chars; if pasting a >4KB URI over SSH, use a file or stdin '-')"
        )
    })?;
    if decoded.len() != 1952 {
        return Err(format!(
            "invalid ML-DSA-65 verify key length: expected 1952 bytes (2603 Base64Url chars), got {} bytes ({} chars); if pasting a >4KB URI over SSH, use a file or stdin '-'",
            decoded.len(),
            cleaned_len
        ));
    }
    Ok(decoded)
}

pub fn parse_short_id(s: &str) -> Result<[u8; 8], String> {
    let trimmed = s.trim();
    if trimmed.len() > 16 || trimmed.len() % 2 != 0 {
        return Err(format!(
            "invalid short_id '{trimmed}': must be an even number of hex chars (0..=16)"
        ));
    }
    let mut out = [0u8; 8];
    for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Parse Xray-compatible VLESS PQ encryption string:
/// `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.[<padding>.]<key1>[.<key2>...]`
pub fn parse_vless_encryption(raw: &str) -> Result<VlessEncConfig, String> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(format!("unsupported VLESS encryption '{raw}'"));
    }

    let xor_mode = match parts[1] {
        "native" => 0u8,
        "xorpub" => 1u8,
        "random" => 2u8,
        other => {
            return Err(format!(
                "unsupported VLESS encryption mode '{other}' in '{raw}'"
            ));
        }
    };

    let enable_0rtt = match parts[2] {
        "1rtt" => false,
        "0rtt" => true,
        other => {
            return Err(format!(
                "unsupported VLESS encryption rtt '{other}' in '{raw}'"
            ));
        }
    };

    let mut key_start_idx = None;
    for (i, seg) in parts.iter().enumerate().skip(3) {
        if seg.len() >= 20 {
            key_start_idx = Some(i);
            break;
        }
    }
    let key_idx = key_start_idx
        .ok_or_else(|| format!("missing key segment in VLESS encryption '{raw}'"))?;

    let padding = if key_idx > 3 {
        parts[3..key_idx].join(".")
    } else {
        String::new()
    };

    let mut keys = Vec::with_capacity(parts.len() - key_idx);
    for seg in &parts[key_idx..] {
        let decoded = decode_b64_flexible(seg)
            .map_err(|e| format!("invalid VLESS encryption key segment: {e}"))?;
        if decoded.len() != 32 && decoded.len() != 1184 {
            return Err(format!(
                "invalid VLESS encryption key segment length {}: expected 32 or 1184",
                decoded.len()
            ));
        }
        keys.push(decoded);
    }

    Ok(VlessEncConfig {
        keys,
        xor_mode,
        enable_0rtt,
        padding,
    })
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", b as char)),
    }
}

fn decode_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, s.len()));
    }
    let mut out = [0u8; N];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(hi), Ok(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn parse_host_port(s: &str) -> Result<(String, u16), String> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 host:port '{trimmed}'"))?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| format!("missing :port in '{trimmed}'"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port '{port_str}' in '{trimmed}'"))?;
        if host.is_empty() || port == 0 {
            return Err(format!("invalid host/port in '{trimmed}'"));
        }
        Ok((host.to_string(), port))
    } else {
        let (host, port_str) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| format!("missing :port in '{trimmed}'"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port '{port_str}' in '{trimmed}'"))?;
        if host.is_empty() || port == 0 {
            return Err(format!("invalid host/port in '{trimmed}'"));
        }
        Ok((host.to_string(), port))
    }
}

/// Parse a single `vless://...` URI into validated string fields (plus optional `#fragment` name).
pub fn parse_vless_uri_fields(uri: &str) -> Result<ParsedUriFields, String> {
    let (before_frag, raw_frag) = match uri.split_once('#') {
        Some((b, f)) => {
            let line = f.split(&['\r', '\n'][..]).next().unwrap_or(f);
            (b, Some(line))
        }
        None => (uri, None),
    };
    let cleaned: String = before_frag
        .chars()
        .filter(|c| !c.is_whitespace() && !is_zero_width(*c))
        .collect();
    let rest = if cleaned.len() >= 8 && cleaned[..8].eq_ignore_ascii_case("vless://") {
        &cleaned[8..]
    } else {
        return Err("URI must start with 'vless://'".to_string());
    };

    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, q),
        None => (rest, ""),
    };

    let (uuid_raw, host_port) = authority
        .split_once('@')
        .ok_or_else(|| "missing '@' separating UUID and server:port".to_string())?;
    let uuid_str = percent_decode(uuid_raw).trim().to_string();
    parse_uuid(&uuid_str)?;
    let (server, port) = parse_host_port(host_port)?;

    let mut security = String::new();
    let mut net_type = "tcp".to_string();
    let mut encryption = "none".to_string();
    let mut sni = String::new();
    let mut pbk = String::new();
    let mut sid = String::new();
    let mut flow = String::new();
    let mut pqv = String::new();
    let mut fp = String::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k_raw).trim().to_ascii_lowercase();
        let v = percent_decode(v_raw).trim().to_string();
        match k.as_str() {
            "security" => security = v.to_ascii_lowercase(),
            "type" => net_type = v.to_ascii_lowercase(),
            "encryption" => encryption = v,
            "sni" => sni = v,
            "pbk" => pbk = v,
            "sid" => sid = v,
            "flow" => flow = v,
            "pqv" => pqv = v,
            "fp" => fp = v.to_ascii_lowercase(),
            _ => {}
        }
    }

    // Infer REALITY when `security` is omitted and `pbk` is present
    if security.is_empty() && !pbk.is_empty() {
        security = "reality".to_string();
    }
    if security != "reality" {
        return Err(format!(
            "unsupported security '{security}': mini-vless only supports security=reality"
        ));
    }
    if net_type != "tcp" && net_type != "raw" && !net_type.is_empty() {
        return Err(format!(
            "unsupported transport type '{net_type}': mini-vless only supports TCP/raw"
        ));
    }
    if encryption.is_empty() || encryption.eq_ignore_ascii_case("none") {
        encryption = "none".to_string();
    } else {
        parse_vless_encryption(&encryption)?;
    }

    if pbk.is_empty() {
        return Err("missing required query parameter 'pbk' (REALITY public key)".to_string());
    }
    parse_public_key(&pbk)?;
    parse_short_id(&sid)?;
    if sni.is_empty() {
        sni = server.clone();
    }
    if !pqv.is_empty() {
        parse_mldsa65_verify(&pqv)?;
    }

    let normalized_flow = match flow.as_str() {
        "" => String::new(),
        "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => "xtls-rprx-vision".to_string(),
        other => {
            return Err(format!(
                "unsupported flow '{other}': expected 'xtls-rprx-vision' or empty"
            ));
        }
    };

    let name = raw_frag
        .map(percent_decode)
        .map(|s| {
            s.chars()
                .filter(|c| !is_zero_width(*c))
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty());

    let fingerprint = if is_supported_fingerprint(&fp) {
        fp
    } else {
        "chrome140".to_string()
    };

    Ok(ParsedUriFields {
        server,
        port,
        uuid: uuid_str,
        sni,
        public_key: pbk,
        short_id: sid,
        encryption,
        fingerprint,
        flow: normalized_flow,
        mldsa65_verify: pqv,
        name,
    })
}

/// Convert a `vless://...` URI into a validated TOML configuration string and parsed `Config`.
pub fn toml_from_vless_uri(
    uri: &str,
    listen: &str,
    udp_listen: &str,
    workers: usize,
) -> Result<(String, Config), String> {
    let f = parse_vless_uri_fields(uri)?;

    let mut toml_str = format!(
        "listen = \"{}\"\n\
         udp_listen = \"{}\"\n\
         workers = {}\n\
         server = \"{}\"\n\
         port = {}\n\
         uuid = \"{}\"\n\
         sni = \"{}\"\n\
         public_key = \"{}\"\n\
         short_id = \"{}\"\n\
         encryption = \"{}\"\n\
         fingerprint = \"{}\"\n\
         flow = \"{}\"\n",
        toml_escape(listen),
        toml_escape(udp_listen),
        workers,
        toml_escape(&f.server),
        f.port,
        toml_escape(&f.uuid),
        toml_escape(&f.sni),
        toml_escape(&f.public_key),
        toml_escape(&f.short_id),
        toml_escape(&f.encryption),
        toml_escape(&f.fingerprint),
        toml_escape(&f.flow),
    );
    if !f.mldsa65_verify.is_empty() {
        toml_str.push_str(&format!(
            "mldsa65_verify = \"{}\"\n",
            toml_escape(&f.mldsa65_verify)
        ));
    }

    let cfg = Config::from_toml_str(&toml_str)?;
    Ok((toml_str, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_section5_template() {
        let toml = r#"
listen = "127.0.0.1:10800"
workers = 0
server = "1.2.3.4"
port = 443
uuid = "11111111-2222-3333-4444-555555555555"
sni = "www.example.com"
public_key = "qlNh2VyPPr3z-m0vSgoTxKKuZUbR2FqMDTLsMOk3ZEo"
short_id = "0123456789abcdef"
fingerprint = "chrome140"
flow = "xtls-rprx-vision"
"#;
        let cfg = Config::from_toml_str(toml).expect("valid config");
        assert_eq!(cfg.listen.to_string(), "127.0.0.1:10800");
        assert_eq!(cfg.udp_listen.unwrap().to_string(), "0.0.0.0:10801");
        assert_eq!(cfg.port, 443);
        assert!(cfg.vless_enc.is_none());
        assert!(cfg.mldsa65_verify.is_none());
        assert_eq!(cfg.fingerprint, "chrome140");
        assert_eq!(cfg.flow, "xtls-rprx-vision");
    }

    #[test]
    fn parse_empty_and_partial_short_id() {
        assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
        assert_eq!(
            parse_short_id("abcd").unwrap(),
            [0xab, 0xcd, 0, 0, 0, 0, 0, 0]
        );
        assert!(parse_short_id("abc").is_err());
        assert!(parse_short_id("0123456789abcdef00").is_err());
    }

    #[test]
    fn parse_public_key_variants() {
        let unpadded = "qlNh2VyPPr3z-m0vSgoTxKKuZUbR2FqMDTLsMOk3ZEo";
        let padded = "qlNh2VyPPr3z-m0vSgoTxKKuZUbR2FqMDTLsMOk3ZEo=";
        assert_eq!(
            parse_public_key(unpadded).unwrap(),
            parse_public_key(padded).unwrap()
        );
        assert!(parse_public_key("short").is_err());
    }

    #[test]
    fn reject_bad_uuid() {
        assert!(parse_uuid("not-a-uuid").is_err());
        assert!(parse_uuid("11111111-2222-3333-4444-55555555555g").is_err());
    }

    #[test]
    fn parse_vless_reality_uris_and_inferred_security() {
        let pqv = URL_SAFE_NO_PAD.encode(vec![0x12u8; 1952]);
        let enc_x25519 = format!(
            "mlkem768x25519plus.native.0rtt.{}",
            URL_SAFE_NO_PAD.encode([0x34u8; 32])
        );
        let enc_mlkem = format!(
            "mlkem768x25519plus.xorpub.1rtt.100-200-300.{}",
            URL_SAFE_NO_PAD.encode([0x56u8; 1184])
        );

        // User-style URI: security omitted, sni omitted, encryption=mlkem768x25519plus..., pqv present
        let uri_inferred = format!(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption={}&flow=xtls-rprx-vision&fp=chrome&pbk=qlNh2VyPPr3z-m0vSgoTxKKuZUbR2FqMDTLsMOk3ZEo&pqv={}",
            enc_x25519, pqv
        );
        let (toml, cfg) =
            toml_from_vless_uri(&uri_inferred, "127.0.0.1:10800", "0.0.0.0:10801", 0).unwrap();
        assert_eq!(cfg.server, "203.0.113.10");
        assert_eq!(cfg.sni, "203.0.113.10");
        assert_eq!(cfg.flow, "xtls-rprx-vision");
        assert_eq!(cfg.mldsa65_verify.as_ref().unwrap().len(), 1952);
        let ve = cfg.vless_enc.as_ref().unwrap();
        assert_eq!(ve.xor_mode, 0);
        assert!(ve.enable_0rtt);
        assert_eq!(ve.keys.len(), 1);
        assert_eq!(ve.keys[0].len(), 32);
        assert!(toml.contains("mldsa65_verify = "));

        // ML-KEM-768 encryption with padding segment
        let ve2 = parse_vless_encryption(&enc_mlkem).unwrap();
        assert_eq!(ve2.xor_mode, 1);
        assert!(!ve2.enable_0rtt);
        assert_eq!(ve2.padding, "100-200-300");
        assert_eq!(ve2.keys[0].len(), 1184);

        // Reject invalid pqv length and invalid encryption, preserving true Base64Url error (no "Invalid symbol 45")
        assert!(parse_mldsa65_verify("AAAA").is_err());
        let bad_pqv_err = parse_mldsa65_verify("4V-5cz").unwrap_err();
        assert!(!bad_pqv_err.contains("Invalid symbol 45"), "unexpected masked error: {bad_pqv_err}");
        assert!(parse_vless_encryption("mlkem768x25519plus.bad.0rtt.AAAA").is_err());

        // Multi-line wrapped URI with trailing '=' padding on pqv
        let pqv_padded = format!("{pqv}=");
        let wrapped_uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption={}\n  &flow=xtls-rprx-vision&pbk=qlNh2VyPPr3z-m0vSgoTxKKuZUbR2FqMDTLsMOk3ZEo&pqv={}\n  {}#Wrapped Node",
            enc_x25519,
            &pqv_padded[..1000],
            &pqv_padded[1000..],
        );
        let (_, cfg_wrapped) =
            toml_from_vless_uri(&wrapped_uri, "127.0.0.1:10800", "0.0.0.0:10801", 0).unwrap();
        assert_eq!(cfg_wrapped.mldsa65_verify.unwrap().len(), 1952);
    }
}
