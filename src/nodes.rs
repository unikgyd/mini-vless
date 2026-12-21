use crate::config::{
    decode_b64_flexible, parse_raw_config, parse_vless_uri_fields, toml_escape, Config,
    ParsedUriFields,
};
use serde::Deserialize;
use std::fs;
use std::path::Path;

pub const DEFAULT_NODES_PATH: &str = "/etc/mini-vless/nodes.toml";

#[derive(Debug, Clone, Deserialize)]
pub struct NodeEntry {
    pub name: String,
    pub server: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub uuid: String,
    #[serde(default)]
    pub sni: String,
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default = "default_encryption")]
    pub encryption: String,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default = "default_flow")]
    pub flow: String,
    #[serde(default)]
    pub mldsa65_verify: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeStore {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_udp_listen")]
    pub udp_listen: String,
    #[serde(default)]
    pub workers: usize,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_udp_timeout")]
    pub udp_timeout_secs: u64,
    #[serde(default)]
    pub active: String,
    #[serde(default)]
    pub nodes: Vec<NodeEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    pub added: usize,
    pub updated: usize,
    pub total: usize,
    pub active: String,
    pub replaced: bool,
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

impl Default for NodeStore {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            udp_listen: default_udp_listen(),
            workers: 0,
            connect_timeout_secs: default_connect_timeout(),
            idle_timeout_secs: default_idle_timeout(),
            udp_timeout_secs: default_udp_timeout(),
            active: String::new(),
            nodes: Vec::new(),
        }
    }
}

impl NodeEntry {
    pub fn from_uri_fields(f: ParsedUriFields) -> Self {
        let fallback_name = format!("{}:{}", f.server, f.port);
        Self {
            name: f.name.unwrap_or(fallback_name),
            server: f.server,
            port: f.port,
            uuid: f.uuid,
            sni: f.sni,
            public_key: f.public_key,
            short_id: f.short_id,
            encryption: f.encryption,
            fingerprint: f.fingerprint,
            flow: f.flow,
            mldsa65_verify: f.mldsa65_verify,
        }
    }

    pub fn fallback_name(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    fn identity_key(&self) -> (&str, u16, String, String, &str, String, &str, &str) {
        (
            self.server.trim(),
            self.port,
            self.uuid.trim().to_ascii_lowercase(),
            self.sni.trim().to_ascii_lowercase(),
            self.public_key.trim(),
            self.short_id.trim().to_ascii_lowercase(),
            self.encryption.trim(),
            self.mldsa65_verify.trim(),
        )
    }

    pub fn short_enc(&self) -> &'static str {
        if self.encryption.trim().is_empty() || self.encryption.eq_ignore_ascii_case("none") {
            "none"
        } else {
            "mlkem768"
        }
    }

    pub fn has_pqv(&self) -> bool {
        !self.mldsa65_verify.trim().is_empty()
    }
}

impl NodeStore {
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        toml::from_str(s).map_err(|e| format!("invalid nodes TOML: {e}"))
    }

    pub fn load_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read nodes file {}: {e}", path.as_ref().display()))?;
        Self::from_toml_str(&content)
    }

    /// Seed a `NodeStore` from an existing single-node `config.toml` if initialized.
    pub fn from_legacy_config_str(toml_str: &str) -> Result<Option<Self>, String> {
        let raw = parse_raw_config(toml_str)?;
        let mut store = NodeStore {
            listen: raw.listen,
            udp_listen: raw.udp_listen,
            workers: raw.workers,
            connect_timeout_secs: raw.connect_timeout_secs.max(1),
            idle_timeout_secs: raw.idle_timeout_secs.max(5),
            udp_timeout_secs: raw.udp_timeout_secs.max(5),
            active: String::new(),
            nodes: Vec::new(),
        };
        let server = raw.server.trim();
        if !server.is_empty() && server != "your.server.ip" {
            let name = format!("{}:{}", server, raw.port);
            let sni = if raw.sni.trim().is_empty() {
                server.to_string()
            } else {
                raw.sni.trim().to_string()
            };
            let enc = if raw.encryption.trim().is_empty() {
                "none".to_string()
            } else {
                raw.encryption.trim().to_string()
            };
            let fp = if raw.fingerprint.trim().is_empty() {
                "chrome140".to_string()
            } else {
                raw.fingerprint.trim().to_string()
            };
            let entry = NodeEntry {
                name: name.clone(),
                server: server.to_string(),
                port: raw.port,
                uuid: raw.uuid.trim().to_string(),
                sni,
                public_key: raw.public_key.trim().to_string(),
                short_id: raw.short_id.trim().to_string(),
                encryption: enc,
                fingerprint: fp,
                flow: raw.flow.trim().to_string(),
                mldsa65_verify: raw.mldsa65_verify.trim().to_string(),
            };
            store.active = name;
            store.nodes.push(entry);
            Ok(Some(store))
        } else {
            Ok(None)
        }
    }

    /// Load `nodes_path` if present; otherwise seed from `config_path` if initialized.
    pub fn load_or_seed<P: AsRef<Path>, Q: AsRef<Path>>(
        nodes_path: P,
        config_path: Q,
    ) -> Result<Self, String> {
        if nodes_path.as_ref().is_file() {
            return Self::load_file(nodes_path);
        }
        if config_path.as_ref().is_file() {
            let content = fs::read_to_string(config_path.as_ref()).map_err(|e| {
                format!(
                    "failed to read config {}: {e}",
                    config_path.as_ref().display()
                )
            })?;
            if let Some(seeded) = Self::from_legacy_config_str(&content)? {
                return Ok(seeded);
            }
        }
        Ok(Self::default())
    }

    pub fn unique_name(&self, desired: &str, ignore_idx: Option<usize>) -> String {
        let base = if desired.trim().is_empty() {
            "node"
        } else {
            desired.trim()
        };
        let exists = |cand: &str| {
            self.nodes
                .iter()
                .enumerate()
                .any(|(i, n)| Some(i) != ignore_idx && n.name == cand)
        };
        if !exists(base) {
            return base.to_string();
        }
        let mut n = 2usize;
        loop {
            let cand = format!("{base}-{n}");
            if !exists(&cand) {
                return cand;
            }
            n += 1;
        }
    }

    pub fn import_entries(
        &mut self,
        entries: Vec<NodeEntry>,
        replace: bool,
        activate_first: bool,
    ) -> Result<ImportSummary, String> {
        if entries.is_empty() {
            return Err("no valid vless:// URIs found to import".to_string());
        }

        // Validate all entries against our config parser before mutating store
        for entry in &entries {
            self.config_for_entry(entry)?;
        }

        if replace {
            self.nodes.clear();
            self.active.clear();
        }

        let mut added = 0usize;
        let mut updated = 0usize;
        let mut first_name: Option<String> = None;

        for mut entry in entries {
            let existing_idx = self
                .nodes
                .iter()
                .position(|n| n.identity_key() == entry.identity_key());
            if let Some(idx) = existing_idx {
                let incoming_is_fallback = entry.name == entry.fallback_name();
                if !incoming_is_fallback {
                    let unique = self.unique_name(&entry.name, Some(idx));
                    let was_active = self.active == self.nodes[idx].name;
                    self.nodes[idx].name = unique.clone();
                    if was_active {
                        self.active = unique;
                    }
                }
                if self.nodes[idx].flow != entry.flow
                    || self.nodes[idx].fingerprint != entry.fingerprint
                {
                    self.nodes[idx].flow = entry.flow;
                    self.nodes[idx].fingerprint = entry.fingerprint;
                }
                if first_name.is_none() {
                    first_name = Some(self.nodes[idx].name.clone());
                }
                updated += 1;
            } else {
                entry.name = self.unique_name(&entry.name, None);
                if first_name.is_none() {
                    first_name = Some(entry.name.clone());
                }
                self.nodes.push(entry);
                added += 1;
            }
        }

        if replace || activate_first || self.active.is_empty() || self.active_index().is_none() {
            if let Some(name) = first_name {
                self.active = name;
            }
        }

        Ok(ImportSummary {
            added,
            updated,
            total: self.nodes.len(),
            active: self.active.clone(),
            replaced: replace,
        })
    }

    pub fn active_index(&self) -> Option<usize> {
        if self.nodes.is_empty() {
            return None;
        }
        self.nodes.iter().position(|n| n.name == self.active)
    }

    pub fn resolve_index(&self, selector: &str) -> Result<usize, String> {
        let sel = selector.trim();
        if sel.is_empty() {
            return Err("node selector must not be empty".to_string());
        }
        if self.nodes.is_empty() {
            return Err("no nodes configured; import one first".to_string());
        }
        if let Some(i) = self.nodes.iter().position(|n| n.name == sel) {
            return Ok(i);
        }
        if let Ok(num) = sel.parse::<usize>() {
            if num >= 1 && num <= self.nodes.len() {
                return Ok(num - 1);
            }
        }
        let lower = sel.to_ascii_lowercase();
        let ci_matches: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.name.to_ascii_lowercase() == lower)
            .map(|(i, _)| i)
            .collect();
        if ci_matches.len() == 1 {
            return Ok(ci_matches[0]);
        }
        if ci_matches.len() > 1 {
            return Err(format!("ambiguous node name '{sel}'"));
        }
        Err(format!(
            "node '{sel}' not found (use 'mini-vless list' to view available nodes)"
        ))
    }

    pub fn use_node(&mut self, selector: &str) -> Result<&NodeEntry, String> {
        let idx = self.resolve_index(selector)?;
        self.active = self.nodes[idx].name.clone();
        Ok(&self.nodes[idx])
    }

    pub fn remove_node(&mut self, selector: &str) -> Result<(NodeEntry, Option<String>), String> {
        let idx = self.resolve_index(selector)?;
        let removed = self.nodes.remove(idx);
        let new_active = if self.active == removed.name {
            if let Some(first) = self.nodes.first() {
                self.active = first.name.clone();
                Some(self.active.clone())
            } else {
                self.active.clear();
                None
            }
        } else {
            None
        };
        Ok((removed, new_active))
    }

    pub fn render_config_toml(&self, entry: &NodeEntry) -> String {
        let mut s = format!(
            "listen = \"{}\"\n\
             udp_listen = \"{}\"\n\
             workers = {}\n\
             connect_timeout_secs = {}\n\
             idle_timeout_secs = {}\n\
             udp_timeout_secs = {}\n\
             server = \"{}\"\n\
             port = {}\n\
             uuid = \"{}\"\n\
             sni = \"{}\"\n\
             public_key = \"{}\"\n\
             short_id = \"{}\"\n\
             encryption = \"{}\"\n\
             fingerprint = \"{}\"\n\
             flow = \"{}\"\n",
            toml_escape(&self.listen),
            toml_escape(&self.udp_listen),
            self.workers,
            self.connect_timeout_secs.max(1),
            self.idle_timeout_secs.max(5),
            self.udp_timeout_secs.max(5),
            toml_escape(&entry.server),
            entry.port,
            toml_escape(&entry.uuid),
            toml_escape(&entry.sni),
            toml_escape(&entry.public_key),
            toml_escape(&entry.short_id),
            toml_escape(&entry.encryption),
            toml_escape(&entry.fingerprint),
            toml_escape(&entry.flow),
        );
        if !entry.mldsa65_verify.is_empty() {
            s.push_str(&format!(
                "mldsa65_verify = \"{}\"\n",
                toml_escape(&entry.mldsa65_verify)
            ));
        }
        s
    }

    pub fn config_for_entry(&self, entry: &NodeEntry) -> Result<Config, String> {
        let toml_str = self.render_config_toml(entry);
        Config::from_toml_str(&toml_str)
    }

    pub fn render_active_config_toml(&self) -> Result<Option<String>, String> {
        let Some(idx) = self.active_index() else {
            return Ok(None);
        };
        let entry = &self.nodes[idx];
        let toml_str = self.render_config_toml(entry);
        Config::from_toml_str(&toml_str)?;
        Ok(Some(toml_str))
    }

    pub fn to_toml_string(&self) -> String {
        let mut s = format!(
            "listen = \"{}\"\n\
             udp_listen = \"{}\"\n\
             workers = {}\n\
             connect_timeout_secs = {}\n\
             idle_timeout_secs = {}\n\
             udp_timeout_secs = {}\n\
             active = \"{}\"\n",
            toml_escape(&self.listen),
            toml_escape(&self.udp_listen),
            self.workers,
            self.connect_timeout_secs.max(1),
            self.idle_timeout_secs.max(5),
            self.udp_timeout_secs.max(5),
            toml_escape(&self.active),
        );
        for n in &self.nodes {
            s.push_str(&format!(
                "\n[[nodes]]\n\
                 name = \"{}\"\n\
                 server = \"{}\"\n\
                 port = {}\n\
                 uuid = \"{}\"\n\
                 sni = \"{}\"\n\
                 public_key = \"{}\"\n\
                 short_id = \"{}\"\n\
                 encryption = \"{}\"\n\
                 fingerprint = \"{}\"\n\
                 flow = \"{}\"\n",
                toml_escape(&n.name),
                toml_escape(&n.server),
                n.port,
                toml_escape(&n.uuid),
                toml_escape(&n.sni),
                toml_escape(&n.public_key),
                toml_escape(&n.short_id),
                toml_escape(&n.encryption),
                toml_escape(&n.fingerprint),
                toml_escape(&n.flow),
            ));
            if !n.mldsa65_verify.is_empty() {
                s.push_str(&format!(
                    "mldsa65_verify = \"{}\"\n",
                    toml_escape(&n.mldsa65_verify)
                ));
            }
        }
        s
    }

    pub fn save_atomic<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        write_file_atomic(path.as_ref(), &self.to_toml_string())
    }

    pub fn save_active_config_atomic<P: AsRef<Path>>(&self, config_path: P) -> Result<bool, String> {
        match self.render_active_config_toml()? {
            Some(content) => {
                write_file_atomic(config_path.as_ref(), &content)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

pub fn write_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, content)
        .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to replace {}: {e}", path.display())
    })
}

fn find_vless_starts(s: &str) -> Vec<usize> {
    let bytes = s.as_bytes();
    let needle = b"vless://";
    let mut starts = Vec::new();
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            starts.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    starts
}

/// Parse one or more `vless://` URIs (multi-line, wrapped >4KB PQ URIs, or Base64 subscription text).
pub fn parse_vless_uris(input: &str) -> Result<Vec<NodeEntry>, String> {
    let decoded_storage: String;
    let source = if !find_vless_starts(input).is_empty() {
        input
    } else if let Ok(bytes) = decode_b64_flexible(input) {
        if let Ok(text) = String::from_utf8(bytes) {
            if !find_vless_starts(&text).is_empty() {
                decoded_storage = text;
                &decoded_storage
            } else {
                return Err("input does not contain any 'vless://' URI".to_string());
            }
        } else {
            return Err("input does not contain any 'vless://' URI".to_string());
        }
    } else {
        return Err("input does not contain any 'vless://' URI".to_string());
    };

    let starts = find_vless_starts(source);
    let mut out = Vec::with_capacity(starts.len());
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(source.len());
        let raw_uri = &source[start..end];
        let fields = parse_vless_uri_fields(raw_uri)
            .map_err(|e| format!("URI #{} error: {e}", i + 1))?;
        out.push(NodeEntry::from_uri_fields(fields));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;

    const TEST_PBK: &str = "qlNh2VyPPr3z-m0vSgoTxKKuZUbR2FqMDTLsMOk3ZEo";
    const TEST_UUID: &str = "11111111-2222-3333-4444-555555555555";

    fn sample_uri(server: &str, port: u16, remark: &str) -> String {
        format!(
            "vless://{TEST_UUID}@{server}:{port}?security=reality&sni=www.example.com&pbk={TEST_PBK}&sid=01020304&flow=xtls-rprx-vision#{remark}"
        )
    }

    #[test]
    fn parse_multiple_and_wrapped_pq_uris() {
        let pqv = URL_SAFE_NO_PAD.encode(vec![0x12u8; 1952]);
        let u1 = format!(
            "vless://{TEST_UUID}@203.0.113.10:443?pbk={TEST_PBK}\n  &pqv={}\n  {}&flow=xtls-rprx-vision#Node%20One",
            &pqv[..900],
            &pqv[900..],
        );
        let u2 = sample_uri("203.0.113.20", 8443, "Node Two");
        let combined = format!("{u1}\n{u2}\n");

        let nodes = parse_vless_uris(&combined).expect("parse multi");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "Node One");
        assert_eq!(nodes[0].server, "203.0.113.10");
        assert_eq!(nodes[0].mldsa65_verify.len(), pqv.len());
        assert_eq!(nodes[1].name, "Node Two");
        assert_eq!(nodes[1].port, 8443);
    }

    #[test]
    fn parse_base64_subscription() {
        let text = format!(
            "{}\n{}\n",
            sample_uri("203.0.113.1", 443, "HK"),
            sample_uri("203.0.113.2", 443, "SG")
        );
        let b64 = STANDARD.encode(text);
        let nodes = parse_vless_uris(&b64).expect("parse b64 sub");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "HK");
        assert_eq!(nodes[1].name, "SG");
    }

    #[test]
    fn store_append_replace_dedup_use_remove() {
        let mut store = NodeStore::default();
        let n1 = parse_vless_uris(&sample_uri("203.0.113.1", 443, "Alpha")).unwrap();
        let s1 = store.import_entries(n1, false, false).unwrap();
        assert_eq!(s1.added, 1);
        assert_eq!(s1.active, "Alpha");

        // Append duplicate with new remark + duplicate name for different server
        let u_dup = sample_uri("203.0.113.1", 443, "Alpha-New");
        let u_same_name = sample_uri("203.0.113.2", 443, "Alpha-New");
        let batch = parse_vless_uris(&format!("{u_dup}\n{u_same_name}")).unwrap();
        let s2 = store.import_entries(batch, false, false).unwrap();
        assert_eq!(s2.updated, 1);
        assert_eq!(s2.added, 1);
        assert_eq!(s2.total, 2);
        assert_eq!(store.nodes[0].name, "Alpha-New");
        assert_eq!(store.nodes[1].name, "Alpha-New-2");
        assert_eq!(store.active, "Alpha-New");

        // Switch by 1-based index
        store.use_node("2").unwrap();
        assert_eq!(store.active, "Alpha-New-2");

        // Remove active -> falls back to remaining node
        let (removed, next_active) = store.remove_node("2").unwrap();
        assert_eq!(removed.server, "203.0.113.2");
        assert_eq!(next_active.as_deref(), Some("Alpha-New"));

        // Replace overwrites pool
        let rep = parse_vless_uris(&sample_uri("203.0.113.9", 443, "Only")).unwrap();
        let s3 = store.import_entries(rep, true, false).unwrap();
        assert!(s3.replaced);
        assert_eq!(s3.total, 1);
        assert_eq!(s3.active, "Only");

        // Round-trip TOML serialization
        let serialized = store.to_toml_string();
        let parsed = NodeStore::from_toml_str(&serialized).unwrap();
        assert_eq!(parsed.active, "Only");
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].server, "203.0.113.9");
    }

    #[test]
    fn seed_from_legacy_config() {
        let legacy = format!(
            "listen = \"0.0.0.0:10800\"\n\
             udp_listen = \"0.0.0.0:10801\"\n\
             workers = 2\n\
             server = \"203.0.113.5\"\n\
             port = 443\n\
             uuid = \"{TEST_UUID}\"\n\
             sni = \"www.example.com\"\n\
             public_key = \"{TEST_PBK}\"\n\
             short_id = \"01020304\"\n\
             encryption = \"none\"\n\
             fingerprint = \"chrome140\"\n\
             flow = \"xtls-rprx-vision\"\n"
        );
        let store = NodeStore::from_legacy_config_str(&legacy)
            .unwrap()
            .expect("seeded");
        assert_eq!(store.workers, 2);
        assert_eq!(store.active, "203.0.113.5:443");
        assert_eq!(store.nodes.len(), 1);

        let placeholder = legacy.replace("203.0.113.5", "your.server.ip");
        assert!(NodeStore::from_legacy_config_str(&placeholder)
            .unwrap()
            .is_none());
    }
}
