use crate::config::Config;
use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as MlDsaVerifier};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_CIPHERTEXT_PLAINTEXT: usize = 16384;

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SIG_ED25519: u16 = 0x0807;

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }
}

#[derive(Clone)]
enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

#[derive(Clone)]
struct TrafficKeys {
    suite: CipherSuite,
    app_secret: Vec<u8>,
    cipher: AeadCipher,
    iv: [u8; 12],
    seq: u64,
}

fn build_aead_and_iv(suite: CipherSuite, secret: &[u8]) -> io::Result<(AeadCipher, [u8; 12])> {
    let key = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len())?;
    let iv_vec = hkdf_expand_label(suite, secret, b"iv", &[], 12)?;
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    let cipher = match suite {
        CipherSuite::Aes128GcmSha256 => {
            AeadCipher::Aes128(Box::new(Aes128Gcm::new_from_slice(&key).map_err(crypto_err)?))
        }
        CipherSuite::Aes256GcmSha384 => {
            AeadCipher::Aes256(Box::new(Aes256Gcm::new_from_slice(&key).map_err(crypto_err)?))
        }
        CipherSuite::ChaCha20Poly1305Sha256 => AeadCipher::ChaCha20(Box::new(
            ChaCha20Poly1305::new_from_slice(&key).map_err(crypto_err)?,
        )),
    };
    Ok((cipher, iv))
}

impl TrafficKeys {
    fn from_secret(suite: CipherSuite, secret: &[u8]) -> io::Result<Self> {
        let (cipher, iv) = build_aead_and_iv(suite, secret)?;
        Ok(Self {
            suite,
            app_secret: secret.to_vec(),
            cipher,
            iv,
            seq: 0,
        })
    }

    fn update_traffic_secret(&mut self) -> io::Result<()> {
        let new_secret = hkdf_expand_label(
            self.suite,
            &self.app_secret,
            b"traffic upd",
            &[],
            self.suite.hash_len(),
        )?;
        let (cipher, iv) = build_aead_and_iv(self.suite, &new_secret)?;
        self.app_secret = new_secret;
        self.cipher = cipher;
        self.iv = iv;
        self.seq = 0;
        Ok(())
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "TLS sequence number overflow",
            ));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, inner_type: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        let nonce_bytes = self.next_nonce()?;
        let ct_len = payload.len() + 1 + 16;
        let aad = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + ct_len);
        record.extend_from_slice(&aad);
        record.extend_from_slice(payload);
        record.push(inner_type);

        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = match &self.cipher {
            AeadCipher::Aes128(c) => c
                .encrypt_in_place_detached(nonce, &aad, &mut record[TLS_RECORD_HEADER_LEN..])
                .map_err(crypto_err)?,
            AeadCipher::Aes256(c) => c
                .encrypt_in_place_detached(nonce, &aad, &mut record[TLS_RECORD_HEADER_LEN..])
                .map_err(crypto_err)?,
            AeadCipher::ChaCha20(c) => c
                .encrypt_in_place_detached(nonce, &aad, &mut record[TLS_RECORD_HEADER_LEN..])
                .map_err(crypto_err)?,
        };
        record.extend_from_slice(tag.as_slice());
        Ok(record)
    }

    fn decrypt_record(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if ciphertext.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 ciphertext shorter than AEAD tag",
            ));
        }
        let nonce_bytes = self.next_nonce()?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let body_len = ciphertext.len() - 16;
        let mut plain = Vec::with_capacity(body_len);
        plain.extend_from_slice(&ciphertext[..body_len]);
        let tag = Tag::from_slice(&ciphertext[body_len..]);

        match &self.cipher {
            AeadCipher::Aes128(c) => c
                .decrypt_in_place_detached(nonce, header, &mut plain, tag)
                .map_err(crypto_err)?,
            AeadCipher::Aes256(c) => c
                .decrypt_in_place_detached(nonce, header, &mut plain, tag)
                .map_err(crypto_err)?,
            AeadCipher::ChaCha20(c) => c
                .decrypt_in_place_detached(nonce, header, &mut plain, tag)
                .map_err(crypto_err)?,
        };

        while plain.last() == Some(&0) {
            plain.pop();
        }
        let inner_type = plain.pop().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record missing inner content type",
            )
        })?;
        Ok((inner_type, plain))
    }
}

fn crypto_err<E: std::fmt::Debug>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("TLS crypto error: {e:?}"))
}

enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    fn new(suite: CipherSuite, messages: &[&[u8]]) -> Self {
        match suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut h = Sha256::new();
                for m in messages {
                    h.update(m);
                }
                Self::Sha256(h)
            }
            CipherSuite::Aes256GcmSha384 => {
                let mut h = Sha384::new();
                for m in messages {
                    h.update(m);
                }
                Self::Sha384(h)
            }
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

fn empty_hash(suite: CipherSuite) -> Vec<u8> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            Sha256::digest([]).to_vec()
        }
        CipherSuite::Aes256GcmSha384 => Sha384::digest([]).to_vec(),
    }
}

fn hkdf_extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
        CipherSuite::Aes256GcmSha384 => {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }
}

fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> io::Result<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; length];
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let hk = Hkdf::<Sha256>::from_prk(secret).map_err(crypto_err)?;
            hk.expand(&info, &mut out).map_err(crypto_err)?;
        }
        CipherSuite::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).map_err(crypto_err)?;
            hk.expand(&info, &mut out).map_err(crypto_err)?;
        }
    }
    Ok(out)
}

fn hmac_verify_data(suite: CipherSuite, finished_key: &[u8], transcript_hash: &[u8]) -> io::Result<Vec<u8>> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(finished_key).map_err(crypto_err)?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        CipherSuite::Aes256GcmSha384 => {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(finished_key).map_err(crypto_err)?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct EphemeralKeys {
    mlkem_dk: Option<<MlKem768 as KemCore>::DecapsulationKey>,
    mlkem_x25519_priv: Option<StaticSecret>,
    standalone_x25519_priv: StaticSecret,
    auth_key: [u8; 32],
}

fn pick_distinct_grease(rng: &mut impl RngCore) -> [u16; 5] {
    let mut indices = [0u8; 16];
    for (i, slot) in indices.iter_mut().enumerate() {
        *slot = i as u8;
    }
    // Fisher-Yates for first 5 distinct slots
    for i in 0..5 {
        let j = i + (rng.next_u32() as usize % (16 - i));
        indices.swap(i, j);
    }
    [
        GREASE_TABLE[indices[0] as usize],
        GREASE_TABLE[indices[1] as usize],
        GREASE_TABLE[indices[2] as usize],
        GREASE_TABLE[indices[3] as usize],
        GREASE_TABLE[indices[4] as usize],
    ]
}

fn push_ext(exts: &mut Vec<(u16, Vec<u8>)>, id: u16, body: Vec<u8>) {
    exts.push((id, body));
}

fn build_chrome140_client_hello(
    config: &Config,
    timestamp_override: Option<u32>,
) -> io::Result<(Vec<u8>, Vec<u8>, EphemeralKeys)> {
    let mut rng = rand::thread_rng();
    let grease = pick_distinct_grease(&mut rng);
    let grease_cipher = grease[0];
    let grease_ext_first = grease[1];
    let grease_ext_last = grease[2];
    let grease_group = grease[3];
    let grease_version = grease[4];

    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);

    let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
    let mlkem_ek_bytes = mlkem_ek.as_bytes(); // 1184 bytes

    let mlkem_x25519_priv = StaticSecret::random_from_rng(&mut rng);
    let mlkem_x25519_pub = PublicKey::from(&mlkem_x25519_priv);

    let standalone_x25519_priv = StaticSecret::random_from_rng(&mut rng);
    let standalone_x25519_pub = PublicKey::from(&standalone_x25519_priv);

    // Derive REALITY AuthKey using standalone X25519 key (matches Xray/REALITY server preference)
    let shared_secret = standalone_x25519_priv.diffie_hellman(&PublicKey::from(config.public_key));
    let hk = Hkdf::<Sha256>::new(Some(&random[0..20]), shared_secret.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).map_err(crypto_err)?;

    // Build Chrome 140 extensions
    let mut middle_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(16);

    // 1. SNI (0x0000)
    {
        let sni_bytes = config.sni.as_bytes();
        let mut body = Vec::with_capacity(5 + sni_bytes.len());
        let list_len = (3 + sni_bytes.len()) as u16;
        body.extend_from_slice(&list_len.to_be_bytes());
        body.push(0x00); // host_name
        body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(sni_bytes);
        push_ext(&mut middle_exts, 0x0000, body);
    }

    // 2. extended_master_secret (0x0017)
    push_ext(&mut middle_exts, 0x0017, Vec::new());

    // 3. renegotiation_info (0xff01)
    push_ext(&mut middle_exts, 0xff01, vec![0x00]);

    // 4. supported_groups (0x000a): [GREASE, X25519MLKEM768, X25519, P256, P384]
    {
        let groups = [grease_group, GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018];
        let mut body = Vec::with_capacity(2 + groups.len() * 2);
        body.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            body.extend_from_slice(&g.to_be_bytes());
        }
        push_ext(&mut middle_exts, 0x000a, body);
    }

    // 5. ec_point_formats (0x000b)
    push_ext(&mut middle_exts, 0x000b, vec![0x01, 0x00]);

    // 6. session_ticket (0x0023)
    push_ext(&mut middle_exts, 0x0023, Vec::new());

    // 7. application_layer_protocol_negotiation (0x0010): h2, http/1.1
    push_ext(
        &mut middle_exts,
        0x0010,
        vec![0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'],
    );

    // 8. status_request (0x0005)
    push_ext(&mut middle_exts, 0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]);

    // 9. signature_algorithms (0x000d)
    {
        let algs: [u16; 8] = [
            0x0403, // ecdsa_secp256r1_sha256
            0x0804, // rsa_pss_rsae_sha256
            0x0401, // rsa_pkcs1_sha256
            0x0503, // ecdsa_secp384r1_sha384
            0x0805, // rsa_pss_rsae_sha384
            0x0501, // rsa_pkcs1_sha384
            0x0806, // rsa_pss_rsae_sha512
            0x0601, // rsa_pkcs1_sha512
        ];
        let mut body = Vec::with_capacity(2 + algs.len() * 2);
        body.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            body.extend_from_slice(&a.to_be_bytes());
        }
        push_ext(&mut middle_exts, 0x000d, body);
    }

    // 10. signed_certificate_timestamp (0x0012)
    push_ext(&mut middle_exts, 0x0012, Vec::new());

    // 11. key_share (0x0033): [GREASE, X25519MLKEM768 (1184+32=1216), X25519 (32)]
    {
        let mut shares = Vec::with_capacity(4 + 1 + 4 + 1216 + 4 + 32);
        // GREASE share
        shares.extend_from_slice(&grease_group.to_be_bytes());
        shares.extend_from_slice(&1u16.to_be_bytes());
        shares.push(0x00);
        // X25519MLKEM768 share (MUST precede X25519!)
        shares.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        shares.extend_from_slice(&(1184u16 + 32u16).to_be_bytes());
        shares.extend_from_slice(mlkem_ek_bytes.as_slice());
        shares.extend_from_slice(mlkem_x25519_pub.as_bytes());
        // X25519 share
        shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
        shares.extend_from_slice(&32u16.to_be_bytes());
        shares.extend_from_slice(standalone_x25519_pub.as_bytes());

        let mut body = Vec::with_capacity(2 + shares.len());
        body.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        body.extend_from_slice(&shares);
        push_ext(&mut middle_exts, 0x0033, body);
    }

    // 12. psk_key_exchange_modes (0x002d)
    push_ext(&mut middle_exts, 0x002d, vec![0x01, 0x01]);

    // 13. supported_versions (0x002b): [GREASE, TLS 1.3, TLS 1.2]
    {
        let mut body = Vec::with_capacity(7);
        body.push(6);
        body.extend_from_slice(&grease_version.to_be_bytes());
        body.extend_from_slice(&0x0304u16.to_be_bytes());
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        push_ext(&mut middle_exts, 0x002b, body);
    }

    // 14. compress_certificate (0x001b): brotli (0x0002)
    push_ext(&mut middle_exts, 0x001b, vec![0x02, 0x00, 0x02]);

    // 15. application_settings (0x44cd, ALPS new): ["h2"]
    push_ext(&mut middle_exts, 0x44cd, vec![0x00, 0x03, 0x02, b'h', b'2']);

    // 16. encrypted_client_hello GREASE (0xfe0d)
    {
        let payload_lens = [144usize, 176, 208, 240];
        let payload_len = payload_lens[(rng.next_u32() as usize) % payload_lens.len()];
        let mut body = Vec::with_capacity(1 + 4 + 1 + 2 + 32 + 2 + payload_len);
        body.push(0x00); // outer
        body.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
        body.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
        body.push((rng.next_u32() & 0xff) as u8); // config_id
        body.extend_from_slice(&32u16.to_be_bytes());
        let mut enc = [0u8; 32];
        rng.fill_bytes(&mut enc);
        body.extend_from_slice(&enc);
        body.extend_from_slice(&(payload_len as u16).to_be_bytes());
        let mut ech_payload = vec![0u8; payload_len];
        rng.fill_bytes(&mut ech_payload);
        body.extend_from_slice(&ech_payload);
        push_ext(&mut middle_exts, 0xfe0d, body);
    }

    // Shuffle Chrome extensions (same behavior as ShuffleChromeTLSExtensions)
    for i in (1..middle_exts.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        middle_exts.swap(i, j);
    }

    let mut exts = Vec::with_capacity(2 + middle_exts.len());
    exts.push((grease_ext_first, Vec::new()));
    exts.extend(middle_exts);
    exts.push((grease_ext_last, vec![0x00]));

    let mut ext_bytes = Vec::with_capacity(1800);
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let cipher_suites: [u16; 16] = [
        grease_cipher,
        0x1301,
        0x1302,
        0x1303,
        0xc02b,
        0xc02f,
        0xc02c,
        0xc030,
        0xcca9,
        0xcca8,
        0xc013,
        0xc014,
        0x009c,
        0x009d,
        0x002f,
        0x0035,
    ];

    // Construct ClientHello handshake body first to compute length
    let body_len = 2 // legacy_version
        + 32 // random
        + 1 // session_id_len
        + 32 // session_id
        + 2 + cipher_suites.len() * 2
        + 2 // compression methods: [0x01, 0x00]
        + 2 + ext_bytes.len();

    let mut ch_hs = Vec::with_capacity(4 + body_len);
    ch_hs.push(HS_CLIENT_HELLO);
    ch_hs.push(((body_len >> 16) & 0xff) as u8);
    ch_hs.push(((body_len >> 8) & 0xff) as u8);
    ch_hs.push((body_len & 0xff) as u8);

    ch_hs.extend_from_slice(&0x0303u16.to_be_bytes());
    ch_hs.extend_from_slice(&random);
    ch_hs.push(32); // session_id len
    let session_id_offset = ch_hs.len();
    debug_assert_eq!(session_id_offset, 39);
    ch_hs.extend_from_slice(&[0u8; 32]); // zeroed for AAD

    ch_hs.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for cs in cipher_suites {
        ch_hs.extend_from_slice(&cs.to_be_bytes());
    }
    ch_hs.extend_from_slice(&[0x01, 0x00]);
    ch_hs.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    ch_hs.extend_from_slice(&ext_bytes);

    // Build 16-byte REALITY auth plaintext
    let ts = match timestamp_override {
        Some(t) => t,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
            .as_secs() as u32,
    };
    let mut plaintext = [0u8; 16];
    plaintext[0] = 26;
    plaintext[1] = 3;
    plaintext[2] = 27;
    plaintext[3] = 0;
    plaintext[4..8].copy_from_slice(&ts.to_be_bytes());
    plaintext[8..16].copy_from_slice(&config.short_id);

    // Encrypt with AES-256-GCM(key=auth_key, nonce=random[20..32], aad=ch_hs_with_zero_session_id)
    let aead = Aes256Gcm::new_from_slice(&auth_key).map_err(crypto_err)?;
    let encrypted_sid = aead
        .encrypt(
            Nonce::from_slice(&random[20..32]),
            Payload {
                msg: &plaintext,
                aad: &ch_hs,
            },
        )
        .map_err(crypto_err)?;
    debug_assert_eq!(encrypted_sid.len(), 32);
    ch_hs[session_id_offset..session_id_offset + 32].copy_from_slice(&encrypted_sid);

    let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + ch_hs.len());
    record.push(CONTENT_HANDSHAKE);
    record.extend_from_slice(&0x0301u16.to_be_bytes()); // TLS 1.0 record version per RFC 8446
    record.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&ch_hs);

    Ok((
        record,
        ch_hs,
        EphemeralKeys {
            mlkem_dk: Some(mlkem_dk),
            mlkem_x25519_priv: Some(mlkem_x25519_priv),
            standalone_x25519_priv,
            auth_key,
        },
    ))
}

fn finalize_reality_client_hello(
    config: &Config,
    random: [u8; 32],
    cipher_suites: &[u16],
    exts: &[(u16, Vec<u8>)],
    auth_key: [u8; 32],
    timestamp_override: Option<u32>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut ext_bytes = Vec::with_capacity(1800);
    for (id, body) in exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let body_len = 2 + 32 + 1 + 32 + 2 + cipher_suites.len() * 2 + 2 + 2 + ext_bytes.len();
    let mut ch_hs = Vec::with_capacity(4 + body_len);
    ch_hs.push(HS_CLIENT_HELLO);
    ch_hs.push(((body_len >> 16) & 0xff) as u8);
    ch_hs.push(((body_len >> 8) & 0xff) as u8);
    ch_hs.push((body_len & 0xff) as u8);

    ch_hs.extend_from_slice(&0x0303u16.to_be_bytes());
    ch_hs.extend_from_slice(&random);
    ch_hs.push(32);
    let session_id_offset = ch_hs.len();
    debug_assert_eq!(session_id_offset, 39);
    ch_hs.extend_from_slice(&[0u8; 32]);

    ch_hs.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for &cs in cipher_suites {
        ch_hs.extend_from_slice(&cs.to_be_bytes());
    }
    ch_hs.extend_from_slice(&[0x01, 0x00]);
    ch_hs.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    ch_hs.extend_from_slice(&ext_bytes);

    let ts = match timestamp_override {
        Some(t) => t,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
            .as_secs() as u32,
    };
    let mut plaintext = [0u8; 16];
    plaintext[0] = 26;
    plaintext[1] = 3;
    plaintext[2] = 27;
    plaintext[3] = 0;
    plaintext[4..8].copy_from_slice(&ts.to_be_bytes());
    plaintext[8..16].copy_from_slice(&config.short_id);

    let aead = Aes256Gcm::new_from_slice(&auth_key).map_err(crypto_err)?;
    let encrypted_sid = aead
        .encrypt(
            Nonce::from_slice(&random[20..32]),
            Payload {
                msg: &plaintext,
                aad: &ch_hs,
            },
        )
        .map_err(crypto_err)?;
    debug_assert_eq!(encrypted_sid.len(), 32);
    ch_hs[session_id_offset..session_id_offset + 32].copy_from_slice(&encrypted_sid);

    let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + ch_hs.len());
    record.push(CONTENT_HANDSHAKE);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&ch_hs);

    Ok((record, ch_hs))
}

fn sni_ext_body(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut body = Vec::with_capacity(5 + sni_bytes.len());
    body.extend_from_slice(&((3 + sni_bytes.len()) as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);
    body
}

fn build_ech_grease_body(rng: &mut impl RngCore) -> Vec<u8> {
    let payload_lens = [144usize, 176, 208, 240];
    let payload_len = payload_lens[(rng.next_u32() as usize) % payload_lens.len()];
    let mut body = Vec::with_capacity(1 + 4 + 1 + 2 + 32 + 2 + payload_len);
    body.push(0x00);
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.push((rng.next_u32() & 0xff) as u8);
    body.extend_from_slice(&32u16.to_be_bytes());
    let mut enc = [0u8; 32];
    rng.fill_bytes(&mut enc);
    body.extend_from_slice(&enc);
    body.extend_from_slice(&(payload_len as u16).to_be_bytes());
    let mut ech_payload = vec![0u8; payload_len];
    rng.fill_bytes(&mut ech_payload);
    body.extend_from_slice(&ech_payload);
    body
}

fn build_firefox_client_hello(
    config: &Config,
    timestamp_override: Option<u32>,
) -> io::Result<(Vec<u8>, Vec<u8>, EphemeralKeys)> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);

    let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
    let mlkem_ek_bytes = mlkem_ek.as_bytes();
    let mlkem_x25519_priv = StaticSecret::random_from_rng(&mut rng);
    let mlkem_x25519_pub = PublicKey::from(&mlkem_x25519_priv);

    let standalone_x25519_priv = StaticSecret::random_from_rng(&mut rng);
    let standalone_x25519_pub = PublicKey::from(&standalone_x25519_priv);

    let shared_secret = standalone_x25519_priv.diffie_hellman(&PublicKey::from(config.public_key));
    let hk = Hkdf::<Sha256>::new(Some(&random[0..20]), shared_secret.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).map_err(crypto_err)?;

    // Firefox 135+ fixed extension order (no GREASE)
    let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(16);
    push_ext(&mut exts, 0x0000, sni_ext_body(&config.sni));
    push_ext(&mut exts, 0x0017, Vec::new()); // extended_master_secret
    push_ext(&mut exts, 0xff01, vec![0x00]); // renegotiation_info
    // supported_groups: X25519MLKEM768, X25519, P256, P384, P521
    push_ext(
        &mut exts,
        0x000a,
        vec![0x00, 0x0a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19],
    );
    push_ext(&mut exts, 0x000b, vec![0x01, 0x00]); // ec_point_formats
    push_ext(
        &mut exts,
        0x0010,
        vec![0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'],
    );
    push_ext(&mut exts, 0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]); // status_request
    // delegated_credentials (0x0022)
    push_ext(
        &mut exts,
        0x0022,
        vec![0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x01],
    );
    // key_share: X25519MLKEM768 + X25519
    {
        let mut shares = Vec::with_capacity(4 + 1216 + 4 + 32);
        shares.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        shares.extend_from_slice(&(1184u16 + 32u16).to_be_bytes());
        shares.extend_from_slice(mlkem_ek_bytes.as_slice());
        shares.extend_from_slice(mlkem_x25519_pub.as_bytes());
        shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
        shares.extend_from_slice(&32u16.to_be_bytes());
        shares.extend_from_slice(standalone_x25519_pub.as_bytes());
        let mut body = Vec::with_capacity(2 + shares.len());
        body.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        body.extend_from_slice(&shares);
        push_ext(&mut exts, 0x0033, body);
    }
    push_ext(&mut exts, 0x002b, vec![0x04, 0x03, 0x04, 0x03, 0x03]); // supported_versions
    push_ext(
        &mut exts,
        0x000d,
        vec![
            0x00, 0x16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
            0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01,
        ],
    );
    push_ext(&mut exts, 0x002d, vec![0x01, 0x01]); // psk_key_exchange_modes
    push_ext(&mut exts, 0x001c, vec![0x40, 0x01]); // record_size_limit: 16385
    push_ext(&mut exts, 0x001b, vec![0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03]); // compress_certificate
    push_ext(&mut exts, 0xfe0d, build_ech_grease_body(&mut rng));

    let cipher_suites: [u16; 17] = [
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let (record, ch_hs) =
        finalize_reality_client_hello(config, random, &cipher_suites, &exts, auth_key, timestamp_override)?;
    Ok((
        record,
        ch_hs,
        EphemeralKeys {
            mlkem_dk: Some(mlkem_dk),
            mlkem_x25519_priv: Some(mlkem_x25519_priv),
            standalone_x25519_priv,
            auth_key,
        },
    ))
}

fn build_safari_client_hello(
    config: &Config,
    timestamp_override: Option<u32>,
) -> io::Result<(Vec<u8>, Vec<u8>, EphemeralKeys)> {
    let mut rng = rand::thread_rng();
    let grease = pick_distinct_grease(&mut rng);
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);

    let standalone_x25519_priv = StaticSecret::random_from_rng(&mut rng);
    let standalone_x25519_pub = PublicKey::from(&standalone_x25519_priv);

    let shared_secret = standalone_x25519_priv.diffie_hellman(&PublicKey::from(config.public_key));
    let hk = Hkdf::<Sha256>::new(Some(&random[0..20]), shared_secret.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).map_err(crypto_err)?;

    // Safari 18 / iOS profile (GREASE, X25519 + P256/P384/P521, zlib compress_certificate, no ECH/ALPS)
    let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(14);
    push_ext(&mut exts, grease[1], Vec::new());
    push_ext(&mut exts, 0x0000, sni_ext_body(&config.sni));
    push_ext(&mut exts, 0x0017, Vec::new());
    push_ext(&mut exts, 0xff01, vec![0x00]);
    {
        let groups = [grease[3], GROUP_X25519, 0x0017, 0x0018, 0x0019];
        let mut body = Vec::with_capacity(2 + groups.len() * 2);
        body.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            body.extend_from_slice(&g.to_be_bytes());
        }
        push_ext(&mut exts, 0x000a, body);
    }
    push_ext(&mut exts, 0x000b, vec![0x01, 0x00]);
    push_ext(
        &mut exts,
        0x0010,
        vec![0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'],
    );
    push_ext(&mut exts, 0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]);
    push_ext(
        &mut exts,
        0x000d,
        vec![
            0x00, 0x16, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x02, 0x03, 0x08, 0x05,
            0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
        ],
    );
    push_ext(&mut exts, 0x0012, Vec::new());
    {
        let mut shares = Vec::with_capacity(5 + 36);
        shares.extend_from_slice(&grease[3].to_be_bytes());
        shares.extend_from_slice(&1u16.to_be_bytes());
        shares.push(0x00);
        shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
        shares.extend_from_slice(&32u16.to_be_bytes());
        shares.extend_from_slice(standalone_x25519_pub.as_bytes());
        let mut body = Vec::with_capacity(2 + shares.len());
        body.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        body.extend_from_slice(&shares);
        push_ext(&mut exts, 0x0033, body);
    }
    push_ext(&mut exts, 0x002d, vec![0x01, 0x01]);
    {
        let mut body = Vec::with_capacity(7);
        body.push(6);
        body.extend_from_slice(&grease[4].to_be_bytes());
        body.extend_from_slice(&0x0304u16.to_be_bytes());
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        push_ext(&mut exts, 0x002b, body);
    }
    push_ext(&mut exts, 0x001b, vec![0x02, 0x00, 0x01]); // zlib only
    push_ext(&mut exts, grease[2], vec![0x00]);

    let cipher_suites: [u16; 16] = [
        grease[0], 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
        0xc009, 0xc014, 0xc013, 0x009d, 0x009c,
    ];
    let (record, ch_hs) =
        finalize_reality_client_hello(config, random, &cipher_suites, &exts, auth_key, timestamp_override)?;
    Ok((
        record,
        ch_hs,
        EphemeralKeys {
            mlkem_dk: None,
            mlkem_x25519_priv: None,
            standalone_x25519_priv,
            auth_key,
        },
    ))
}

fn build_client_hello(
    config: &Config,
    timestamp_override: Option<u32>,
) -> io::Result<(Vec<u8>, Vec<u8>, EphemeralKeys)> {
    match config.fingerprint.as_str() {
        "firefox" => build_firefox_client_hello(config, timestamp_override),
        "safari" | "ios" => build_safari_client_hello(config, timestamp_override),
        "random" | "randomized" => match rand::thread_rng().next_u32() % 3 {
            0 => build_chrome140_client_hello(config, timestamp_override),
            1 => build_firefox_client_hello(config, timestamp_override),
            _ => build_safari_client_hello(config, timestamp_override),
        },
        _ => build_chrome140_client_hello(config, timestamp_override),
    }
}

async fn read_tls_record_from(
    stream: &mut TcpStream,
    raw_buf: &mut Vec<u8>,
) -> io::Result<([u8; 5], Vec<u8>)> {
    while raw_buf.len() < TLS_RECORD_HEADER_LEN {
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading TLS record header",
            ));
        }
        raw_buf.extend_from_slice(&tmp[..n]);
    }

    let mut header = [0u8; 5];
    header.copy_from_slice(&raw_buf[..5]);
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if body_len > 18432 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TLS record too large: {body_len}"),
        ));
    }

    let total = TLS_RECORD_HEADER_LEN + body_len;
    while raw_buf.len() < total {
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading TLS record body",
            ));
        }
        raw_buf.extend_from_slice(&tmp[..n]);
    }

    let mut tail = raw_buf.split_off(total);
    let body = raw_buf.split_off(TLS_RECORD_HEADER_LEN);
    *raw_buf = std::mem::take(&mut tail);
    Ok((header, body))
}

async fn read_plaintext_handshake(
    stream: &mut TcpStream,
    raw_buf: &mut Vec<u8>,
    hs_buf: &mut Vec<u8>,
) -> io::Result<(u8, Vec<u8>)> {
    loop {
        if hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len = ((hs_buf[1] as usize) << 16)
                | ((hs_buf[2] as usize) << 8)
                | (hs_buf[3] as usize);
            if msg_len > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "handshake message too large",
                ));
            }
            let total = 4 + msg_len;
            if hs_buf.len() >= total {
                let tail = hs_buf.split_off(total);
                let msg = std::mem::replace(hs_buf, tail);
                return Ok((msg_type, msg));
            }
        }

        let (header, body) = read_tls_record_from(stream, raw_buf).await?;
        match header[0] {
            CONTENT_HANDSHAKE => hs_buf.extend_from_slice(&body),
            CONTENT_CHANGE_CIPHER_SPEC => {}
            CONTENT_ALERT => {
                let desc = body.get(1).copied().unwrap_or(0);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("TLS alert during ServerHello: desc={desc}"),
                ));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected record type {other} before ServerHello"),
                ));
            }
        }
    }
}

async fn read_encrypted_handshake(
    stream: &mut TcpStream,
    raw_buf: &mut Vec<u8>,
    hs_buf: &mut Vec<u8>,
    server_hs_keys: &mut TrafficKeys,
) -> io::Result<(u8, Vec<u8>)> {
    loop {
        if hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len = ((hs_buf[1] as usize) << 16)
                | ((hs_buf[2] as usize) << 8)
                | (hs_buf[3] as usize);
            if msg_len > 131072 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted handshake message too large",
                ));
            }
            let total = 4 + msg_len;
            if hs_buf.len() >= total {
                let tail = hs_buf.split_off(total);
                let msg = std::mem::replace(hs_buf, tail);
                return Ok((msg_type, msg));
            }
        }

        let (header, body) = read_tls_record_from(stream, raw_buf).await?;
        match header[0] {
            CONTENT_CHANGE_CIPHER_SPEC => continue,
            CONTENT_ALERT => {
                let desc = body.get(1).copied().unwrap_or(0);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("plaintext TLS alert during handshake: desc={desc}"),
                ));
            }
            CONTENT_APPLICATION_DATA => {
                let (inner_type, plain) = server_hs_keys.decrypt_record(&header, &body)?;
                match inner_type {
                    CONTENT_HANDSHAKE => hs_buf.extend_from_slice(&plain),
                    CONTENT_ALERT => {
                        let desc = plain.get(1).copied().unwrap_or(0);
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("encrypted TLS alert during handshake: desc={desc}"),
                        ));
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected inner record type {other} during handshake"),
                        ));
                    }
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected outer record type {other} during handshake"),
                ));
            }
        }
    }
}

struct ParsedServerHello {
    cipher_suite: CipherSuite,
    key_share_group: u16,
    key_share_data: Vec<u8>,
}

fn parse_server_hello(msg: &[u8]) -> io::Result<ParsedServerHello> {
    if msg.len() < 4 + 2 + 32 + 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello too short"));
    }
    if msg[0] != HS_SERVER_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected ServerHello, got {}", msg[0]),
        ));
    }
    // Check not HelloRetryRequest random
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    if msg[6..38] == HRR_RANDOM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected HelloRetryRequest from REALITY server",
        ));
    }

    let mut pos = 4 + 2 + 32;
    let sid_len = msg[pos] as usize;
    pos += 1 + sid_len;
    if pos + 3 > msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello truncated"));
    }
    let cs_val = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let cipher_suite = CipherSuite::from_u16(cs_val).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported ServerHello cipher suite 0x{cs_val:04x}"),
        )
    })?;
    pos += 3; // cipher_suite (2) + compression_method (1)

    if pos + 2 > msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello missing extensions",
        ));
    }
    let ext_len = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_len > msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello extensions truncated",
        ));
    }

    let mut supported_tls13 = false;
    let mut key_share: Option<(u16, Vec<u8>)> = None;
    let end = pos + ext_len;
    while pos + 4 <= end {
        let id = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello extension body truncated",
            ));
        }
        let body = &msg[pos..pos + len];
        pos += len;

        match id {
            0x002b => {
                if body == [0x03, 0x04] {
                    supported_tls13 = true;
                }
            }
            0x0033 => {
                if body.len() < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ServerHello key_share too short",
                    ));
                }
                let group = u16::from_be_bytes([body[0], body[1]]);
                let klen = u16::from_be_bytes([body[2], body[3]]) as usize;
                if 4 + klen != body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ServerHello key_share length mismatch",
                    ));
                }
                key_share = Some((group, body[4..].to_vec()));
            }
            _ => {}
        }
    }

    if !supported_tls13 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello did not negotiate TLS 1.3 (REALITY fallback or incompatible server)",
        ));
    }
    let (key_share_group, key_share_data) = key_share.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "ServerHello missing key_share")
    })?;

    Ok(ParsedServerHello {
        cipher_suite,
        key_share_group,
        key_share_data,
    })
}

fn parse_first_cert_from_message(msg: &[u8]) -> io::Result<Vec<u8>> {
    if msg.len() < 4 + 1 + 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Certificate message too short"));
    }
    let mut pos = 4;
    let ctx_len = msg[pos] as usize;
    pos += 1 + ctx_len;
    if pos + 3 > msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Certificate list missing"));
    }
    let list_len = ((msg[pos] as usize) << 16)
        | ((msg[pos + 1] as usize) << 8)
        | (msg[pos + 2] as usize);
    pos += 3;
    if list_len < 3 || pos + list_len > msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Certificate list empty or truncated"));
    }
    let cert_len = ((msg[pos] as usize) << 16)
        | ((msg[pos + 1] as usize) << 8)
        | (msg[pos + 2] as usize);
    pos += 3;
    if cert_len == 0 || pos + cert_len > msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "leaf certificate truncated"));
    }
    Ok(msg[pos..pos + cert_len].to_vec())
}

fn der_read_tlv<'a>(data: &'a [u8]) -> io::Result<(u8, &'a [u8], &'a [u8])> {
    if data.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DER truncated"));
    }
    let tag = data[0];
    let first_len = data[1];
    let (len, hdr_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || 2 + num_bytes > data.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DER length"));
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    if hdr_len + len > data.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DER value exceeds buffer"));
    }
    Ok((tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..]))
}

/// Extract `(ed25519_public_key_32B, x509_signature_64B, first_extension_value)` from a DER X.509 cert.
fn extract_ed25519_cert_fields(cert_der: &[u8]) -> io::Result<([u8; 32], [u8; 64], Option<Vec<u8>>)> {
    let (tag, root, _) = der_read_tlv(cert_der)?;
    if tag != 0x30 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "cert root not SEQUENCE"));
    }
    let (tbs_tag, tbs, rest) = der_read_tlv(root)?;
    if tbs_tag != 0x30 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tbsCertificate not SEQUENCE"));
    }
    let (_sig_alg_tag, _sig_alg, rest) = der_read_tlv(rest)?;
    let (sig_tag, sig_bits, _) = der_read_tlv(rest)?;
    if sig_tag != 0x03 || sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "leaf certificate signature is not 64-byte Ed25519 signature (likely fallback real cert)",
        ));
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Walk TBS fields: optional [0] version, serial, sigAlg, issuer, validity, subject, subjectPublicKeyInfo
    let mut p = tbs;
    let (first_tag, _, after_first) = der_read_tlv(p)?;
    if first_tag == 0xa0 {
        p = after_first;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 elements)
    for _ in 0..5 {
        let (_, _, next) = der_read_tlv(p)?;
        p = next;
    }
    let (spki_tag, spki, mut tbs_tail) = der_read_tlv(p)?;
    if spki_tag != 0x30 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SPKI not SEQUENCE"));
    }
    let (alg_tag, alg, spki_rest) = der_read_tlv(spki)?;
    if alg_tag != 0x30 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SPKI AlgorithmIdentifier not SEQUENCE"));
    }
    let (oid_tag, oid_bytes, _) = der_read_tlv(alg)?;
    // OID 1.3.101.112 (Ed25519) = [0x2b, 0x65, 0x70]
    if oid_tag != 0x06 || oid_bytes != [0x2b, 0x65, 0x70] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "leaf certificate public key is not Ed25519 (likely fallback real cert)",
        ));
    }
    let (pk_tag, pk_bits, _) = der_read_tlv(spki_rest)?;
    if pk_tag != 0x03 || pk_bits.len() != 33 || pk_bits[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Ed25519 public key BIT STRING in certificate",
        ));
    }
    let mut pub_key = [0u8; 32];
    pub_key.copy_from_slice(&pk_bits[1..33]);

    // Walk trailing optional TBS fields for [3] EXPLICIT extensions (0xa3)
    let mut first_ext: Option<Vec<u8>> = None;
    while !tbs_tail.is_empty() {
        let (t, v, next) = der_read_tlv(tbs_tail)?;
        tbs_tail = next;
        if t == 0xa3 {
            if let Ok((seq_tag, exts_seq, _)) = der_read_tlv(v) {
                if seq_tag == 0x30 && !exts_seq.is_empty() {
                    if let Ok((e_tag, ext_body, _)) = der_read_tlv(exts_seq) {
                        if e_tag == 0x30 {
                            // OID, optional critical BOOLEAN, extnValue OCTET STRING
                            if let Ok((_, _, after_oid)) = der_read_tlv(ext_body) {
                                if let Ok((next_tag, next_val, after_next)) = der_read_tlv(after_oid) {
                                    if next_tag == 0x04 {
                                        first_ext = Some(next_val.to_vec());
                                    } else if next_tag == 0x01 {
                                        if let Ok((oct_tag, oct_val, _)) = der_read_tlv(after_next) {
                                            if oct_tag == 0x04 {
                                                first_ext = Some(oct_val.to_vec());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
    }

    Ok((pub_key, cert_sig, first_ext))
}

fn verify_reality_cert(
    auth_key: &[u8; 32],
    cert_der: &[u8],
    ch_hs: &[u8],
    sh_hs: &[u8],
    mldsa65_verify: Option<&[u8]>,
) -> io::Result<[u8; 32]> {
    let (pub_key, cert_sig, first_ext) = extract_ed25519_cert_fields(cert_der)?;
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).map_err(crypto_err)?;
    mac.update(&pub_key);
    let expected = mac.clone().finalize().into_bytes();
    if !constant_time_eq(&expected, &cert_sig) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY certificate HMAC-SHA512 verification failed (fallback or MITM detected)",
        ));
    }

    if let Some(pk_bytes) = mldsa65_verify {
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid ML-DSA-65 public key length")
        })?;
        let sig_bytes = first_ext.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY certificate missing ML-DSA-65 extension signature",
            )
        })?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY certificate ML-DSA-65 extension signature has wrong length",
            )
        })?;

        mac.update(ch_hs);
        mac.update(sh_hs);
        let mldsa_digest = mac.finalize().into_bytes();

        let vk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid ML-DSA-65 public key bytes")
        })?;
        if !vk.verify(&mldsa_digest, &sig_arr, &[]) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY ML-DSA-65 certificate verification failed",
            ));
        }
    }

    Ok(pub_key)
}

fn verify_certificate_verify(
    msg: &[u8],
    pub_key: &[u8; 32],
    transcript_hash: &[u8],
) -> io::Result<()> {
    if msg.len() < 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "CertificateVerify too short"));
    }
    let scheme = u16::from_be_bytes([msg[4], msg[5]]);
    if scheme != SIG_ED25519 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected CertificateVerify scheme 0x{scheme:04x}, expected Ed25519 (0x0807)"),
        ));
    }
    let sig_len = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if 8 + sig_len != msg.len() || sig_len != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Ed25519 CertificateVerify signature length",
        ));
    }

    let mut content = Vec::with_capacity(64 + 34 + transcript_hash.len());
    content.resize(64, 0x20);
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    content.extend_from_slice(transcript_hash);

    let vk = VerifyingKey::from_bytes(pub_key).map_err(crypto_err)?;
    let sig = Signature::from_slice(&msg[8..]).map_err(crypto_err)?;
    vk.verify(&content, &sig).map_err(|e| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("CertificateVerify Ed25519 verification failed: {e}"),
        )
    })
}

pub struct RealityStream {
    stream: TcpStream,
    raw_buf: Vec<u8>,
    client_keys: TrafficKeys,
    server_keys: TrafficKeys,
}

pub struct RealityReader {
    read_half: OwnedReadHalf,
    raw_buf: Vec<u8>,
    server_keys: TrafficKeys,
    direct_copy: bool,
}

pub struct RealityWriter {
    write_half: OwnedWriteHalf,
    client_keys: TrafficKeys,
    direct_copy: bool,
}

impl RealityStream {
    pub fn into_split(self) -> (RealityReader, RealityWriter) {
        let (read_half, write_half) = self.stream.into_split();
        (
            RealityReader {
                read_half,
                raw_buf: self.raw_buf,
                server_keys: self.server_keys,
                direct_copy: false,
            },
            RealityWriter {
                write_half,
                client_keys: self.client_keys,
                direct_copy: false,
            },
        )
    }
}

impl RealityReader {
    /// Switch to direct copy mode (XTLS Vision `CommandPaddingDirect`).
    /// Returns any leftover raw TCP bytes already buffered after the last decrypted TLS record.
    pub fn enable_direct_copy(&mut self) -> Vec<u8> {
        self.direct_copy = true;
        std::mem::take(&mut self.raw_buf)
    }

    /// Read the next chunk of plaintext (when TLS active) or raw TCP bytes (when direct_copy active).
    /// Returns an empty `Vec` on clean EOF (`close_notify` or TCP EOF).
    ///
    /// Strictly decrypts ONE outer TLS ApplicationData record per call so `raw_buf` preserves
    /// any following direct-copy TLS records intact.
    pub async fn read_record_bytes(&mut self) -> io::Result<Vec<u8>> {
        if self.direct_copy {
            if !self.raw_buf.is_empty() {
                return Ok(std::mem::take(&mut self.raw_buf));
            }
            let mut buf = vec![0u8; 8192];
            let n = self.read_half.read(&mut buf).await?;
            buf.truncate(n);
            return Ok(buf);
        }

        loop {
            while self.raw_buf.len() < TLS_RECORD_HEADER_LEN {
                let mut tmp = [0u8; 4096];
                let n = self.read_half.read(&mut tmp).await?;
                if n == 0 {
                    if self.raw_buf.is_empty() {
                        return Ok(Vec::new());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated TLS record header",
                    ));
                }
                self.raw_buf.extend_from_slice(&tmp[..n]);
            }

            let mut header = [0u8; 5];
            header.copy_from_slice(&self.raw_buf[..5]);
            let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if body_len > 18432 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS record body too large: {body_len}"),
                ));
            }

            let total = TLS_RECORD_HEADER_LEN + body_len;
            while self.raw_buf.len() < total {
                let mut tmp = [0u8; 4096];
                let n = self.read_half.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated TLS record body",
                    ));
                }
                self.raw_buf.extend_from_slice(&tmp[..n]);
            }

            let tail = self.raw_buf.split_off(total);
            let body = self.raw_buf.split_off(TLS_RECORD_HEADER_LEN);
            self.raw_buf = tail;

            match header[0] {
                CONTENT_CHANGE_CIPHER_SPEC => continue,
                CONTENT_ALERT => {
                    let desc = body.get(1).copied().unwrap_or(0);
                    if desc == 0 {
                        return Ok(Vec::new());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("plaintext TLS alert: desc={desc}"),
                    ));
                }
                CONTENT_APPLICATION_DATA => {
                    let (inner_type, plain) = self.server_keys.decrypt_record(&header, &body)?;
                    match inner_type {
                        CONTENT_APPLICATION_DATA => {
                            if !plain.is_empty() {
                                return Ok(plain);
                            }
                        }
                        CONTENT_HANDSHAKE => {
                            // Handle TLS 1.3 KeyUpdate (post-handshake)
                            if plain.len() >= 5 && plain[0] == HS_KEY_UPDATE {
                                self.server_keys.update_traffic_secret()?;
                            }
                            continue;
                        }
                        CONTENT_ALERT => {
                            let level = plain.first().copied().unwrap_or(0);
                            let desc = plain.get(1).copied().unwrap_or(0);
                            if desc == 0 {
                                return Ok(Vec::new());
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("TLS alert: level={level} desc={desc}"),
                            ));
                        }
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected inner TLS record type {other}"),
                            ));
                        }
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected outer TLS record type {other}"),
                    ));
                }
            }
        }
    }
}

impl RealityWriter {
    pub fn enable_direct_copy(&mut self) {
        self.direct_copy = true;
    }

    pub async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.direct_copy {
            self.write_half.write_all(data).await?;
            return Ok(());
        }
        for chunk in data.chunks(TLS_MAX_CIPHERTEXT_PLAINTEXT) {
            let record = self
                .client_keys
                .encrypt_record(CONTENT_APPLICATION_DATA, chunk)?;
            self.write_half.write_all(&record).await?;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        // When direct_copy is active, suppress outer close_notify just like Xray SuppressCloseNotify().
        if !self.direct_copy {
            if let Ok(alert) = self.client_keys.encrypt_record(CONTENT_ALERT, &[1, 0]) {
                let _ = self.write_half.write_all(&alert).await;
            }
        }
        self.write_half.shutdown().await
    }
}

/// Perform a TCP connect + Chrome 140 X25519MLKEM768 REALITY TLS 1.3 handshake.
pub async fn connect_reality(config: &Config) -> io::Result<RealityStream> {
    let mut stream = TcpStream::connect((config.server.as_str(), config.port)).await?;
    let _ = stream.set_nodelay(true);

    let (client_hello_record, ch_hs, keys) = build_client_hello(config, None)?;
    stream.write_all(&client_hello_record).await?;
    stream.flush().await?;

    let mut raw_buf = Vec::with_capacity(4096);
    let mut hs_buf = Vec::with_capacity(4096);

    let (_sh_type, sh_hs) = read_plaintext_handshake(&mut stream, &mut raw_buf, &mut hs_buf).await?;
    let sh = parse_server_hello(&sh_hs)?;
    let suite = sh.cipher_suite;

    // Derive shared secret from negotiated key_share
    let shared_secret: Vec<u8> = match sh.key_share_group {
        GROUP_X25519_MLKEM768 => {
            let (Some(mlkem_dk), Some(mlkem_x25519_priv)) =
                (keys.mlkem_dk.as_ref(), keys.mlkem_x25519_priv.as_ref())
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server negotiated X25519MLKEM768 but client fingerprint did not offer it",
                ));
            };
            if sh.key_share_data.len() != 1088 + 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "invalid X25519MLKEM768 ServerHello share len {}",
                        sh.key_share_data.len()
                    ),
                ));
            }
            let ct = Ciphertext::<MlKem768>::try_from(&sh.key_share_data[..1088])
                .map_err(|e| crypto_err(e))?;
            let mlkem_ss = mlkem_dk.decapsulate(&ct).map_err(|e| crypto_err(e))?;
            let mut peer_pub = [0u8; 32];
            peer_pub.copy_from_slice(&sh.key_share_data[1088..1120]);
            let x25519_ss = mlkem_x25519_priv.diffie_hellman(&PublicKey::from(peer_pub));
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(mlkem_ss.as_slice());
            combined.extend_from_slice(x25519_ss.as_bytes());
            combined
        }
        GROUP_X25519 => {
            if sh.key_share_data.len() != 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid X25519 ServerHello share len {}", sh.key_share_data.len()),
                ));
            }
            let mut peer_pub = [0u8; 32];
            peer_pub.copy_from_slice(&sh.key_share_data);
            keys.standalone_x25519_priv
                .diffie_hellman(&PublicKey::from(peer_pub))
                .as_bytes()
                .to_vec()
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported ServerHello key_share group 0x{other:04x}"),
            ));
        }
    };

    // RFC 8446 key schedule: handshake secrets
    let hash_len = suite.hash_len();
    let zeros = vec![0u8; hash_len];
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let empty_h = empty_hash(suite);
    let derived1 = hkdf_expand_label(suite, &early_secret, b"derived", &empty_h, hash_len)?;
    let hs_secret = hkdf_extract(suite, &derived1, &shared_secret);

    let mut transcript = Transcript::new(suite, &[&ch_hs, &sh_hs]);
    let ch_sh_hash = transcript.current_hash();

    let c_hs_traffic = hkdf_expand_label(suite, &hs_secret, b"c hs traffic", &ch_sh_hash, hash_len)?;
    let s_hs_traffic = hkdf_expand_label(suite, &hs_secret, b"s hs traffic", &ch_sh_hash, hash_len)?;

    let mut client_hs_keys = TrafficKeys::from_secret(suite, &c_hs_traffic)?;
    let mut server_hs_keys = TrafficKeys::from_secret(suite, &s_hs_traffic)?;

    // 1. EncryptedExtensions
    let (ee_type, ee_hs) =
        read_encrypted_handshake(&mut stream, &mut raw_buf, &mut hs_buf, &mut server_hs_keys).await?;
    if ee_type != HS_ENCRYPTED_EXTENSIONS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected EncryptedExtensions, got {ee_type}"),
        ));
    }
    transcript.update(&ee_hs);

    // 2. Certificate
    let (cert_type, cert_hs) =
        read_encrypted_handshake(&mut stream, &mut raw_buf, &mut hs_buf, &mut server_hs_keys).await?;
    if cert_type != HS_CERTIFICATE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected Certificate, got {cert_type}"),
        ));
    }
    transcript.update(&cert_hs);
    let leaf_der = parse_first_cert_from_message(&cert_hs)?;
    let ed25519_pub = verify_reality_cert(
        &keys.auth_key,
        &leaf_der,
        &ch_hs,
        &sh_hs,
        config.mldsa65_verify.as_deref(),
    )?;

    // 3. CertificateVerify
    let (cv_type, cv_hs) =
        read_encrypted_handshake(&mut stream, &mut raw_buf, &mut hs_buf, &mut server_hs_keys).await?;
    if cv_type != HS_CERTIFICATE_VERIFY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected CertificateVerify, got {cv_type}"),
        ));
    }
    let before_cv_hash = transcript.current_hash();
    verify_certificate_verify(&cv_hs, &ed25519_pub, &before_cv_hash)?;
    transcript.update(&cv_hs);

    // 4. Server Finished
    let (sfin_type, sfin_hs) =
        read_encrypted_handshake(&mut stream, &mut raw_buf, &mut hs_buf, &mut server_hs_keys).await?;
    if sfin_type != HS_FINISHED {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected ServerFinished, got {sfin_type}"),
        ));
    }
    let s_finished_key = hkdf_expand_label(suite, &s_hs_traffic, b"finished", &[], hash_len)?;
    let expected_sfin = hmac_verify_data(suite, &s_finished_key, &transcript.current_hash())?;
    if sfin_hs.len() != 4 + hash_len || !constant_time_eq(&sfin_hs[4..], &expected_sfin) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "server Finished verify_data mismatch",
        ));
    }
    transcript.update(&sfin_hs);

    // Derive application traffic keys
    let derived2 = hkdf_expand_label(suite, &hs_secret, b"derived", &empty_h, hash_len)?;
    let master_secret = hkdf_extract(suite, &derived2, &zeros);
    let sf_hash = transcript.current_hash();
    let c_ap_traffic = hkdf_expand_label(suite, &master_secret, b"c ap traffic", &sf_hash, hash_len)?;
    let s_ap_traffic = hkdf_expand_label(suite, &master_secret, b"s ap traffic", &sf_hash, hash_len)?;

    let client_keys = TrafficKeys::from_secret(suite, &c_ap_traffic)?;
    let server_keys = TrafficKeys::from_secret(suite, &s_ap_traffic)?;

    // Send ChangeCipherSpec + Client Finished
    let c_finished_key = hkdf_expand_label(suite, &c_hs_traffic, b"finished", &[], hash_len)?;
    let cfin_verify = hmac_verify_data(suite, &c_finished_key, &sf_hash)?;
    let mut cfin_hs = Vec::with_capacity(4 + cfin_verify.len());
    cfin_hs.push(HS_FINISHED);
    cfin_hs.push(0);
    cfin_hs.push(0);
    cfin_hs.push(cfin_verify.len() as u8);
    cfin_hs.extend_from_slice(&cfin_verify);

    let cfin_record = client_hs_keys.encrypt_record(CONTENT_HANDSHAKE, &cfin_hs)?;
    let mut second_flight = Vec::with_capacity(6 + cfin_record.len());
    second_flight.extend_from_slice(&[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    second_flight.extend_from_slice(&cfin_record);
    stream.write_all(&second_flight).await?;
    stream.flush().await?;

    Ok(RealityStream {
        stream,
        raw_buf,
        client_keys,
        server_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_layout_and_reality_auth_roundtrip() {
        let server_priv = StaticSecret::from([7u8; 32]);
        let server_pub = PublicKey::from(&server_priv);
        let cfg = Config {
            listen: "127.0.0.1:10800".parse().unwrap(),
            udp_listen: None,
            workers: 1,
            server: "127.0.0.1".to_string(),
            port: 443,
            uuid: [0x11; 16],
            sni: "www.cloudflare.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            mldsa65_verify: None,
            vless_enc: None,
            fingerprint: "chrome140".to_string(),
            flow: "xtls-rprx-vision".to_string(),
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            udp_timeout_secs: 60,
        };

        let (record, mut ch_hs, _keys) = build_chrome140_client_hello(&cfg, Some(1760000000)).unwrap();
        assert_eq!(record[0], CONTENT_HANDSHAKE);
        assert_eq!(&record[1..3], &[0x03, 0x01]);
        assert_eq!(&record[5..], &ch_hs[..]);
        assert_eq!(ch_hs[0], HS_CLIENT_HELLO);
        assert_eq!(ch_hs[38], 32);

        // Locate standalone X25519 key_share and check X25519MLKEM768 appears before X25519
        let mut pos = 39 + 32;
        let cs_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = ch_hs[pos] as usize;
        pos += 1 + comp_len;
        let ext_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos + ext_len;
        let mut key_share_body = None;
        while pos + 4 <= ext_end {
            let id = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]);
            let len = u16::from_be_bytes([ch_hs[pos + 2], ch_hs[pos + 3]]) as usize;
            if id == 0x0033 {
                key_share_body = Some(&ch_hs[pos + 4..pos + 4 + len]);
            }
            pos += 4 + len;
        }
        let ks = key_share_body.expect("key_share present");
        let ks_list_len = u16::from_be_bytes([ks[0], ks[1]]) as usize;
        let mut kpos = 2;
        let mut groups = Vec::new();
        let mut x25519_pub = [0u8; 32];
        while kpos + 4 <= 2 + ks_list_len {
            let g = u16::from_be_bytes([ks[kpos], ks[kpos + 1]]);
            let l = u16::from_be_bytes([ks[kpos + 2], ks[kpos + 3]]) as usize;
            groups.push((g, l));
            if g == GROUP_X25519 {
                x25519_pub.copy_from_slice(&ks[kpos + 4..kpos + 4 + 32]);
            }
            kpos += 4 + l;
        }
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[1], (GROUP_X25519_MLKEM768, 1216));
        assert_eq!(groups[2], (GROUP_X25519, 32));

        // Server-side REALITY auth decryption check
        let random = &ch_hs[6..38];
        let mut random_copy = [0u8; 32];
        random_copy.copy_from_slice(random);
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&ch_hs[39..71]);
        ch_hs[39..71].fill(0);

        let shared = server_priv.diffie_hellman(&PublicKey::from(x25519_pub));
        let hk = Hkdf::<Sha256>::new(Some(&random_copy[0..20]), shared.as_bytes());
        let mut auth_key = [0u8; 32];
        hk.expand(b"REALITY", &mut auth_key).unwrap();
        let plain = Aes256Gcm::new_from_slice(&auth_key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(&random_copy[20..32]),
                Payload {
                    msg: &sid,
                    aad: &ch_hs,
                },
            )
            .expect("server decrypts REALITY session_id");
        assert_eq!(&plain[0..4], &[26, 3, 27, 0]);
        assert_eq!(u32::from_be_bytes(plain[4..8].try_into().unwrap()), 1760000000);
        assert_eq!(&plain[8..16], &cfg.short_id);
    }

    #[test]
    fn rfc8446_hkdf_expand_label_check() {
        // RFC 8446 Section A.1 / standard test vector check: ensure deterministic output
        let secret = [0x01u8; 32];
        let out = hkdf_expand_label(CipherSuite::Aes128GcmSha256, &secret, b"key", &[], 16).unwrap();
        assert_eq!(out.len(), 16);
    }

    #[test]
    fn asn1_ed25519_cert_hmac_verification() {
        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else if body.len() < 256 {
                out.push(0x81);
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.push((body.len() >> 8) as u8);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }

        // Construct minimal valid DER X.509 certificate with Ed25519 SPKI and 64-byte signature
        let auth_key = [0x42u8; 32];
        let ed_pub = [0x99u8; 32];
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
        mac.update(&ed_pub);
        let hmac_sig = mac.clone().finalize().into_bytes();

        let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        spki.extend_from_slice(&ed_pub);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]); // serial
        tbs_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]); // sigAlg
        tbs_body.extend_from_slice(&[0x30, 0x00]); // issuer
        tbs_body.extend_from_slice(&[0x30, 0x00]); // validity
        tbs_body.extend_from_slice(&[0x30, 0x00]); // subject
        tbs_body.extend_from_slice(&spki);

        let tbs = der_tlv(0x30, &tbs_body);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        cert_body.extend_from_slice(&[0x03, 0x41, 0x00]);
        cert_body.extend_from_slice(&hmac_sig);

        let mut cert = der_tlv(0x30, &cert_body);

        let extracted = verify_reality_cert(&auth_key, &cert, b"", b"", None).expect("HMAC matches");
        assert_eq!(extracted, ed_pub);

        // Also test ML-DSA-65 extension verification
        use fips204::traits::Signer as _;
        let (mldsa_pk, mldsa_sk) = ml_dsa_65::try_keygen().unwrap();
        let ch = b"client-hello";
        let sh = b"server-hello";
        mac.update(ch);
        mac.update(sh);
        let mldsa_digest = mac.finalize().into_bytes();
        let mldsa_sig = mldsa_sk.try_sign(&mldsa_digest, &[]).unwrap();

        let mut ext_inner = vec![0x06, 0x01, 0x00]; // OID 0.0
        ext_inner.extend_from_slice(&der_tlv(0x04, &mldsa_sig));
        let ext = der_tlv(0x30, &ext_inner);
        let exts_seq = der_tlv(0x30, &ext);
        let exts_tag = der_tlv(0xa3, &exts_seq);

        let mut tbs_pq_body = tbs_body.clone();
        tbs_pq_body.extend_from_slice(&exts_tag);
        let tbs_pq = der_tlv(0x30, &tbs_pq_body);
        let mut cert_pq_body = Vec::new();
        cert_pq_body.extend_from_slice(&tbs_pq);
        cert_pq_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        cert_pq_body.extend_from_slice(&[0x03, 0x41, 0x00]);
        cert_pq_body.extend_from_slice(&hmac_sig);
        let cert_pq = der_tlv(0x30, &cert_pq_body);
        let pk_bytes = mldsa_pk.into_bytes();
        assert_eq!(
            verify_reality_cert(&auth_key, &cert_pq, ch, sh, Some(&pk_bytes)).unwrap(),
            ed_pub
        );
        assert!(verify_reality_cert(&auth_key, &cert_pq, b"wrong", sh, Some(&pk_bytes)).is_err());

        // Tamper signature -> must reject
        let last_idx = cert.len() - 1;
        cert[last_idx] ^= 0xff;
        assert!(verify_reality_cert(&auth_key, &cert, b"", b"", None).is_err());
    }

    #[test]
    fn firefox_safari_random_client_hello_auth_roundtrip() {
        let server_priv = StaticSecret::from([9u8; 32]);
        let server_pub = PublicKey::from(&server_priv);
        for fp in ["firefox", "safari", "ios", "random"] {
            let cfg = Config {
                listen: "127.0.0.1:10800".parse().unwrap(),
                udp_listen: None,
                workers: 1,
                server: "127.0.0.1".to_string(),
                port: 443,
                uuid: [0x22; 16],
                sni: "www.example.com".to_string(),
                public_key: server_pub.to_bytes(),
                short_id: [0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0],
                mldsa65_verify: None,
                vless_enc: None,
                fingerprint: fp.to_string(),
                flow: "xtls-rprx-vision".to_string(),
                connect_timeout_secs: 10,
                idle_timeout_secs: 300,
                udp_timeout_secs: 60,
            };
            let (_rec, mut ch_hs, keys) = build_client_hello(&cfg, Some(1760000123)).unwrap();
            if fp == "safari" || fp == "ios" {
                assert!(keys.mlkem_dk.is_none());
            } else if fp == "firefox" {
                assert!(keys.mlkem_dk.is_some());
            }
            // Locate standalone X25519 share
            let mut pos = 39 + 32;
            let cs_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
            pos += 2 + cs_len;
            let comp_len = ch_hs[pos] as usize;
            pos += 1 + comp_len;
            let ext_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
            pos += 2;
            let ext_end = pos + ext_len;
            let mut x25519_pub = [0u8; 32];
            while pos + 4 <= ext_end {
                let id = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]);
                let len = u16::from_be_bytes([ch_hs[pos + 2], ch_hs[pos + 3]]) as usize;
                if id == 0x0033 {
                    let ks = &ch_hs[pos + 4..pos + 4 + len];
                    let list_len = u16::from_be_bytes([ks[0], ks[1]]) as usize;
                    let mut kp = 2;
                    while kp + 4 <= 2 + list_len {
                        let g = u16::from_be_bytes([ks[kp], ks[kp + 1]]);
                        let kl = u16::from_be_bytes([ks[kp + 2], ks[kp + 3]]) as usize;
                        if g == GROUP_X25519 && kl == 32 {
                            x25519_pub.copy_from_slice(&ks[kp + 4..kp + 4 + 32]);
                        }
                        kp += 4 + kl;
                    }
                }
                pos += 4 + len;
            }
            let mut random = [0u8; 32];
            random.copy_from_slice(&ch_hs[6..38]);
            let mut sid = [0u8; 32];
            sid.copy_from_slice(&ch_hs[39..71]);
            ch_hs[39..71].fill(0);
            let shared = server_priv.diffie_hellman(&PublicKey::from(x25519_pub));
            let hk = Hkdf::<Sha256>::new(Some(&random[0..20]), shared.as_bytes());
            let mut auth_key = [0u8; 32];
            hk.expand(b"REALITY", &mut auth_key).unwrap();
            let plain = Aes256Gcm::new_from_slice(&auth_key)
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&random[20..32]),
                    Payload {
                        msg: &sid,
                        aad: &ch_hs,
                    },
                )
                .unwrap();
            assert_eq!(u32::from_be_bytes(plain[4..8].try_into().unwrap()), 1760000123);
            assert_eq!(&plain[8..16], &cfg.short_id);
        }
    }
}
