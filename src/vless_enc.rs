use crate::blake3_raw;
use crate::config::{Config, VlessEncConfig};
use crate::reality::{connect_reality, RealityReader, RealityStream, RealityWriter};
use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::{Rng, RngCore};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
const MAX_NONCE: [u8; 12] = [0xff; 12];

#[derive(Clone)]
struct TicketCache {
    expire: Instant,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

enum NfsPubKey {
    X25519(PublicKey),
    MlKem768(<MlKem768 as KemCore>::EncapsulationKey),
}

pub struct VlessEncClient {
    nfs_pkeys: Vec<NfsPubKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_len: usize,
    xor_mode: u8,
    enable_0rtt: bool,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    cache: Mutex<Option<TicketCache>>,
}

impl VlessEncClient {
    pub fn from_config(cfg: &VlessEncConfig) -> io::Result<Self> {
        if cfg.keys.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty VLESS encryption keys",
            ));
        }

        let mut nfs_pkeys = Vec::with_capacity(cfg.keys.len());
        let mut hash32s = Vec::with_capacity(cfg.keys.len());
        let mut relays_len = 0usize;

        for k in &cfg.keys {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(k);
                nfs_pkeys.push(NfsPubKey::X25519(PublicKey::from(arr)));
                relays_len += 32 + 32;
            } else if k.len() == 1184 {
                type Ek = <MlKem768 as KemCore>::EncapsulationKey;
                let enc = Encoded::<Ek>::try_from(k.as_slice()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid ML-KEM-768 encapsulation key")
                })?;
                nfs_pkeys.push(NfsPubKey::MlKem768(Ek::from_bytes(&enc)));
                relays_len += 1088 + 32;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unexpected VLESS encryption key length {}", k.len()),
                ));
            }
            hash32s.push(blake3_raw::hash(k));
        }
        relays_len -= 32;

        let (padding_lens, padding_gaps) = parse_padding(&cfg.padding)?;

        Ok(Self {
            nfs_pkeys,
            nfs_pkeys_bytes: cfg.keys.clone(),
            hash32s,
            relays_len,
            xor_mode: cfg.xor_mode,
            enable_0rtt: cfg.enable_0rtt,
            padding_lens,
            padding_gaps,
            cache: Mutex::new(None),
        })
    }

    fn invalidate_ticket(&self, united_key: &[u8]) {
        let mut guard = self.cache.lock().unwrap();
        if let Some(c) = guard.as_ref() {
            if united_key.starts_with(&c.pfs_key) {
                *guard = None;
            }
        }
    }
}

fn parse_padding(padding: &str) -> io::Result<(Vec<[i32; 3]>, Vec<[i32; 3]>)> {
    if padding.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    let mut max_len = 0i32;

    for (i, s) in padding.split('.').enumerate() {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid VLESS encryption padding '{s}'"),
            ));
        }
        let a: i32 = parts[0].parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let b: i32 = parts[1].parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let c: i32 = parts[2].parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if i == 0 && (a < 100 || b < 35 || c < 35) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "first padding length must be >= 35",
            ));
        }
        if i % 2 == 0 {
            lens.push([a, b, c]);
            max_len += b.max(c);
        } else {
            gaps.push([a, b, c]);
        }
    }
    if max_len > 18 + 65535 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "total padding length exceeds 65553",
        ));
    }
    Ok((lens, gaps))
}

fn create_padding(
    cfg_lens: &[[i32; 3]],
    cfg_gaps: &[[i32; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    let default_lens = [[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75, 0, 111]];
    let lens_spec = if cfg_lens.is_empty() {
        &default_lens[..]
    } else {
        cfg_lens
    };
    let gaps_spec = if cfg_lens.is_empty() {
        &default_gaps[..]
    } else {
        cfg_gaps
    };

    let mut rng = rand::thread_rng();
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_spec.len());
    for y in lens_spec {
        let mut l = 0usize;
        if y[0] >= rng.gen_range(0..=100) {
            let lo = y[1].min(y[2]).max(0);
            let hi = y[1].max(y[2]).max(0);
            l = rng.gen_range(lo..=hi) as usize;
        }
        lens.push(l);
        total += l;
    }
    let mut gaps = Vec::with_capacity(gaps_spec.len());
    for y in gaps_spec {
        let mut g = 0u64;
        if y[0] >= rng.gen_range(0..=100) {
            let lo = y[1].min(y[2]).max(0) as u64;
            let hi = y[1].max(y[2]).max(0) as u64;
            g = rng.gen_range(lo..=hi);
        }
        gaps.push(Duration::from_millis(g));
    }
    (total, lens, gaps)
}

fn new_ctr(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    let derived = blake3_raw::derive_key_raw(b"VLESS", key);
    Aes256Ctr::new_from_slices(&derived, iv).expect("32B key and 16B iv")
}

struct VlessAead {
    cipher: Aes256Gcm,
    nonce: [u8; 12],
}

impl VlessAead {
    fn new(ctx: &[u8], key: &[u8]) -> Self {
        let derived = blake3_raw::derive_key_raw(ctx, key);
        let cipher = Aes256Gcm::new_from_slice(&derived).expect("32B key");
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn is_max_nonce(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn seal(&mut self, explicit_nonce: Option<&[u8; 12]>, plaintext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let n = match explicit_nonce {
            Some(x) => *x,
            None => self.next_nonce(),
        };
        self.cipher
            .encrypt(
                Nonce::from_slice(&n),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("VLESS AEAD seal failed: {e:?}")))
    }

    fn open(&mut self, explicit_nonce: Option<&[u8; 12]>, ciphertext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let n = match explicit_nonce {
            Some(x) => *x,
            None => self.next_nonce(),
        };
        self.cipher
            .decrypt(
                Nonce::from_slice(&n),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("VLESS AEAD open failed: {e:?}")))
    }
}

fn decode_header(h: &[u8; 5]) -> io::Result<usize> {
    let l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 || l < 17 || l > 16640 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid VLESS encryption header: {h:?}"),
        ));
    }
    Ok(l)
}

fn encode_header(h: &mut [u8], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = (l >> 8) as u8;
    h[4] = l as u8;
}

struct XorWriteState {
    ctr: Aes256Ctr,
    skip: usize,
    header_buf: Vec<u8>,
}

impl XorWriteState {
    fn new(united_key: &[u8], iv: &[u8], skip: usize) -> Self {
        Self {
            ctr: new_ctr(united_key, iv),
            skip,
            header_buf: Vec::with_capacity(5),
        }
    }

    fn transform(&mut self, data: &mut [u8]) {
        let mut idx = 0usize;
        while idx < data.len() {
            if data.len() - idx <= self.skip {
                self.skip -= data.len() - idx;
                break;
            }
            idx += self.skip;
            self.skip = 0;
            let need = 5 - self.header_buf.len();
            if data.len() - idx < need {
                self.header_buf.extend_from_slice(&data[idx..]);
                self.ctr.apply_keystream(&mut data[idx..]);
                break;
            }
            let mut h = [0u8; 5];
            let pre = self.header_buf.len();
            h[..pre].copy_from_slice(&self.header_buf);
            h[pre..5].copy_from_slice(&data[idx..idx + need]);
            self.skip = decode_header(&h).unwrap_or(0);
            self.header_buf.clear();
            self.ctr.apply_keystream(&mut data[idx..idx + need]);
            idx += need;
        }
    }
}

struct XorReadState {
    ctr: Option<Aes256Ctr>,
    skip: usize,
    header_buf: Vec<u8>,
}

impl XorReadState {
    fn new(united_key: &[u8], peer_iv: Option<&[u8]>, skip: usize) -> Self {
        Self {
            ctr: peer_iv.map(|iv| new_ctr(united_key, iv)),
            skip,
            header_buf: Vec::with_capacity(5),
        }
    }

    fn set_peer_iv(&mut self, united_key: &[u8], peer_iv: &[u8]) {
        self.ctr = Some(new_ctr(united_key, peer_iv));
    }

    fn transform(&mut self, data: &mut [u8]) {
        let Some(ctr) = self.ctr.as_mut() else {
            return;
        };
        let mut idx = 0usize;
        while idx < data.len() {
            if data.len() - idx <= self.skip {
                self.skip -= data.len() - idx;
                break;
            }
            idx += self.skip;
            self.skip = 0;
            let need = 5 - self.header_buf.len();
            if data.len() - idx < need {
                ctr.apply_keystream(&mut data[idx..]);
                self.header_buf.extend_from_slice(&data[idx..]);
                break;
            }
            ctr.apply_keystream(&mut data[idx..idx + need]);
            let mut h = [0u8; 5];
            let pre = self.header_buf.len();
            h[..pre].copy_from_slice(&self.header_buf);
            h[pre..5].copy_from_slice(&data[idx..idx + need]);
            self.skip = decode_header(&h).unwrap_or(0);
            self.header_buf.clear();
            idx += need;
        }
    }
}

struct BufferedRealityReader {
    inner: RealityReader,
    buf: Vec<u8>,
    xor: Option<XorReadState>,
}

impl BufferedRealityReader {
    async fn read_exact(&mut self, len: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < len {
            let mut chunk = self.inner.read_record_bytes().await?;
            if chunk.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside VLESS encryption stream",
                ));
            }
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut chunk);
            }
            self.buf.extend_from_slice(&chunk);
        }
        let tail = self.buf.split_off(len);
        Ok(std::mem::replace(&mut self.buf, tail))
    }

    async fn read_exact_or_eof(&mut self, len: usize) -> io::Result<Option<Vec<u8>>> {
        while self.buf.len() < len {
            let mut chunk = self.inner.read_record_bytes().await?;
            if chunk.is_empty() {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated VLESS encryption record",
                ));
            }
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut chunk);
            }
            self.buf.extend_from_slice(&chunk);
        }
        let tail = self.buf.split_off(len);
        Ok(Some(std::mem::replace(&mut self.buf, tail)))
    }
}

pub struct VlessEncStream {
    reader: VlessEncReader,
    writer: VlessEncWriter,
}

pub struct VlessEncReader {
    client: Option<Arc<VlessEncClient>>,
    united_key: Vec<u8>,
    inner: BufferedRealityReader,
    peer_aead: Option<VlessAead>,
    pending_peer_padding: Option<usize>,
    direct_copy: bool,
}

pub struct VlessEncWriter {
    united_key: Vec<u8>,
    inner: RealityWriter,
    write_aead: VlessAead,
    pre_write: Option<Vec<u8>>,
    xor: Option<XorWriteState>,
    direct_copy: bool,
}

impl VlessEncStream {
    pub async fn handshake(reality: RealityStream, client: Arc<VlessEncClient>) -> io::Result<Self> {
        let (r_reader, mut r_writer) = reality.into_split();

        let (iv_and_relays, iv, nfs_key, zero_rtt_parts) = {
            let mut rng = rand::thread_rng();

            let iv_and_relays_len = 16 + client.relays_len;
            let mut iv_and_relays = vec![0u8; iv_and_relays_len];
            rng.fill_bytes(&mut iv_and_relays[..16]);
            let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();

            let mut nfs_key = Vec::new();
            let mut last_ctr: Option<Aes256Ctr> = None;
            let mut offset = 16usize;

            for (j, k) in client.nfs_pkeys.iter().enumerate() {
                let index = match k {
                    NfsPubKey::X25519(pk) => {
                        let priv_key = StaticSecret::random_from_rng(&mut rng);
                        let pub_key = PublicKey::from(&priv_key);
                        iv_and_relays[offset..offset + 32].copy_from_slice(pub_key.as_bytes());
                        nfs_key = priv_key.diffie_hellman(pk).as_bytes().to_vec();
                        32usize
                    }
                    NfsPubKey::MlKem768(ek) => {
                        let (ct, ss) = ek.encapsulate(&mut rng).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::Other,
                                format!("ML-KEM encapsulate error: {e:?}"),
                            )
                        })?;
                        iv_and_relays[offset..offset + 1088].copy_from_slice(ct.as_slice());
                        nfs_key = ss.as_slice().to_vec();
                        1088usize
                    }
                };

                if client.xor_mode > 0 {
                    let mut xor_ctr = new_ctr(&client.nfs_pkeys_bytes[j], &iv);
                    xor_ctr.apply_keystream(&mut iv_and_relays[offset..offset + index]);
                }
                if let Some(mut prev) = last_ctr.take() {
                    prev.apply_keystream(&mut iv_and_relays[offset..offset + 32]);
                }
                if j == client.nfs_pkeys.len() - 1 {
                    break;
                }
                let mut next_ctr = new_ctr(&nfs_key, &iv);
                iv_and_relays[offset + index..offset + index + 32]
                    .copy_from_slice(&client.hash32s[j + 1]);
                next_ctr.apply_keystream(&mut iv_and_relays[offset + index..offset + index + 32]);
                last_ctr = Some(next_ctr);
                offset += index + 32;
            }

            let mut nfs_aead = VlessAead::new(&iv, &nfs_key);

            // Check 0-RTT ticket cache
            let zero_rtt = if client.enable_0rtt {
                let cached = {
                    let guard = client.cache.lock().unwrap();
                    guard.clone().filter(|c| Instant::now() < c.expire)
                };
                if let Some(c) = cached {
                    let mut united_key = Vec::with_capacity(c.pfs_key.len() + nfs_key.len());
                    united_key.extend_from_slice(&c.pfs_key);
                    united_key.extend_from_slice(&nfs_key);

                    let enc_len = nfs_aead.seal(None, &32u16.to_be_bytes(), &[])?;
                    let enc_ticket = nfs_aead.seal(None, &c.ticket, &[])?;

                    let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                    pre_write.extend_from_slice(&iv_and_relays);
                    pre_write.extend_from_slice(&enc_len);
                    pre_write.extend_from_slice(&enc_ticket);

                    let write_aead = VlessAead::new(&enc_ticket, &united_key);
                    Some((united_key, pre_write, write_aead))
                } else {
                    None
                }
            } else {
                None
            };

            (iv_and_relays, iv, nfs_key, zero_rtt)
        };

        if let Some((united_key, pre_write, write_aead)) = zero_rtt_parts {
            let xor_write = if client.xor_mode == 2 {
                Some(XorWriteState::new(&united_key, &iv, pre_write.len()))
            } else {
                None
            };
            let xor_read = if client.xor_mode == 2 {
                Some(XorReadState::new(&united_key, None, 16))
            } else {
                None
            };

            return Ok(Self {
                reader: VlessEncReader {
                    client: Some(Arc::clone(&client)),
                    united_key: united_key.clone(),
                    inner: BufferedRealityReader {
                        inner: r_reader,
                        buf: Vec::new(),
                        xor: xor_read,
                    },
                    peer_aead: None,
                    pending_peer_padding: None,
                    direct_copy: false,
                },
                writer: VlessEncWriter {
                    united_key,
                    inner: r_writer,
                    write_aead,
                    pre_write: Some(pre_write),
                    xor: xor_write,
                    direct_copy: false,
                },
            });
        }

        // 1-RTT Handshake
        let (mut nfs_aead, mlkem_dk, x25519_skey, pfs_pub, client_hello, pad_lens, pad_gaps) = {
            let mut rng = rand::thread_rng();
            let mut nfs_aead = VlessAead::new(&iv, &nfs_key);
            let iv_and_relays_len = iv_and_relays.len();
            let pfs_kex_len = 18 + 1184 + 32 + 16;
            let (pad_total, mut pad_lens, pad_gaps) =
                create_padding(&client.padding_lens, &client.padding_gaps);

            let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
            let x25519_skey = StaticSecret::random_from_rng(&mut rng);
            let x25519_pkey = PublicKey::from(&x25519_skey);

            let mut pfs_pub = Vec::with_capacity(1184 + 32);
            pfs_pub.extend_from_slice(mlkem_ek.as_bytes().as_slice());
            pfs_pub.extend_from_slice(x25519_pkey.as_bytes());

            let enc_pfs_len =
                nfs_aead.seal(None, &((pfs_kex_len - 18) as u16).to_be_bytes(), &[])?;
            let enc_pfs_pub = nfs_aead.seal(None, &pfs_pub, &[])?;

            let mut pad_plain = vec![0u8; pad_total - 18 - 16];
            rng.fill_bytes(&mut pad_plain);
            let enc_pad_len = nfs_aead.seal(None, &((pad_total - 18) as u16).to_be_bytes(), &[])?;
            let enc_pad = nfs_aead.seal(None, &pad_plain, &[])?;

            let mut client_hello = Vec::with_capacity(iv_and_relays_len + pfs_kex_len + pad_total);
            client_hello.extend_from_slice(&iv_and_relays);
            client_hello.extend_from_slice(&enc_pfs_len);
            client_hello.extend_from_slice(&enc_pfs_pub);
            client_hello.extend_from_slice(&enc_pad_len);
            client_hello.extend_from_slice(&enc_pad);

            pad_lens[0] += iv_and_relays_len + pfs_kex_len;
            (
                nfs_aead,
                mlkem_dk,
                x25519_skey,
                pfs_pub,
                client_hello,
                pad_lens,
                pad_gaps,
            )
        };
        let mut sent = 0usize;
        for (i, l) in pad_lens.iter().enumerate() {
            if *l > 0 && sent < client_hello.len() {
                let end = (sent + *l).min(client_hello.len());
                r_writer.write_data(&client_hello[sent..end]).await?;
                sent = end;
            }
            if let Some(gap) = pad_gaps.get(i) {
                if !gap.is_zero() {
                    tokio::time::sleep(*gap).await;
                }
            }
        }
        if sent < client_hello.len() {
            r_writer.write_data(&client_hello[sent..]).await?;
        }

        let mut buf_reader = BufferedRealityReader {
            inner: r_reader,
            buf: Vec::new(),
            xor: None,
        };

        let enc_server_pfs = buf_reader.read_exact(1088 + 32 + 16).await?;
        let server_pfs = nfs_aead.open(Some(&MAX_NONCE), &enc_server_pfs, &[])?;

        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_pfs[..1088]).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid ML-KEM ciphertext: {e:?}"))
        })?;
        let mlkem_ss = mlkem_dk.decapsulate(&ct).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("ML-KEM decapsulate failed: {e:?}"))
        })?;
        let mut peer_x25519 = [0u8; 32];
        peer_x25519.copy_from_slice(&server_pfs[1088..1120]);
        let x25519_ss = x25519_skey.diffie_hellman(&PublicKey::from(peer_x25519));

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_slice());
        pfs_key.extend_from_slice(x25519_ss.as_bytes());

        let mut united_key = Vec::with_capacity(pfs_key.len() + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let write_aead = VlessAead::new(&pfs_pub, &united_key);
        let mut peer_aead = VlessAead::new(&server_pfs[..1120], &united_key);

        let enc_ticket = buf_reader.read_exact(32).await?;
        let ticket_plain = peer_aead.open(None, &enc_ticket, &[])?;
        let seconds = u16::from_be_bytes([ticket_plain[0], ticket_plain[1]]);
        if client.enable_0rtt && seconds > 0 {
            let mut ticket_arr = [0u8; 16];
            ticket_arr.copy_from_slice(&ticket_plain[..16]);
            let mut guard = client.cache.lock().unwrap();
            *guard = Some(TicketCache {
                expire: Instant::now() + Duration::from_secs(seconds as u64),
                pfs_key,
                ticket: ticket_arr,
            });
        }

        let enc_peer_pad_len = buf_reader.read_exact(18).await?;
        let peer_pad_len_bytes = peer_aead.open(None, &enc_peer_pad_len, &[])?;
        let peer_pad_len = u16::from_be_bytes([peer_pad_len_bytes[0], peer_pad_len_bytes[1]]) as usize;

        if client.xor_mode == 2 {
            let mut xor_read = XorReadState::new(&united_key, Some(&ticket_plain[..16]), peer_pad_len);
            if !buf_reader.buf.is_empty() {
                xor_read.transform(&mut buf_reader.buf);
            }
            buf_reader.xor = Some(xor_read);
        }

        let xor_write = if client.xor_mode == 2 {
            Some(XorWriteState::new(&united_key, &iv, 0))
        } else {
            None
        };

        Ok(Self {
            reader: VlessEncReader {
                client: None,
                united_key: united_key.clone(),
                inner: buf_reader,
                peer_aead: Some(peer_aead),
                pending_peer_padding: Some(peer_pad_len),
                direct_copy: false,
            },
            writer: VlessEncWriter {
                united_key,
                inner: r_writer,
                write_aead,
                pre_write: None,
                xor: xor_write,
                direct_copy: false,
            },
        })
    }

    pub fn into_split(self) -> (VlessEncReader, VlessEncWriter) {
        (self.reader, self.writer)
    }
}

impl VlessEncReader {
    /// Penetrate VlessEnc AEAD layer only (keeps Reality TLS and optional XorState active).
    pub fn enable_direct_copy(&mut self) -> Vec<u8> {
        self.direct_copy = true;
        std::mem::take(&mut self.inner.buf)
    }

    pub async fn read_record_bytes(&mut self) -> io::Result<Vec<u8>> {
        if self.direct_copy {
            if !self.inner.buf.is_empty() {
                return Ok(std::mem::take(&mut self.inner.buf));
            }
            let mut chunk = self.inner.inner.read_record_bytes().await?;
            if !chunk.is_empty() {
                if let Some(xor) = self.inner.xor.as_mut() {
                    xor.transform(&mut chunk);
                }
            }
            return Ok(chunk);
        }

        if self.peer_aead.is_none() {
            let server_random = match self.inner.read_exact_or_eof(16).await? {
                Some(b) => b,
                None => return Ok(Vec::new()),
            };
            self.peer_aead = Some(VlessAead::new(&server_random, &self.united_key));
            if let Some(xor) = self.inner.xor.as_mut() {
                xor.set_peer_iv(&self.united_key, &server_random);
            }
        }

        if let Some(pad_len) = self.pending_peer_padding.take() {
            if pad_len > 0 {
                let pad_ct = self.inner.read_exact(pad_len).await?;
                let peer_aead = self.peer_aead.as_mut().unwrap();
                peer_aead.open(None, &pad_ct, &[])?;
            }
        }

        let Some(hdr_vec) = self.inner.read_exact_or_eof(5).await? else {
            return Ok(Vec::new());
        };
        let hdr: [u8; 5] = hdr_vec.try_into().unwrap();
        let l = match decode_header(&hdr) {
            Ok(l) => l,
            Err(e) => {
                if let Some(c) = self.client.take() {
                    c.invalidate_ticket(&self.united_key);
                }
                return Err(e);
            }
        };
        self.client = None;

        let peer_data = self.inner.read_exact(l).await?;
        let peer_aead = self.peer_aead.as_mut().unwrap();
        let rekey = peer_aead.is_max_nonce();
        let plain = peer_aead.open(None, &peer_data, &hdr)?;
        if rekey {
            let mut ctx = Vec::with_capacity(5 + peer_data.len());
            ctx.extend_from_slice(&hdr);
            ctx.extend_from_slice(&peer_data);
            self.peer_aead = Some(VlessAead::new(&ctx, &self.united_key));
        }
        Ok(plain)
    }
}

impl VlessEncWriter {
    /// Penetrate VlessEnc AEAD layer only (keeps Reality TLS and optional XorState active).
    pub fn enable_direct_copy(&mut self) {
        self.direct_copy = true;
    }

    pub async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() && self.pre_write.is_none() {
            return Ok(());
        }
        if self.direct_copy {
            let mut buf = Vec::new();
            if let Some(pre) = self.pre_write.take() {
                buf.extend_from_slice(&pre);
            }
            buf.extend_from_slice(data);
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut buf);
            }
            return self.inner.write_data(&buf).await;
        }

        let mut out = Vec::with_capacity(data.len() + 64);
        if let Some(pre) = self.pre_write.take() {
            out.extend_from_slice(&pre);
        }
        for chunk in data.chunks(8192) {
            let mut hdr = [0u8; 5];
            encode_header(&mut hdr, chunk.len() + 16);
            let rekey = self.write_aead.is_max_nonce();
            let ct = self.write_aead.seal(None, chunk, &hdr)?;
            let start = out.len();
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&ct);
            if rekey {
                self.write_aead = VlessAead::new(&out[start..], &self.united_key);
            }
        }
        if let Some(xor) = self.xor.as_mut() {
            xor.transform(&mut out);
        }
        self.inner.write_data(&out).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        if let Some(mut pre) = self.pre_write.take() {
            if let Some(xor) = self.xor.as_mut() {
                xor.transform(&mut pre);
            }
            let _ = self.inner.write_data(&pre).await;
        }
        self.inner.shutdown().await
    }
}

pub enum TransportStream {
    Plain(RealityStream),
    Encrypted(VlessEncStream),
}

pub enum TransportReader {
    Plain(RealityReader),
    Encrypted(VlessEncReader),
}

pub enum TransportWriter {
    Plain(RealityWriter),
    Encrypted(VlessEncWriter),
}

impl TransportStream {
    pub fn into_split(self) -> (TransportReader, TransportWriter) {
        match self {
            Self::Plain(s) => {
                let (r, w) = s.into_split();
                (TransportReader::Plain(r), TransportWriter::Plain(w))
            }
            Self::Encrypted(s) => {
                let (r, w) = s.into_split();
                (TransportReader::Encrypted(r), TransportWriter::Encrypted(w))
            }
        }
    }
}

impl TransportReader {
    pub fn enable_direct_copy(&mut self) -> Vec<u8> {
        match self {
            Self::Plain(r) => r.enable_direct_copy(),
            Self::Encrypted(r) => r.enable_direct_copy(),
        }
    }

    pub async fn read_record_bytes(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Plain(r) => r.read_record_bytes().await,
            Self::Encrypted(r) => r.read_record_bytes().await,
        }
    }
}

impl TransportWriter {
    pub fn enable_direct_copy(&mut self) {
        match self {
            Self::Plain(w) => w.enable_direct_copy(),
            Self::Encrypted(w) => w.enable_direct_copy(),
        }
    }

    pub async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.write_data(data).await,
            Self::Encrypted(w) => w.write_data(data).await,
        }
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.shutdown().await,
            Self::Encrypted(w) => w.shutdown().await,
        }
    }
}

pub async fn connect_transport(
    config: &Config,
    enc_client: Option<Arc<VlessEncClient>>,
) -> io::Result<TransportStream> {
    let reality = connect_reality(config).await?;
    match enc_client {
        Some(client) => {
            let enc = VlessEncStream::handshake(reality, client).await?;
            Ok(TransportStream::Encrypted(enc))
        }
        None => Ok(TransportStream::Plain(reality)),
    }
}
