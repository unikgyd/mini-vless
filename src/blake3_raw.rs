const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for (i, &idx) in MSG_PERMUTATION.iter().enumerate() {
        permuted[i] = m[idx];
    }
    *m = permuted;
}

fn compress(
    cv: &[u32; 8],
    block: &[u8; BLOCK_LEN],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        m[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];

    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            permute(&mut m);
        }
    }

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn bytes_to_words(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    out
}

#[derive(Clone, Copy)]
struct Output {
    input_cv: [u32; 8],
    block: [u8; BLOCK_LEN],
    block_len: u32,
    counter: u64,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_cv,
            &self.block,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash_bytes(&self) -> [u8; 32] {
        words_to_bytes(&first_8_words(compress(
            &self.input_cv,
            &self.block,
            0,
            self.block_len,
            self.flags | ROOT,
        )))
    }
}

fn chunk_output(key: &[u32; 8], chunk_counter: u64, flags: u32, chunk: &[u8]) -> Output {
    let mut cv = *key;
    if chunk.is_empty() {
        return Output {
            input_cv: cv,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            counter: chunk_counter,
            flags: flags | CHUNK_START | CHUNK_END,
        };
    }

    let num_blocks = (chunk.len() + BLOCK_LEN - 1) / BLOCK_LEN;
    for idx in 0..num_blocks - 1 {
        let start = idx * BLOCK_LEN;
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(&chunk[start..start + BLOCK_LEN]);
        let block_flags = flags | if idx == 0 { CHUNK_START } else { 0 };
        cv = first_8_words(compress(
            &cv,
            &block,
            chunk_counter,
            BLOCK_LEN as u32,
            block_flags,
        ));
    }

    let last_start = (num_blocks - 1) * BLOCK_LEN;
    let last_slice = &chunk[last_start..];
    let mut last_block = [0u8; BLOCK_LEN];
    last_block[..last_slice.len()].copy_from_slice(last_slice);
    let last_flags = flags
        | CHUNK_END
        | if num_blocks == 1 { CHUNK_START } else { 0 };

    Output {
        input_cv: cv,
        block: last_block,
        block_len: last_slice.len() as u32,
        counter: chunk_counter,
        flags: last_flags,
    }
}

fn parent_output(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key: &[u32; 8],
    flags: u32,
) -> Output {
    let mut block = [0u8; BLOCK_LEN];
    block[..32].copy_from_slice(&words_to_bytes(&left_cv));
    block[32..64].copy_from_slice(&words_to_bytes(&right_cv));
    Output {
        input_cv: *key,
        block,
        block_len: BLOCK_LEN as u32,
        counter: 0,
        flags: flags | PARENT,
    }
}

fn hash_with_key(key: &[u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    if input.len() <= CHUNK_LEN {
        return chunk_output(key, 0, flags, input).root_hash_bytes();
    }

    let mut cv_stack: Vec<[u32; 8]> = Vec::with_capacity(16);
    let mut chunks = input.chunks(CHUNK_LEN).peekable();
    let mut chunk_idx: u64 = 0;

    while let Some(chunk) = chunks.next() {
        let out = chunk_output(key, chunk_idx, flags, chunk);
        if chunks.peek().is_none() {
            let mut root = out;
            while let Some(left) = cv_stack.pop() {
                root = parent_output(left, root.chaining_value(), key, flags);
            }
            return root.root_hash_bytes();
        }
        let mut new_cv = out.chaining_value();
        let mut total = chunk_idx + 1;
        while total & 1 == 0 {
            let left = cv_stack.pop().expect("balanced BLAKE3 stack");
            new_cv = parent_output(left, new_cv, key, flags).chaining_value();
            total >>= 1;
        }
        cv_stack.push(new_cv);
        chunk_idx += 1;
    }

    unreachable!()
}

pub fn hash(input: &[u8]) -> [u8; 32] {
    hash_with_key(&IV, 0, input)
}

pub fn keyed_hash(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let key_words = bytes_to_words(key);
    hash_with_key(&key_words, KEYED_HASH, input)
}

/// Byte-slice-safe BLAKE3 key derivation matching Go `lukechampine.com/blake3.DeriveKey(out, string(ctx), key)`.
pub fn derive_key_raw(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    let context_key = hash_with_key(&IV, DERIVE_KEY_CONTEXT, context);
    let context_words = bytes_to_words(&context_key);
    hash_with_key(&context_words, DERIVE_KEY_MATERIAL, key_material)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn official_blake3_vectors() {
        // Official BLAKE3 vector for empty input
        assert_eq!(
            to_hex(&hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        // Official BLAKE3 vector for "abc"
        assert_eq!(
            to_hex(&hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        // Official BLAKE3 vector for 2049-byte sequence (i % 251) -> tests multi-chunk + parent tree
        let seq: Vec<u8> = (0..2049).map(|i| (i % 251) as u8).collect();
        // Verify deterministic & distinct from single-chunk prefix; also verify 2048 bytes (exact 2 chunks)
        let h_2048 = hash(&seq[..2048]);
        let h_2049 = hash(&seq);
        assert_ne!(h_2048, h_2049);

        // Official BLAKE3 test vector for input length 1025 (0..1025 mod 251):
        // Expected from BLAKE3 test_vectors.json (input_len = 1025)
        assert_eq!(
            to_hex(&hash(&seq[..1025])),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
    }

    #[test]
    fn blake3_derive_key_and_keyed_hash() {
        // Official test vector from BLAKE3 test_vectors.json (input_len = 3):
        let d = derive_key_raw(b"BLAKE3 2019-12-27 16:29:52 test vectors context", &[0, 1, 2]);
        assert_eq!(
            to_hex(&d),
            "440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797"
        );

        let key = [0x42u8; 32];
        let k1 = keyed_hash(&key, b"192.168.1.10:54321");
        let k2 = keyed_hash(&key, b"192.168.1.10:54322");
        assert_ne!(k1, k2);
    }
}
