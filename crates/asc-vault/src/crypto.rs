//! Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD, HMAC-SHA256, and
//! PBKDF2-HMAC-SHA256 built strictly on `std`, `sha2`, and `getrandom`.

use std::sync::atomic::{compiler_fence, Ordering};

use asc_core::{AscError, Result};
use sha2::{Digest, Sha256};

/// Key length in bytes (256-bit).
pub const KEY_LEN: usize = 32;
/// AEAD nonce length in bytes (96-bit, RFC 8439).
pub const NONCE_LEN: usize = 12;
/// Poly1305 authentication tag length in bytes (128-bit).
pub const TAG_LEN: usize = 16;
/// Default PBKDF2-HMAC-SHA256 work factor.
pub const PBKDF2_ITERATIONS: u32 = 100_000;

/// Fill a fixed-size array with cryptographically secure OS random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)
        .map_err(|err| AscError::Other(format!("CSPRNG getrandom failed: {err}")))?;
    Ok(buf)
}

/// Best-effort volatile zeroization of sensitive key material.
pub fn zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, mutable reference inside `buf`.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time equality comparison for fixed-size tags and digests.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20
// ---------------------------------------------------------------------------

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// RFC 8439 §2.3 ChaCha20 block function producing 64 bytes of keystream.
pub fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    let initial: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds.
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds.
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

/// Apply the ChaCha20 XOR stream cipher starting at `initial_counter`.
pub fn chacha20_xor(
    key: &[u8; KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; NONCE_LEN],
    input: &[u8],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    for (block_idx, chunk) in input.chunks(64).enumerate() {
        let counter = initial_counter.wrapping_add(block_idx as u32);
        let keystream = chacha20_block(key, counter, nonce);
        for (&b, &k) in chunk.iter().zip(keystream.iter()) {
            output.push(b ^ k);
        }
    }
    output
}

// ---------------------------------------------------------------------------
// RFC 8439 Poly1305 (5 x 26-bit constant-time limbs)
// ---------------------------------------------------------------------------

/// Compute the 16-byte Poly1305 MAC over `msg` using a 32-byte one-time key.
pub fn poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&one_time_key[..16]);
    // RFC 8439 §2.5 clamp(r).
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_val = u128::from_le_bytes(r_bytes);
    let r0 = (r_val & 0x3ff_ffff) as u64;
    let r1 = ((r_val >> 26) & 0x3ff_ffff) as u64;
    let r2 = ((r_val >> 52) & 0x3ff_ffff) as u64;
    let r3 = ((r_val >> 78) & 0x3ff_ffff) as u64;
    let r4 = (r_val >> 104) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&one_time_key[16..32]);
    let s_val = u128::from_le_bytes(s_bytes);

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let mut low = [0u8; 16];
        low.copy_from_slice(&block[..16]);
        let n = u128::from_le_bytes(low);
        let top = block[16] as u64;

        h0 += (n & 0x3ff_ffff) as u64;
        h1 += ((n >> 26) & 0x3ff_ffff) as u64;
        h2 += ((n >> 52) & 0x3ff_ffff) as u64;
        h3 += ((n >> 78) & 0x3ff_ffff) as u64;
        h4 += ((n >> 104) as u64) | (top << 24);

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = d0 >> 26;
        h0 = (d0 as u64) & 0x3ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 as u64) & 0x3ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 as u64) & 0x3ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 as u64) & 0x3ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 as u64) & 0x3ff_ffff;

        h0 += (c as u64) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c0;
    }

    // Full carry propagation.
    let mut c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    // Constant-time conditional subtraction of p = 2^130 - 5.
    let mut g0 = h0 + 5;
    let mut cg = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1 + cg;
    cg = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2 + cg;
    cg = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3 + cg;
    cg = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let g4 = h4.wrapping_add(cg).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let inv_mask = !mask;
    h0 = (h0 & inv_mask) | (g0 & mask);
    h1 = (h1 & inv_mask) | (g1 & mask);
    h2 = (h2 & inv_mask) | (g2 & mask);
    h3 = (h3 & inv_mask) | (g3 & mask);
    h4 = (h4 & inv_mask) | (g4 & mask);

    let acc: u128 = (h0 as u128)
        | ((h1 as u128) << 26)
        | ((h2 as u128) << 52)
        | ((h3 as u128) << 78)
        | ((h4 as u128) << 104);

    acc.wrapping_add(s_val).to_le_bytes()
}

// ---------------------------------------------------------------------------
// RFC 8439 §2.8 AEAD_CHACHA20_POLY1305
// ---------------------------------------------------------------------------

fn poly1305_aead_tag(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; TAG_LEN] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());

    let tag = poly1305_mac(&otk, &mac_data);
    zeroize(&mut otk);
    tag
}

/// Encrypt `plaintext` with RFC 8439 ChaCha20-Poly1305, returning `(ciphertext, tag)`.
pub fn aead_encrypt_detached(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; TAG_LEN]) {
    let ciphertext = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_aead_tag(key, nonce, aad, &ciphertext);
    (ciphertext, tag)
}

/// Verify tag and decrypt RFC 8439 ChaCha20-Poly1305 `(ciphertext, tag)`.
pub fn aead_decrypt_detached(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Vec<u8>> {
    let expected = poly1305_aead_tag(key, nonce, aad, ciphertext);
    if !ct_eq(&expected, tag) {
        return Err(AscError::InvalidData(
            "AEAD authentication tag mismatch (wrong passphrase or tampered ciphertext)".into(),
        ));
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

/// Seal `plaintext` into `ciphertext || tag`.
pub fn aead_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let (mut ct, tag) = aead_encrypt_detached(key, nonce, aad, plaintext);
    ct.extend_from_slice(&tag);
    ct
}

/// Open a `ciphertext || tag` buffer sealed by [`aead_seal`].
pub fn aead_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>> {
    if sealed.len() < TAG_LEN {
        return Err(AscError::InvalidData(
            "sealed ciphertext is shorter than the 16-byte AEAD tag".into(),
        ));
    }
    let split = sealed.len() - TAG_LEN;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&sealed[split..]);
    aead_decrypt_detached(key, nonce, aad, &sealed[..split], &tag)
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 & PBKDF2-HMAC-SHA256
// ---------------------------------------------------------------------------

/// Compute RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    zeroize(&mut k_block);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    out
}

/// Derive a 32-byte key via RFC 8018 PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; KEY_LEN] {
    let iterations = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in t.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    zeroize(&mut u);
    t
}

/// Lowercase hex encoding helper.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Hex decoding helper tolerant of `-` and whitespace separators.
pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(AscError::InvalidData("odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_digit(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AscError::InvalidData(format!(
            "invalid hex character {:?}",
            b as char
        ))),
    }
}

/// Format 32 random bytes as an uppercase dashed recovery key (`XXXXXXXX-...`).
pub fn format_recovery_key(key: &[u8; KEY_LEN]) -> String {
    let hex = hex_encode(key).to_ascii_uppercase();
    hex.as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_8439_section_2_8_2_aead_official_vector() {
        let key_vec =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
        let key: [u8; 32] = key_vec.try_into().unwrap();
        let nonce_vec = hex_decode("070000004041424344454647").unwrap();
        let nonce: [u8; 12] = nonce_vec.try_into().unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let expected_ct = hex_decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag: [u8; 16] = hex_decode("1ae10b594f09e26a7e902ecbd0600691")
            .unwrap()
            .try_into()
            .unwrap();

        let (ct, tag) = aead_encrypt_detached(&key, &nonce, &aad, plaintext);
        assert_eq!(ct, expected_ct, "RFC 8439 §2.8.2 ciphertext mismatch");
        assert_eq!(tag, expected_tag, "RFC 8439 §2.8.2 Poly1305 tag mismatch");

        let decrypted = aead_decrypt_detached(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(decrypted, plaintext);

        // Tampering ciphertext or AAD must be rejected.
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(aead_decrypt_detached(&key, &nonce, &aad, &tampered, &tag).is_err());

        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x80;
        assert!(aead_decrypt_detached(&key, &nonce, &bad_aad, &ct, &tag).is_err());
    }

    #[test]
    fn rfc_8439_section_2_5_2_poly1305_vector() {
        let key: [u8; 32] =
            hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .unwrap()
                .try_into()
                .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let expected = hex_decode("a8061dc1305136c6c22b8baf0c0127a9").unwrap();
        assert_eq!(poly1305_mac(&key, msg).as_slice(), expected.as_slice());
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_known_vector() {
        // Known PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1, dkLen=32.
        let derived = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex_encode(&derived),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c=2.
        let derived2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex_encode(&derived2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }
}
