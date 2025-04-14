//! Secure Hash Algorithm 1 ([SHA-1](https://en.wikipedia.org/wiki/SHA-1))

use super::*;
use crate::utils::types::BlockBuffer;

/* -------------------------------------------------- */

/// Secure Hash Algorithm 1 ([SHA-1](https://en.wikipedia.org/wiki/SHA-1))
///
/// # Example
///
/// ```
/// use cryptography::hash::{Sha1, DigestUser};
///
/// let message = b"The quick brown fox jumps over the lazy dog";
/// let hash = [ 0x2f, 0xd4, 0xe1, 0xc6, 0x7a, 0x2d, 0x28, 0xfc, 0xed, 0x84,
///              0x9e, 0xe1, 0xbb, 0x76, 0xe7, 0x39, 0x1b, 0x93, 0xeb, 0x12 ];
/// let mut hasher = Sha1::new();
/// hasher.update(message);
/// let result = hasher.digest();
/// assert_eq!(result, hash);
///
/// let message = b"The quick brown fox jumps over the lazy cog";
/// let hash = [ 0xde, 0x9f, 0x2c, 0x7f, 0xd2, 0x5e, 0x1b, 0x3a, 0xfa, 0xd3,
///              0xe8, 0x5a, 0x0b, 0xd1, 0x7d, 0x9b, 0x10, 0x0d, 0xb4, 0xb3 ];
/// let mut result = Sha1::new().chain_update(message).digest();
/// assert_eq!(result, hash);
/// ```
#[derive(Debug)]
pub struct Sha1 {
    /// Current state of this hashing instance
    state: [u32; 5],
    /// Temporary buffer, holding an incomplete block of data
    buffer: BlockBuffer<64>,
    /// Length of data processed
    msg_len: u64,
}
impl BlockUser for Sha1 {
    #[type_const]
    const BLOCK_SIZE: usize = 64;
}
impl DigestUser for Sha1 {
    #[type_const]
    const DIGEST_SIZE: usize = 20;
    fn new() -> Self {
        let state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
        let buffer = BlockBuffer::default();
        let msg_len = 0;

        Self { state, buffer, msg_len }
    }
    fn update(&mut self, data: &[u8]) {
        self.msg_len += data.len() as u64;

        let Self { state, buffer, .. } = self;
        buffer.process(data, |bs| bs.iter().for_each(|b| digest_block(state, b)));
    }
    fn digest(self) -> [u8; Self::DIGEST_SIZE] {
        let Self {
            mut state,
            buffer: BlockBuffer { mut buf, pos, .. },
            ..
        } = self;

        let msg_len = self.msg_len << 3;
        buf[pos] = 0x80;
        buf[pos + 1..].fill(0x00);

        if pos + size_of::<u64>() >= 64 {
            digest_block(&mut state, &buf);
            buf.fill(0x00);
        }

        buf[64 - size_of::<u64>()..].copy_from_slice(&msg_len.to_be_bytes());
        digest_block(&mut state, &buf);

        let digest = state.map(|word| word.to_be_bytes());
        let digest = digest.as_flattened();
        core::array::from_fn(|i| digest[i])
    }
}

/// SHA-1 core constants
const K_CONST: [u32; 4] = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];
/// SHA-1 core hash computation for a single block
fn digest_block(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut block = block.as_chunks().0.iter().cloned().map(u32::from_be_bytes);
    let mut words = [0; 80];

    let mut working_state = *state;
    let mut do_round = |w, t| {
        let [a, b, c, d, e] = working_state;
        let x = match t {
            00..20 => (b & c) ^ (!b & d),
            20..40 => b ^ c ^ d,
            40..60 => (b & c) ^ (b & d) ^ (c & d),
            60..80 => b ^ c ^ d,

            _ => unreachable!(),
        };

        let tmp = a.rotate_left(5).wrapping_add(x);
        let tmp = tmp.wrapping_add(e).wrapping_add(K_CONST[t / 20]).wrapping_add(w);

        working_state = [tmp, a, b.rotate_left(30), c, d];
    };

    (0..16).for_each(|t| {
        words[t] = block.next().unwrap();
        do_round(words[t], t);
    });
    (16..80).for_each(|t| {
        words[t] = words[t - 3] ^ words[t - 8] ^ words[t - 14] ^ words[t - 16];
        words[t] = words[t].rotate_left(1);
        do_round(words[t], t);
    });

    core::iter::zip(state, working_state).for_each(|(a, b)| *a = a.wrapping_add(b));
}
