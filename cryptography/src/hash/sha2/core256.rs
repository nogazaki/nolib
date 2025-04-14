//! Core hash computation algorithm for SHA-256 and SHA-224

use super::*;
use crate::utils::types::BlockBuffer;

/* -------------------------------------------------- */

/// SHA-256 core object, variable digest length
#[derive(Debug)]
pub struct Sha256Core<const N: usize> {
    /// Current state of this hashing instance
    state: [u32; 8],
    /// Temporary buffer, holding an incomplete block of data
    buffer: BlockBuffer<64>,
    /// Length of data processed
    msg_len: u64,
}
impl<const DIGEST_SIZE: usize> BlockUser for Sha256Core<DIGEST_SIZE> {
    #[type_const]
    const BLOCK_SIZE: usize = 64;
}
#[allow(non_upper_case_globals)]
#[allow(clippy::missing_docs_in_private_items)]
impl<const DIGEST_SIZE: usize> Sha256Core<DIGEST_SIZE> {
    const _assert_1: () = assert!(DIGEST_SIZE <= (256 >> 3));
}
impl<const DIGEST_SIZE: usize> DigestUser for Sha256Core<DIGEST_SIZE>
where
    Self: Default,
{
    #[type_const]
    const DIGEST_SIZE: usize = DIGEST_SIZE;
    fn new() -> Self {
        Self::default()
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

impl Default for Sha224 {
    fn default() -> Self {
        #[rustfmt::skip]
        let state = [ 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 ];
        let buffer = Default::default();
        let msg_len = 0;

        Self { state, buffer, msg_len }
    }
}
impl Default for Sha256 {
    fn default() -> Self {
        #[rustfmt::skip]
        let state = [ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ];
        let buffer = Default::default();
        let msg_len = 0;

        Self { state, buffer, msg_len }
    }
}

/// SHA-256 core constants
#[rustfmt::skip]
const K_CONST: [u32; 64] = [ 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                             0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                             0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                             0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                             0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                             0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                             0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                             0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 ];

/// SHA-256 core logical function
#[inline(always)]
const fn big_sig_0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
/// SHA-256 core logical function
#[inline(always)]
const fn big_sig_1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
/// SHA-256 core logical function
#[inline(always)]
const fn small_sig_0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
/// SHA-256 core logical function
#[inline(always)]
const fn small_sig_1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// SHA-256 core hash computation for a single block
fn digest_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut block = block.as_chunks().0.iter().cloned().map(u32::from_be_bytes);
    let mut words = [0; 64];

    let mut working_state = *state;
    let mut do_round = |w, t| {
        let [a, b, c, d, e, f, g, h] = working_state;

        let tmp_1 = h.wrapping_add(big_sig_1(e)).wrapping_add((e & f) ^ (!e & g));
        let tmp_1 = tmp_1.wrapping_add(K_CONST[t]).wrapping_add(w);
        let tmp_2 = big_sig_0(a).wrapping_add((a & b) ^ (a & c) ^ (b & c));

        working_state = [tmp_1.wrapping_add(tmp_2), a, b, c, d.wrapping_add(tmp_1), e, f, g];
    };

    (0..16).for_each(|t| {
        words[t] = block.next().unwrap();
        do_round(words[t], t);
    });
    (16..64).for_each(|t| {
        words[t] = words[t - 7].wrapping_add(words[t - 16]);
        words[t] = words[t].wrapping_add(small_sig_1(words[t - 2]));
        words[t] = words[t].wrapping_add(small_sig_0(words[t - 15]));
        do_round(words[t], t);
    });

    core::iter::zip(state, working_state).for_each(|(a, b)| *a = a.wrapping_add(b));
}
