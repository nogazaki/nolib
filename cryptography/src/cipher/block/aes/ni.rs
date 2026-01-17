//! Intel AES-NI implementation

#![allow(unsafe_op_in_unsafe_fn)]

use super::*;
use crate::utils::traits::KeyUser;
use core::arch::x86_64::*;

impl KeyUser for Aes128 {
    #[type_const]
    const KEY_SIZE: usize = 16;
    fn new_from_key(key: &[u8; Self::KEY_SIZE]) -> Self {
        let mut res = Self([[0; _]; _]);
        unsafe { key_expand_128(key, &mut res.0) };
        res
    }
}

impl KeyUser for Aes192 {
    #[type_const]
    const KEY_SIZE: usize = 24;
    fn new_from_key(key: &[u8; Self::KEY_SIZE]) -> Self {
        let mut res = Self([[0; _]; _]);
        unsafe { key_expand_192(key, &mut res.0) };
        res
    }
}
impl KeyUser for Aes256 {
    #[type_const]
    const KEY_SIZE: usize = 32;
    fn new_from_key(key: &[u8; Self::KEY_SIZE]) -> Self {
        let mut res = Self([[0; _]; _]);
        unsafe { key_expand_256(key, &mut res.0) };
        res
    }
}

impl BlockCipher for Aes128 {
    fn encrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>) {
        unsafe { encrypt(block, &self.0) };
    }
    fn decrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>) {
        unsafe { decrypt(block, &self.0) };
    }
}

impl BlockCipher for Aes192 {
    fn encrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>) {
        unsafe { encrypt(block, &self.0) };
    }
    fn decrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>) {
        unsafe { decrypt(block, &self.0) };
    }
}

impl BlockCipher for Aes256 {
    fn encrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>) {
        unsafe { encrypt(block, &self.0) };
    }
    fn decrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>) {
        unsafe { decrypt(block, &self.0) };
    }
}

/* -------------------------------------------------- */

unsafe fn key_expand_128(key: &[u8; 16], round_keys: &mut [[u8; 16]; 11]) {
    let mut t = _mm_loadu_si128(key.as_ptr().cast());
    _mm_storeu_si128(round_keys[0].as_mut_ptr().cast(), t);

    unsafe fn assist<const R_CONS: i32>(mut t1: __m128i, rk: &mut [u8; 16]) -> __m128i {
        let mut t2;
        let mut t3;

        t2 = _mm_aeskeygenassist_si128::<R_CONS>(t1);

        t2 = _mm_shuffle_epi32(t2, 0xff);
        t3 = _mm_slli_si128(t1, 0x04);
        t1 = _mm_xor_si128(t1, t3);
        t3 = _mm_slli_si128(t3, 0x04);
        t1 = _mm_xor_si128(t1, t3);
        t3 = _mm_slli_si128(t3, 0x04);
        t1 = _mm_xor_si128(t1, t3);
        t1 = _mm_xor_si128(t1, t2);

        _mm_storeu_si128(rk.as_mut_ptr().cast(), t1);
        t1
    }

    t = assist::<0x01>(t, &mut round_keys[1]);
    t = assist::<0x02>(t, &mut round_keys[2]);
    t = assist::<0x04>(t, &mut round_keys[3]);
    t = assist::<0x08>(t, &mut round_keys[4]);
    t = assist::<0x10>(t, &mut round_keys[5]);
    t = assist::<0x20>(t, &mut round_keys[6]);
    t = assist::<0x40>(t, &mut round_keys[7]);
    t = assist::<0x80>(t, &mut round_keys[8]);
    t = assist::<0x1b>(t, &mut round_keys[9]);
    _ = assist::<0x36>(t, &mut round_keys[10]);
}
unsafe fn key_expand_192(key: &[u8; 24], round_keys: &mut [[u8; 16]; 13]) {
    unsafe fn shuffle(a: __m128i, b: __m128i, i: usize) -> __m128i {
        let a: [u64; 2] = core::mem::transmute(a);
        let b: [u64; 2] = core::mem::transmute(b);
        core::mem::transmute([a[i], b[0]])
    }
    unsafe fn assist<const R_CONS: i32>(mut t1: __m128i, mut t3: __m128i) -> (__m128i, __m128i) {
        let mut t2 = _mm_aeskeygenassist_si128::<R_CONS>(t3);
        let mut t4;

        t2 = _mm_shuffle_epi32(t2, 0x55);
        t4 = _mm_slli_si128(t1, 0x04);
        t1 = _mm_xor_si128(t1, t4);
        t4 = _mm_slli_si128(t4, 0x04);
        t1 = _mm_xor_si128(t1, t4);
        t4 = _mm_slli_si128(t4, 0x04);
        t1 = _mm_xor_si128(t1, t4);
        t1 = _mm_xor_si128(t1, t2);
        t2 = _mm_shuffle_epi32(t1, 0xff);
        t4 = _mm_slli_si128(t3, 0x04);
        t3 = _mm_xor_si128(t3, t4);
        t3 = _mm_xor_si128(t3, t2);

        (t1, t3)
    }

    let k00 = _mm_loadu_si128(key.as_ptr().cast());
    let k01_l = _mm_loadu_si128(key.as_ptr().add(16).cast()); // TODO: out-of-bound read
    _mm_storeu_si128(round_keys[0].as_mut_ptr().cast(), k00);

    let (k01_r, k02_x) = assist::<0x01>(k00, k01_l);
    _mm_storeu_si128(round_keys[1].as_mut_ptr().cast(), shuffle(k01_l, k01_r, 0));
    _mm_storeu_si128(round_keys[2].as_mut_ptr().cast(), shuffle(k01_r, k02_x, 1));

    let (k03, k04_l) = assist::<0x02>(k01_r, k02_x);
    _mm_storeu_si128(round_keys[3].as_mut_ptr().cast(), k03);

    let (k04_r, k05_x) = assist::<0x04>(k03, k04_l);
    _mm_storeu_si128(round_keys[4].as_mut_ptr().cast(), shuffle(k04_l, k04_r, 0));
    _mm_storeu_si128(round_keys[5].as_mut_ptr().cast(), shuffle(k04_r, k05_x, 1));

    let (k06, k07_l) = assist::<0x08>(k04_r, k05_x);
    _mm_storeu_si128(round_keys[6].as_mut_ptr().cast(), k06);

    let (k07_r, k08_x) = assist::<0x10>(k06, k07_l);
    _mm_storeu_si128(round_keys[7].as_mut_ptr().cast(), shuffle(k07_l, k07_r, 0));
    _mm_storeu_si128(round_keys[8].as_mut_ptr().cast(), shuffle(k07_r, k08_x, 1));

    let (k09, k10_l) = assist::<0x20>(k07_r, k08_x);
    _mm_storeu_si128(round_keys[9].as_mut_ptr().cast(), k09);

    let (k10_r, k11_x) = assist::<0x40>(k09, k10_l);
    _mm_storeu_si128(round_keys[10].as_mut_ptr().cast(), shuffle(k10_l, k10_r, 0));
    _mm_storeu_si128(round_keys[11].as_mut_ptr().cast(), shuffle(k10_r, k11_x, 1));

    let (k12, _) = assist::<0x80>(k10_r, k11_x);
    _mm_storeu_si128(round_keys[12].as_mut_ptr().cast(), k12);
}
unsafe fn key_expand_256(key: &[u8; 32], round_keys: &mut [[u8; 16]; 15]) {
    unsafe fn assist_1(mut t1: __m128i, mut t2: __m128i, rk: &mut [u8; 16]) -> __m128i {
        let mut t4;

        t2 = _mm_shuffle_epi32(t2, 0xff);
        t4 = _mm_slli_si128(t1, 0x04);
        t1 = _mm_xor_si128(t1, t4);
        t4 = _mm_slli_si128(t4, 0x04);
        t1 = _mm_xor_si128(t1, t4);
        t4 = _mm_slli_si128(t4, 0x04);
        t1 = _mm_xor_si128(t1, t4);
        t1 = _mm_xor_si128(t1, t2);

        _mm_storeu_si128(rk.as_mut_ptr().cast(), t1);
        t1
    }
    unsafe fn assist_2(t1: __m128i, mut t3: __m128i, rk: &mut [u8; 16]) -> __m128i {
        let mut t4 = _mm_aeskeygenassist_si128(t1, 0x00);
        let t2 = _mm_shuffle_epi32(t4, 0xaa);

        t4 = _mm_slli_si128(t3, 0x04);
        t3 = _mm_xor_si128(t3, t4);
        t4 = _mm_slli_si128(t4, 0x04);
        t3 = _mm_xor_si128(t3, t4);
        t4 = _mm_slli_si128(t4, 0x04);
        t3 = _mm_xor_si128(t3, t4);
        t3 = _mm_xor_si128(t3, t2);

        _mm_storeu_si128(rk.as_mut_ptr().cast(), t3);
        t3
    }

    let mut t2;

    let mut t1 = _mm_loadu_si128(key.as_ptr().cast());
    let mut t3 = _mm_loadu_si128(key.as_ptr().add(16).cast());
    _mm_storeu_si128(round_keys[0].as_mut_ptr().cast(), t1);
    _mm_storeu_si128(round_keys[1].as_mut_ptr().cast(), t3);

    t2 = _mm_aeskeygenassist_si128(t3, 0x01);
    t1 = assist_1(t1, t2, &mut round_keys[2]);
    t3 = assist_2(t1, t3, &mut round_keys[3]);

    t2 = _mm_aeskeygenassist_si128(t3, 0x02);
    t1 = assist_1(t1, t2, &mut round_keys[4]);
    t3 = assist_2(t1, t3, &mut round_keys[5]);

    t2 = _mm_aeskeygenassist_si128(t3, 0x04);
    t1 = assist_1(t1, t2, &mut round_keys[6]);
    t3 = assist_2(t1, t3, &mut round_keys[7]);

    t2 = _mm_aeskeygenassist_si128(t3, 0x08);
    t1 = assist_1(t1, t2, &mut round_keys[8]);
    t3 = assist_2(t1, t3, &mut round_keys[9]);

    t2 = _mm_aeskeygenassist_si128(t3, 0x10);
    t1 = assist_1(t1, t2, &mut round_keys[10]);
    t3 = assist_2(t1, t3, &mut round_keys[11]);

    t2 = _mm_aeskeygenassist_si128(t3, 0x20);
    t1 = assist_1(t1, t2, &mut round_keys[12]);
    t3 = assist_2(t1, t3, &mut round_keys[13]);

    t2 = _mm_aeskeygenassist_si128(t3, 0x40);
    _ = assist_1(t1, t2, &mut round_keys[14]);
}

unsafe fn encrypt<const ROUNDS: usize>(mut block: InOut<[u8; 16]>, keys: &[[u8; 16]; ROUNDS]) {
    let mut state = _mm_loadu_si128(block.get_in().as_ptr().cast());
    let keys: &[__m128i; ROUNDS] = core::mem::transmute(keys);

    state = _mm_xor_si128(state, keys[0]);

    for key in keys[1..ROUNDS - 1].iter().cloned() {
        state = _mm_aesenc_si128(state, key);
    }

    state = _mm_aesenclast_si128(state, keys[ROUNDS - 1]);

    _mm_storeu_si128(block.get_out().as_mut_ptr().cast(), state);
}

unsafe fn decrypt<const ROUNDS: usize>(mut block: InOut<[u8; 16]>, keys: &[[u8; 16]; ROUNDS]) {
    let mut state = _mm_loadu_si128(block.get_in().as_ptr().cast());
    let keys: &[__m128i; ROUNDS] = core::mem::transmute(keys);

    state = _mm_xor_si128(state, keys[ROUNDS - 1]);

    for key in keys[1..ROUNDS - 1].iter().rev().cloned() {
        state = _mm_aesdec_si128(state, _mm_aesimc_si128(key));
    }

    state = _mm_aesdeclast_si128(state, keys[0]);

    _mm_storeu_si128(block.get_out().as_mut_ptr().cast(), state);
}
