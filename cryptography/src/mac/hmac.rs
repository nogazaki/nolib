//! Keyed-Hash Message Authentication Code ([HMAC])
//!
//! [HMAC]: https://en.wikipedia.org/wiki/HMAC

use super::*;
use crate::hash::*;
use crate::utils::traits::{BlockUser, KeyUser};

/// Keyed-Hash Message Authentication Code
/// # Example
///
/// ```
/// use cryptography::hash::*;
/// use cryptography::mac::*;
/// use cryptography::utils::traits::{BlockUser, KeyUser};
///
/// let key = b"key";
/// let message = b"The quick brown fox jumps over the lazy dog";
/// let expected = [ 0xf7, 0xbc, 0x83, 0xf4, 0x30, 0x53, 0x84, 0x24, 0xb1, 0x32, 0x98, 0xe6, 0xaa, 0x6f, 0xb1, 0x43,
///                  0xef, 0x4d, 0x59, 0xa1, 0x49, 0x46, 0x17, 0x59, 0x97, 0x47, 0x9d, 0xbc, 0x2d, 0x1a, 0x3c, 0xd8, ];
/// let generator = Hmac::<Sha256>::new_from_key_bytes(key).expect("any key length works for HMAC");
/// let mac = generator.chain_update(message).generate();
///
/// assert_eq!(expected, mac);
/// ```
#[derive(Debug)]
pub struct Hmac<Hasher: DigestUser + BlockUser> {
    /// Hash engine
    hasher: Hasher,
    /// Calculated inner padded key
    i_key: [u8; Hasher::BLOCK_SIZE],
    /// Calculated outer padded key
    o_key: [u8; Hasher::BLOCK_SIZE],
}
impl<Hasher: DigestUser + BlockUser> BlockUser for Hmac<Hasher> {
    #[type_const]
    const BLOCK_SIZE: usize = { Hasher::BLOCK_SIZE };
}
impl<Hasher: DigestUser + BlockUser> KeyUser for Hmac<Hasher> {
    #[type_const]
    const KEY_SIZE: usize = { Hasher::BLOCK_SIZE };
    fn new_from_key(key: &[u8; Self::KEY_SIZE]) -> Self {
        let i_key = core::array::from_fn(|i| key[i] ^ 0x36);
        let o_key = core::array::from_fn(|i| key[i] ^ 0x5c);
        let hasher = Hasher::new().chain_update(&i_key);

        Self { hasher, i_key, o_key }
    }
    fn new_from_key_bytes(key: &[u8]) -> Option<Self> {
        let mut block_sized_key = [0; Hasher::BLOCK_SIZE];
        if key.len() > Hasher::BLOCK_SIZE {
            let digest = Hasher::new().chain_update(key).digest();
            block_sized_key[..digest.len()].copy_from_slice(&digest);
        } else {
            block_sized_key[..key.len()].copy_from_slice(key);
        }

        let res = Self::new_from_key(&block_sized_key);
        Some(res)
    }
}
impl<Hasher: DigestUser + BlockUser + Sized> MacUser for Hmac<Hasher> {
    #[type_const]
    const MAC_SIZE: usize = { Hasher::DIGEST_SIZE };
    fn reset(&mut self) {
        self.hasher = Hasher::new().chain_update(&self.i_key);
    }
    fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }
    fn generate(self) -> [u8; Self::MAC_SIZE] {
        let Self { hasher, o_key, .. } = self;
        let digest = hasher.digest();
        Hasher::new().chain_update(&o_key).chain_update(&digest).digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha1() {
        #[rustfmt::skip]
        let key  = b"key";
        #[rustfmt::skip]
        let data = b"The quick brown fox jumps over the lazy dog";
        #[rustfmt::skip]
        let mac  = [ 0xde, 0x7c, 0x9b, 0x85, 0xb8, 0xb7, 0x8a, 0xa6, 0xbc, 0x8a,
                     0x7a, 0x36, 0xf7, 0x0a, 0x90, 0x70, 0x1c, 0x9d, 0xb4, 0xd9 ];

        let verifier = Hmac::<Sha1>::new_from_key_bytes(key).unwrap();
        let result = verifier.chain_update(data).verify(&mac);

        assert!(result);
    }

    #[test]
    fn hmac_sha256() {
        #[rustfmt::skip]
        let key  = b"key";
        #[rustfmt::skip]
        let data = b"The quick brown fox jumps over the lazy dog";
        #[rustfmt::skip]
        let mac  = [ 0xf7, 0xbc, 0x83, 0xf4, 0x30, 0x53, 0x84, 0x24, 0xb1, 0x32, 0x98, 0xe6, 0xaa, 0x6f, 0xb1, 0x43,
                     0xef, 0x4d, 0x59, 0xa1, 0x49, 0x46, 0x17, 0x59, 0x97, 0x47, 0x9d, 0xbc, 0x2d, 0x1a, 0x3c, 0xd8 ];

        let verifier = Hmac::<Sha256>::new_from_key_bytes(key).unwrap();
        let result = verifier.chain_update(data).verify(&mac);

        assert!(result);
    }

    #[test]
    fn hmac_sha512() {
        #[rustfmt::skip]
        let key  = b"key";
        #[rustfmt::skip]
        let data = b"The quick brown fox jumps over the lazy dog";
        #[rustfmt::skip]
        let mac  = [ 0xb4, 0x2a, 0xf0, 0x90, 0x57, 0xba, 0xc1, 0xe2, 0xd4, 0x17, 0x08, 0xe4, 0x8a, 0x90, 0x2e, 0x09,
                     0xb5, 0xff, 0x7f, 0x12, 0xab, 0x42, 0x8a, 0x4f, 0xe8, 0x66, 0x53, 0xc7, 0x3d, 0xd2, 0x48, 0xfb,
                     0x82, 0xf9, 0x48, 0xa5, 0x49, 0xf7, 0xb7, 0x91, 0xa5, 0xb4, 0x19, 0x15, 0xee, 0x4d, 0x1e, 0xc3,
                     0x93, 0x53, 0x57, 0xe4, 0xe2, 0x31, 0x72, 0x50, 0xd0, 0x37, 0x2a, 0xfa, 0x2e, 0xbe, 0xeb, 0x3a ];

        let verifier = Hmac::<Sha512>::new_from_key_bytes(key).unwrap();
        let result = verifier.chain_update(data).verify(&mac);

        assert!(result);
    }
}
