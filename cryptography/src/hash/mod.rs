//! Collection of [cryptographic hash functions]
//!
//! [cryptographic hash functions]: https://en.wikipedia.org/wiki/Cryptographic_hash_function

use crate::utils::traits::BlockUser;

/// Types that calculate fixed-sized digests
pub trait DigestUser: BlockUser {
    /// Size in bytes of returned digest
    #[type_const]
    const DIGEST_SIZE: usize;

    /// Create a new instance
    fn new() -> Self;

    /// Update this instance in-place
    fn update(&mut self, data: &[u8]);
    /// Update this instance in a chaining manner
    fn chain_update(mut self, data: &[u8]) -> Self
    where
        Self: Sized,
    {
        self.update(data);
        self
    }

    /// Finalize and return digest, consume this instance
    fn digest(self) -> [u8; Self::DIGEST_SIZE];
}

/* -------------------------------------------------- */

mod sha1;
pub use sha1::*;

mod sha2;
pub use sha2::*;
