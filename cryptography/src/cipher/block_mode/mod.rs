//! Block cipher modes of operation

use crate::cipher::block::BlockCipher;
use crate::utils::traits::{BlockUser, KeyUser};
use crate::utils::types::InOut;

/// Types that can be created from preferred key and initial vector types
pub trait KeyIvUser {
    /// Size in bytes of preferred key
    #[type_const]
    const KEY_SIZE: usize;
    /// Size in bytes of preferred initial vector
    #[type_const]
    const IV_SIZE: usize;

    /// Create a new instance with preferred key and initial vector type
    fn new_from_key_and_iv(key: &[u8; Self::KEY_SIZE], iv: &[u8; Self::IV_SIZE]) -> Self;

    /// Try to create a new instance with byte arrays as key and initial vector
    fn new_from_slices(key: &[u8], iv: &[u8]) -> Option<Self>
    where
        Self: Sized,
    {
        let key = key.try_into().ok()?;
        let iv = iv.try_into().ok()?;
        Some(Self::new_from_key_and_iv(key, iv))
    }
}

/// ECB
mod ecb;
pub use ecb::*;

/// CBC
mod cbc;
pub use cbc::*;

/// OFB
mod ofb;
pub use ofb::*;
