//! Collection of [message authentication code] algorithms
//!
//! [message authentication code]: https://en.wikipedia.org/wiki/Message_authentication_code

/// Types that calculate fixed-sized MAC
pub trait MacUser {
    /// Size in bytes of returned MAC type
    #[type_const]
    const MAC_SIZE: usize;

    /// Reset this instance
    fn reset(&mut self);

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

    /// Finalize and return MAC
    fn generate(self) -> [u8; Self::MAC_SIZE];
    /// Finalize and verify MAC
    fn verify(self, expected: &[u8; Self::MAC_SIZE]) -> bool
    where
        Self: Sized,
    {
        *expected == self.generate()
    }
}

/* -------------------------------------------------- */

mod hmac;
pub use hmac::*;

mod cmac;
pub use cmac::*;
