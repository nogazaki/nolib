//! Block cipher

use crate::utils::traits::BlockUser;
use crate::utils::types::{InOut, InOutSlice};

/// Block cipher, encryption
pub trait BlockCipher: BlockUser {
    /// Encrypt one block
    fn encrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>);
    /// Decrypt one block
    fn decrypt_block(&mut self, block: InOut<[u8; Self::BLOCK_SIZE]>);

    /// Encrypt multiple blocks
    fn encrypt_blocks(&mut self, blocks: InOutSlice<[u8; Self::BLOCK_SIZE]>) {
        blocks.for_each(|block| self.encrypt_block(block));
    }
    /// Decrypt multiple blocks
    fn decrypt_blocks(&mut self, blocks: InOutSlice<[u8; Self::BLOCK_SIZE]>) {
        blocks.for_each(|block| self.decrypt_block(block));
    }
}

pub mod aes;
