use crate::utils::traits::BlockUser;
use core::marker::PhantomData;

/// Marker for [`BlockBuffer`] to consume data as soon as they form a block
/// An instance of [`BlockBuffer`] can be empty during processing
#[derive(Debug, Default)]
pub struct Greedy;
/// Marker for [`BlockBuffer`] to always retain some data in its buffer
/// An instance of [`BlockBuffer`] can only be empty when first initialized
#[derive(Debug, Default)]
pub struct Reserved;

/// A buffer that can be used to store and process stream of data in blocks
#[derive(Debug, Clone, Copy)]
pub struct BlockBuffer<const BLOCK_SIZE: usize, T = Greedy> {
    /// Buffer storing the data
    pub(crate) buf: [u8; BLOCK_SIZE],
    /// Actual size of relevant data storing in `buf`
    pub(crate) pos: usize,

    /// Bind with T
    pd: PhantomData<T>,
}
impl<const BLOCK_SIZE: usize, T> BlockUser for BlockBuffer<BLOCK_SIZE, T> {
    #[type_const]
    const BLOCK_SIZE: usize = BLOCK_SIZE;
}
impl<const BLOCK_SIZE: usize, T> Default for BlockBuffer<BLOCK_SIZE, T> {
    fn default() -> Self {
        let buf = [0; BLOCK_SIZE];
        let pos = 0;
        let pd = Default::default();

        Self { buf, pos, pd }
    }
}
impl<const BLOCK_SIZE: usize, T> BlockBuffer<BLOCK_SIZE, T> {
    /// Reset the block buffer, storing nothing
    pub fn reset(&mut self) {
        self.buf.fill(0x00);
        self.pos = 0;
    }
}

impl<const BLOCK_SIZE: usize> BlockBuffer<BLOCK_SIZE, Greedy> {
    /// Parse [`data`] by calling [`processor`] on the portion that fit into multiple blocks
    /// and store the remainder in this buffer.
    /// Any data that is currently in the buffer will be concatenated to the start of `data`
    pub fn process(&mut self, data: &[u8], mut processor: impl FnMut(&[[u8; BLOCK_SIZE]])) {
        let rem = (BLOCK_SIZE - self.pos) % BLOCK_SIZE;
        let head_len = data.len().min(rem);
        let (head, data) = data.split_at(head_len);

        self.buf[self.pos..][..head_len].copy_from_slice(head);
        self.pos += head_len;

        if self.pos == BLOCK_SIZE {
            processor(core::array::from_ref(&self.buf));
            self.reset();
        }
        if data.is_empty() {
            return;
        }

        let (blocks, tail) = data.as_chunks();
        if !blocks.is_empty() {
            processor(blocks);
        }

        self.buf[..tail.len()].copy_from_slice(tail);
        self.pos = tail.len();

        debug_assert!(self.pos < BLOCK_SIZE);
    }
}

impl<const BLOCK_SIZE: usize> BlockBuffer<BLOCK_SIZE, Reserved> {
    /// Parse [`data`] by calling [`processor`] on the portion that fit into multiple blocks
    /// and store the remainder in this buffer.
    /// Any data that is currently in the buffer will be concatenate to the start of `data`
    pub fn process(&mut self, data: &[u8], mut processor: impl FnMut(&[[u8; BLOCK_SIZE]])) {
        let rem = (BLOCK_SIZE - self.pos) % BLOCK_SIZE;
        let head_len = data.len().min(rem);
        let (head, data) = data.split_at(head_len);

        self.buf[self.pos..][..head_len].copy_from_slice(head);
        self.pos += head_len;

        if data.is_empty() {
            return;
        }
        if self.pos == BLOCK_SIZE {
            processor(core::array::from_ref(&self.buf));
            self.reset();
        }

        let (mut blocks, mut tail) = data.as_chunks();
        if tail.is_empty() {
            (tail, blocks) = blocks.split_last().unwrap_or_else(|| unreachable!());
        }
        if !blocks.is_empty() {
            processor(blocks);
        }

        self.buf[..tail.len()].copy_from_slice(tail);
        self.pos = tail.len();

        debug_assert!(self.pos != 0);
        debug_assert!(self.pos <= BLOCK_SIZE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// States of data presented in a 3-byte buffer, index-able with expected position
    #[rustfmt::skip]
    const BUFFER_STATES: [[u8; 3]; 4] = [ [0x00, 0x00, 0x00], [0xff, 0x00, 0x00], [0xff, 0xff, 0x00], [0xff, 0xff, 0xff] ];

    impl<T> BlockBuffer<3, T> {
        #[rustfmt::skip]
        /// Quickly create a block buffer that already contains an amount of data
        fn start_at(pos: usize) -> Self {
            Self { buf: BUFFER_STATES[pos], pos, pd: Default::default() }
        }
    }

    /// Provide assertions for a block-processing closure
    struct Processor<const N: usize> {
        /// How many time has the processor been called
        count: usize,
        /// Expected length of the slice of blocks at certain call
        expected: [usize; N],
    }
    impl<const N: usize> Processor<N> {
        /// Assert properties of a slice of 3-bytes blocks
        fn assert(&mut self, blocks: &[[u8; 3]]) {
            assert_eq!(self.expected[self.count], blocks.len());
            blocks.iter().for_each(|block| assert_eq!(block, &[0xff; 3]));
            self.count += 1;
        }
    }
    impl<const N: usize> Drop for Processor<N> {
        fn drop(&mut self) {
            assert_eq!(self.count, N);
        }
    }

    /// Create a closure compatible with [`BlockBuffer::process`] with assertions
    fn get_processor<const N: usize>(expected: [usize; N]) -> impl FnMut(&[[u8; 3]]) {
        let mut processor = Processor { count: 0, expected };
        move |blocks| processor.assert(blocks)
    }

    /* -------------------------------------------------- */

    #[test]
    fn greedy_buffer_empty_add_non_full_block() {
        let mut buffer = BlockBuffer::<_, Greedy>::start_at(0);
        buffer.process(&[0xff; 2], |_| unreachable!());
        assert_eq!(buffer.buf, [0xff, 0xff, 0x00]);
        assert_eq!(buffer.pos, 2);
    }
    #[test]
    fn greedy_buffer_empty_add_full_blocks() {
        let mut buffer = BlockBuffer::<_, Greedy>::start_at(0);
        buffer.process(&[0xff; 9], get_processor([3]));
        assert_eq!(buffer.buf, [0x00, 0x00, 0x00]);
        assert_eq!(buffer.pos, 0);
    }
    #[test]
    fn greedy_buffer_empty_add_full_blocks_and_one_non_full_block() {
        let mut buffer = BlockBuffer::<_, Greedy>::start_at(0);
        buffer.process(&[0xff; 7], get_processor([2]));
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }

    #[test]
    fn greedy_buffer_non_empty_add_into_non_full_block() {
        let mut buffer = BlockBuffer::<_, Greedy>::start_at(1);
        buffer.process(&[0xff; 1], |_| unreachable!());
        assert_eq!(buffer.buf, [0xff, 0xff, 0x00]);
        assert_eq!(buffer.pos, 2);
    }
    #[test]
    fn greedy_buffer_non_empty_add_into_full_blocks() {
        let mut buffer = BlockBuffer::<_, Greedy>::start_at(1);
        buffer.process(&[0xff; 8], get_processor([1, 2]));
        assert_eq!(buffer.buf, [0x00, 0x00, 0x00]);
        assert_eq!(buffer.pos, 0);
    }
    #[test]
    fn greedy_buffer_non_empty_add_into_full_blocks_and_one_non_full_block() {
        let mut buffer = BlockBuffer::<_, Greedy>::start_at(1);
        buffer.process(&[0xff; 9], get_processor([1, 2]));
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }

    /* -------------------------------------------------- */

    #[test]
    fn reserved_buffer_no_data_add_non_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(0);
        buffer.process(&[0xff; 1], |_| unreachable!());
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }
    #[test]
    fn reserved_buffer_no_data_add_one_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(0);
        buffer.process(&[0xff; 3], |_| unreachable!());
        assert_eq!(buffer.buf, [0xff, 0xff, 0xff]);
        assert_eq!(buffer.pos, 3);
    }
    #[test]
    fn reserved_buffer_no_data_add_multiple_full_blocks() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(0);
        buffer.process(&[0xff; 9], get_processor([2]));
        assert_eq!(buffer.buf, [0xff, 0xff, 0xff]);
        assert_eq!(buffer.pos, 3);
    }
    #[test]
    fn reserved_buffer_no_data_add_full_blocks_and_one_non_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(0);
        buffer.process(&[0xff; 7], get_processor([2]));
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }

    #[test]
    fn reserved_buffer_contain_full_block_add_non_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(3);
        buffer.process(&[0xff; 1], get_processor([1]));
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }
    #[test]
    fn reserved_buffer_contain_full_block_add_full_blocks() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(3);
        buffer.process(&[0xff; 9], get_processor([1, 2]));
        assert_eq!(buffer.buf, [0xff, 0xff, 0xff]);
        assert_eq!(buffer.pos, 3);
    }
    #[test]
    fn reserved_buffer_contain_full_block_add_full_blocks_and_one_non_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(3);
        buffer.process(&[0xff; 7], get_processor([1, 2]));
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }

    #[test]
    fn reserved_buffer_contain_non_full_block_add_into_non_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(1);
        buffer.process(&[0xff; 1], |_| unreachable!());
        assert_eq!(buffer.buf, [0xff, 0xff, 0x00]);
        assert_eq!(buffer.pos, 2);
    }
    #[test]
    fn reserved_buffer_contain_non_full_block_add_into_one_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(1);
        buffer.process(&[0xff; 2], |_| unreachable!());
        assert_eq!(buffer.buf, [0xff, 0xff, 0xff]);
        assert_eq!(buffer.pos, 3);
    }
    #[test]
    fn reserved_buffer_contain_non_full_block_add_into_multiple_full_blocks() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(1);
        buffer.process(&[0xff; 8], get_processor([1, 1]));
        assert_eq!(buffer.buf, [0xff, 0xff, 0xff]);
        assert_eq!(buffer.pos, 3);
    }
    #[test]
    fn reserved_buffer_contain_non_full_block_add_into_full_blocks_and_one_non_full_block() {
        let mut buffer = BlockBuffer::<_, Reserved>::start_at(1);
        buffer.process(&[0xff; 6], get_processor([1, 1]));
        assert_eq!(buffer.buf, [0xff, 0x00, 0x00]);
        assert_eq!(buffer.pos, 1);
    }
}
