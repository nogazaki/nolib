//! A naive implementation of the buddy memory allocator

#![no_std]

use core::alloc::Layout;
use core::marker::PhantomData;
use core::ptr::null_mut;
use core::slice::from_raw_parts_mut;
use spin::mutex::Mutex;

mod header;
use header::BlockHeader;

#[cfg(test)]
mod tests;

/* -------------------------------------------------------------------------------- */

/// Minimal block size allocatable
const MIN_BLOCK_SIZE: usize = size_of::<BlockHeader>();

/// Convert a block size to index
#[rustfmt::skip]
macro_rules! to_index { ($size:expr) => { ($size / MIN_BLOCK_SIZE).trailing_zeros() as usize }; }

/* -------------------------------------------------------------------------------- */

/// The buddy allocator
///
/// # Usage
///
/// Create a heap and add a memory region to it:
/// ```
/// use buddy_allocator::*;
///
/// let mut allocator = BuddyAllocator::<5>::empty();
/// let mut pool = [0_u8; 256];
/// allocator.add_memory(&mut pool);
///
/// let memory = allocator.get_memory(1);
/// assert!(memory.is_some());
/// ```
#[derive(Debug)]
pub struct BuddyAllocator<'a, const ORDERS: usize> {
    /// List of pointers to the first free block at each level
    free_lists: [BlockHeader; ORDERS],

    /// Phantom data, keeping memory pools added to this allocator valid
    _pd: PhantomData<&'a [u8]>,
}

impl<const ORDERS: usize> Default for BuddyAllocator<'_, ORDERS> {
    fn default() -> Self {
        Self::empty()
    }
}
impl<'a, const ORDERS: usize> BuddyAllocator<'a, ORDERS> {
    /// Maximum block size allocatable
    pub const MAX_BLOCK_SIZE: usize = MIN_BLOCK_SIZE << (ORDERS - 1);

    /// Create an allocator with no memory yet
    pub const fn empty() -> Self {
        BuddyAllocator {
            free_lists: [const { BlockHeader::new() }; ORDERS],
            _pd: PhantomData,
        }
    }

    /// Split a block of `index` in the free list to 2 smaller blocks of `index - 1`, if possible
    #[inline]
    fn split(&mut self, index: usize) {
        let Some(block) = self.free_lists.get_mut(index).and_then(BlockHeader::pop_next) else {
            return;
        };

        let smaller_block_size = MIN_BLOCK_SIZE << (index - 1);

        // SAFETY: pointer is within the larger block, alignment is guaranteed
        let buddy = unsafe { block.byte_add(smaller_block_size) };
        unsafe { self.free_lists[index - 1].push(buddy) };
        unsafe { self.free_lists[index - 1].push(block) };
    }

    /// Add `block` into the free list at `index`
    #[inline]
    fn add_one_block(&mut self, mut block: *mut BlockHeader, mut index: usize) {
        // This new block can't be combined with blocks smaller than itself
        // Largest blocks can't be combined anymore
        let range = index..self.free_lists.len() - 1;

        for list in self.free_lists.get_mut(range).unwrap_or_default() {
            let buddy_address = ((block as usize) ^ (MIN_BLOCK_SIZE << index)) as *mut BlockHeader;
            let Some(buddy_node) = list
                .iter_mut()
                .find_map(|node| (node == buddy_address).then_some(unsafe { (*node).pop() }))
            // .find(|&node| node == buddy_address)
            // .map(|node| unsafe { (*node).pop() })
            else {
                // If it can't be combined at this index, then there would be no block at the next index to be combined
                break;
            };

            block = block.min(buddy_node);
            index += 1;
        }

        unsafe { self.free_lists.get_mut(index).map(|list| list.push(block)) };
    }

    /// Add a memory pool to the heap of this allocator
    pub fn add_memory(&mut self, pool: &'a mut [u8]) {
        // Ensure alignment
        let offset = pool.as_ptr().align_offset(size_of::<BlockHeader>());

        let mut start = pool.as_mut_ptr().wrapping_add(offset);
        let end = pool.as_mut_ptr().wrapping_add(pool.len());

        while start.wrapping_add(MIN_BLOCK_SIZE) <= end {
            let remaining = unsafe { end.offset_from(start) } as usize;
            // Block size must be
            // - a power of 2
            // - no larger than the maximum block size allocatable
            // - no larger than the maximum alignment of current address
            // - no larger than the remaining memory
            let block_size = Self::MAX_BLOCK_SIZE
                .min(1 << (start as usize).trailing_zeros())
                .min((remaining + 1).next_power_of_two() >> 1);

            self.add_one_block(start as *mut BlockHeader, to_index!(block_size));
            start = start.wrapping_add(block_size);
        }
    }

    /// Allocate a piece of memory from the pool, guarantee to be at least `size`
    #[must_use]
    pub fn get_memory(&mut self, mut size: usize) -> Option<&'a mut [u8]> {
        // The allocator can't allocate any memory block smaller than `MIN_BLOCK_SIZE`
        // Characteristic of a buddy allocator also requires it to be a power of 2
        size = size.next_power_of_two().max(MIN_BLOCK_SIZE);

        let index = to_index!(size);
        let first_free_offset = self.free_lists.iter().skip(index).position(|list| !list.is_tail())?;
        (0..first_free_offset).rev().for_each(|i| self.split(index + i + 1));

        self.free_lists
            .get_mut(index)
            .and_then(|list| list.pop_next())
            .map(|ptr| unsafe { from_raw_parts_mut(ptr as *mut u8, size) })
    }
}

/* -------------------------------------------------------------------------------- */

extern crate alloc;
use alloc::alloc::GlobalAlloc;

/// The buddy allocator, lock-able variant
/// This is intended to be used for `#[global_allocator]`
#[derive(Debug)]
pub struct LockedBuddyAllocator<'a, const ORDERS: usize>(Mutex<BuddyAllocator<'a, ORDERS>>);
impl<const ORDERS: usize> Default for LockedBuddyAllocator<'_, ORDERS> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const ORDERS: usize> LockedBuddyAllocator<'_, ORDERS> {
    /// Create an allocator with no memory yet
    pub const fn new() -> Self {
        Self(Mutex::new(BuddyAllocator::empty()))
    }
}

impl<const ORDERS: usize> LockedBuddyAllocator<'static, ORDERS> {
    /// Add memory to this allocator
    ///
    /// # Safety
    /// `address` and `size` must be of a memory region that is not used by any other part of the program
    pub unsafe fn add_memory(&self, address: *mut u8, size: usize) {
        let pool = from_raw_parts_mut(address, size);
        self.0.lock().add_memory(pool);
    }
}
unsafe impl<const ORDERS: usize> Sync for LockedBuddyAllocator<'static, ORDERS> {}
unsafe impl<const ORDERS: usize> Send for LockedBuddyAllocator<'static, ORDERS> {}
unsafe impl<const ORDERS: usize> GlobalAlloc for LockedBuddyAllocator<'static, ORDERS> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(layout.align());
        self.0
            .try_lock()
            .and_then(|mut inner| inner.get_memory(size))
            .map(|reference| reference.as_mut_ptr())
            .unwrap_or(null_mut())
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let size = layout.size().max(layout.align()).next_power_of_two();
        let reference = from_raw_parts_mut(ptr, size);
        self.0.lock().add_memory(reference);
    }
}
