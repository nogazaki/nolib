use super::*;

#[test]
fn max_block_size() {
    assert_eq!(BuddyAllocator::<1>::MAX_BLOCK_SIZE, size_of::<BlockHeader>());
    assert_eq!(BuddyAllocator::<2>::MAX_BLOCK_SIZE, size_of::<BlockHeader>() * 2);
    assert_eq!(BuddyAllocator::<3>::MAX_BLOCK_SIZE, size_of::<BlockHeader>() * 4);
    assert_eq!(BuddyAllocator::<4>::MAX_BLOCK_SIZE, size_of::<BlockHeader>() * 8);
    assert_eq!(BuddyAllocator::<5>::MAX_BLOCK_SIZE, size_of::<BlockHeader>() * 16);
}

/// Ensure that a byte array is align to this size, which enables it to be added to the heap as a full block
#[repr(align(256))]
#[derive(Debug, Clone, Copy)]
struct Aligned([u8; 256]);
impl Default for Aligned {
    fn default() -> Self {
        Self([0; 256])
    }
}

#[test]
fn add_memory() {
    // Create a new, empty allocator
    let mut allocator = BuddyAllocator::<5>::empty();
    allocator.free_lists.iter().for_each(|list| assert!(list.is_tail()));

    let mut memory_pool = Aligned::default();
    let (first_half, second_half) = memory_pool.0.split_at_mut(MIN_BLOCK_SIZE * 2);
    let (first_quarter, second_quarter) = first_half.split_at_mut(MIN_BLOCK_SIZE);

    allocator.add_memory(first_quarter);
    assert!(!allocator.free_lists[0].is_tail()); // One block added
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());

    allocator.add_memory(second_quarter);
    assert!(allocator.free_lists[0].is_tail());
    assert!(!allocator.free_lists[1].is_tail()); // Merged with the previous block
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());

    allocator.add_memory(second_half);
    assert!(allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(!allocator.free_lists[4].is_tail()); // Merged with the previous block
}

#[test]
fn allocate_smallest_block() {
    // Create a new, empty allocator
    let mut allocator = BuddyAllocator::<5>::empty();
    allocator.free_lists.iter().for_each(|list| assert!(list.is_tail()));

    let mut memory_pool = Aligned::default();
    allocator.add_memory(&mut memory_pool.0);
    assert!(allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(!allocator.free_lists[4].is_tail());

    let memory = allocator.get_memory(1).unwrap();
    assert_eq!(memory.len(), size_of::<BlockHeader>());
    assert!(!allocator.free_lists[0].is_tail());
    assert!(!allocator.free_lists[1].is_tail());
    assert!(!allocator.free_lists[2].is_tail());
    assert!(!allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());
    memory.fill(0x55);
    allocator.add_memory(memory);
    assert!(allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(!allocator.free_lists[4].is_tail());
}

#[test]
fn allocate_all_memory() {
    // Create a new, empty allocator
    let mut allocator = BuddyAllocator::<5>::empty();
    allocator.free_lists.iter().for_each(|list| assert!(list.is_tail()));

    let mut memory_pool = Aligned::default();
    allocator.add_memory(&mut memory_pool.0);
    assert!(allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(!allocator.free_lists[4].is_tail());

    let mut memories: [&mut [u8]; size_of::<Aligned>() / size_of::<BlockHeader>()] = core::array::from_fn(|_| {
        let mem = allocator.get_memory(1).unwrap();
        mem.fill(0x55);
        mem
    });
    assert!(allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());
    memories.iter_mut().for_each(|mem| allocator.add_memory(mem));
    assert!(allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(allocator.free_lists[3].is_tail());
    assert!(!allocator.free_lists[4].is_tail());

    memory_pool.0.fill(0x00);
}

#[test]
fn allocate_order() {
    // Create a new, empty allocator
    let mut allocator = BuddyAllocator::<5>::empty();
    allocator.free_lists.iter().for_each(|list| assert!(list.is_tail()));

    let mut memory_pool = Aligned::default();
    allocator.add_memory(&mut memory_pool.0);

    assert!(allocator.get_memory(16).is_some());
    assert!(!allocator.free_lists[0].is_tail());
    assert!(!allocator.free_lists[1].is_tail());
    assert!(!allocator.free_lists[2].is_tail());
    assert!(!allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());

    assert!(allocator.get_memory(32).is_some());
    assert!(!allocator.free_lists[0].is_tail());
    assert!(allocator.free_lists[1].is_tail());
    assert!(!allocator.free_lists[2].is_tail());
    assert!(!allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());

    assert!(allocator.get_memory(32).is_some());
    assert!(!allocator.free_lists[0].is_tail());
    assert!(!allocator.free_lists[1].is_tail());
    assert!(allocator.free_lists[2].is_tail());
    assert!(!allocator.free_lists[3].is_tail());
    assert!(allocator.free_lists[4].is_tail());
}

#[test]
fn global_allocator() {
    // Create a new, empty allocator
    let allocator = LockedBuddyAllocator::<5>::new();

    let mut memory_pool = Aligned::default();
    unsafe { allocator.dealloc(memory_pool.0.as_mut_ptr(), Layout::for_value(&memory_pool)) };

    let mem = unsafe { allocator.alloc(Layout::new::<[u8; 100]>()) };
    assert!(!mem.is_null());
}
