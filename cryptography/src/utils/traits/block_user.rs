/// Types that operate on blocks of bytes
pub trait BlockUser {
    #[type_const]
    /// Size in bytes of preferred block type
    const BLOCK_SIZE: usize;
}
