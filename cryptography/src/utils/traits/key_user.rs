/// Types that can be created from a preferred key type
pub trait KeyUser {
    #[type_const]
    /// Size in bytes of preferred key type
    const KEY_SIZE: usize;

    /// Create a new instance with a preferred key type
    fn new_from_key(key: &[u8; Self::KEY_SIZE]) -> Self;

    /// Try to create a new instance with a byte array as key
    fn new_from_key_bytes(key: &[u8]) -> Option<Self>
    where
        Self: Sized,
    {
        let key = key.try_into().ok()?;
        let res = Self::new_from_key(key);
        Some(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /* -------------------------------------------------- */

    struct NonZeroLengthKeyUser;
    impl KeyUser for NonZeroLengthKeyUser {
        #[type_const]
        const KEY_SIZE: usize = 16;
        fn new_from_key(_: &[u8; Self::KEY_SIZE]) -> Self {
            Self
        }
    }

    struct ZeroLengthKeyUser;
    impl KeyUser for ZeroLengthKeyUser {
        #[type_const]
        const KEY_SIZE: usize = 0;
        fn new_from_key(_: &[u8; Self::KEY_SIZE]) -> Self {
            Self
        }
    }

    /* -------------------------------------------------- */

    #[test]
    fn from_larger_slice() {
        let nzl_key = [0; 17];
        let nzl_key_user = NonZeroLengthKeyUser::new_from_key_bytes(&nzl_key);
        assert!(nzl_key_user.is_none());

        let zl_key = [0; 1];
        let zl_key_user = ZeroLengthKeyUser::new_from_key_bytes(&zl_key);
        assert!(zl_key_user.is_none());
    }

    #[test]
    fn from_smaller_slice() {
        let nzl_key = [0; 15];
        let nzl_key_user = NonZeroLengthKeyUser::new_from_key_bytes(&nzl_key);
        assert!(nzl_key_user.is_none());
    }

    #[test]
    fn from_key_length_slice() {
        let nzl_key = [0; 16];
        let nzl_key_user = NonZeroLengthKeyUser::new_from_key_bytes(&nzl_key);
        assert!(nzl_key_user.is_some());

        let zl_key = [0; 0];
        let zl_key_user = ZeroLengthKeyUser::new_from_key_bytes(&zl_key);
        assert!(zl_key_user.is_some());
    }
}
