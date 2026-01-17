/// Type representing input and output, which can be either two different memory region, or the same mutable one
#[derive(Debug)]
pub struct InOut<'inp, 'outp, T> {
    /// Pointer to input data
    inp: *const T,
    /// Pointer to output data
    outp: *mut T,

    /// Binding for lifetimes
    pd: core::marker::PhantomData<(&'inp T, &'outp T)>,
}

impl<'inp, 'outp, T> From<(&'inp T, &'outp mut T)> for InOut<'inp, 'outp, T> {
    fn from((in_ref, out_ref): (&'inp T, &'outp mut T)) -> Self {
        let inp = in_ref as _;
        let outp = out_ref as _;
        let pd = Default::default();

        Self { inp, outp, pd }
    }
}

impl<'outp, T> From<&'outp mut T> for InOut<'outp, 'outp, T> {
    fn from(inout_ref: &'outp mut T) -> Self {
        let inp = inout_ref as _;
        let outp = inout_ref as _;
        let pd = Default::default();

        Self { inp, outp, pd }
    }
}

impl<'inp, 'outp, T> InOut<'inp, 'outp, T> {
    /// Get the input reference
    pub const fn get_in(&self) -> &T {
        unsafe { &*self.inp }
    }
    /// Get the output mutable reference
    pub const fn get_out(&mut self) -> &mut T {
        unsafe { &mut *self.outp }
    }
    /// TODO
    pub fn reborrow(&mut self) -> Self {
        let inp = self.inp;
        let outp = self.outp;
        let pd = Default::default();
        Self { inp, outp, pd }
    }
}
impl<'inp, 'outp, T: AsMut<[u8]> + AsRef<[u8]>> InOut<'inp, 'outp, T> {
    /// Exclusive-OR data from input with rhs and write into output
    pub fn xor(&mut self, rhs: &T) {
        let in_ref = unsafe { &*self.inp };
        let out_ref = unsafe { &mut *self.outp };
        let out_bytes = core::iter::zip(in_ref.as_ref(), rhs.as_ref()).map(|(a, b)| a ^ b);
        core::iter::zip(out_ref.as_mut(), out_bytes).for_each(|(a, b)| *a = b);
    }
}

/* -------------------------------------------------- */

/// TODO
#[derive(Debug)]
pub struct InOutSlice<'inp, 'outp, T> {
    /// Pointer to input slice
    inp: *const T,
    /// Pointer to output slice
    outp: *mut T,

    /// Length of slices
    len: usize,

    /// Binding for lifetimes
    pd: core::marker::PhantomData<(&'inp T, &'outp T)>,
}

impl<'inp, 'outp, T> From<(&'inp [T], &'outp mut [T])> for InOutSlice<'inp, 'outp, T> {
    fn from((in_ref, out_ref): (&'inp [T], &'outp mut [T])) -> Self {
        let inp = in_ref.as_ptr() as _;
        let outp = out_ref.as_ptr() as _;
        let len = usize::min(in_ref.len(), out_ref.len());
        let pd = Default::default();

        Self { inp, outp, len, pd }
    }
}
impl<'inp, 'outp, T, const N: usize> From<(&'inp [T; N], &'outp mut [T; N])> for InOutSlice<'inp, 'outp, T> {
    fn from((in_ref, out_ref): (&'inp [T; N], &'outp mut [T; N])) -> Self {
        (&in_ref[..], &mut out_ref[..]).into()
    }
}

impl<'outp, T> From<&'outp mut [T]> for InOutSlice<'outp, 'outp, T> {
    fn from(inout_ref: &'outp mut [T]) -> Self {
        let inp = inout_ref.as_ptr() as _;
        let outp = inout_ref.as_ptr() as _;
        let len = inout_ref.len();
        let pd = Default::default();

        Self { inp, outp, len, pd }
    }
}
impl<'outp, T, const N: usize> From<&'outp mut [T; N]> for InOutSlice<'outp, 'outp, T> {
    fn from(inout_ref: &'outp mut [T; N]) -> Self {
        (&mut inout_ref[..]).into()
    }
}
impl<'inp, 'outp, T> Iterator for InOutSlice<'inp, 'outp, T> {
    type Item = InOut<'inp, 'outp, T>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.len == 0 {
            return None;
        }

        let inp = self.inp;
        let outp = self.outp;
        let pd = Default::default();

        unsafe { self.inp = self.inp.add(1) };
        unsafe { self.outp = self.outp.add(1) };
        self.len -= 1;

        let res = InOut { inp, outp, pd };
        Some(res)
    }
}

/* -------------------------------------------------- */

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inout_ref() {
        let data = [0xf0; 10];
        let mut mut_data = [0_u8; 10];

        let mut inout = InOut::from((&data, &mut mut_data));
        *inout.get_out() = *inout.get_in();
        assert_eq!(mut_data, data);

        mut_data.fill(0x0f);
        let mut same_inout = InOut::from(&mut mut_data);
        *same_inout.get_out() = core::array::from_fn(|i| same_inout.get_in()[i] ^ data[i]);
        assert_eq!(mut_data, [0xff; _]);
    }

    #[test]
    fn inout_ref_slice() {
        let data = [[0xf0; 10]; 10];
        let mut mut_data = [[0_u8; 10]; 10];

        let inout = InOutSlice::from((&data, &mut mut_data));
        for mut block in inout {
            *block.get_out() = *block.get_in();
        }
        assert_eq!(mut_data, data);

        mut_data.iter_mut().for_each(|b| b.fill(0x0f));
        let same_inout = InOutSlice::from(&mut mut_data);
        for (mut block, r_block) in core::iter::zip(same_inout, data) {
            *block.get_out() = core::array::from_fn(|i| block.get_in()[i] ^ r_block[i]);
        }
        assert_eq!(mut_data, [[0xff; _]; _]);
    }
}
