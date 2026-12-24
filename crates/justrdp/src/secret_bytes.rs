use core::ops::{Deref, DerefMut};
use zeroize::Zeroize;

#[derive(Default)]
pub(crate) struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub(crate) fn zeroize(&mut self) {
        self.0.as_mut_slice().zeroize();
        self.0.spare_capacity_mut().zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Deref for SecretBytes {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl DerefMut for SecretBytes {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.0.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;

    const SECRET: [u8; 32] = *b"a secret held in a session block";

    #[test]
    fn a_dropped_block_holds_neither_its_bytes_nor_what_was_cut_from_them() {
        for kept in [2 * SECRET.len(), SECRET.len(), 0] {
            let mut bytes = SecretBytes::from([SECRET, SECRET].concat());
            bytes.truncate(kept);
            assert_eq!(freed_holding(&[&SECRET], || drop(bytes)), 0, "{kept} kept");
        }
    }

    #[test]
    fn zeroizing_keeps_the_length_and_clears_the_whole_block() {
        let mut bytes = SecretBytes::from([SECRET, SECRET].concat());
        bytes.truncate(SECRET.len());
        bytes.zeroize();
        assert_eq!(bytes[..], [0; SECRET.len()]);
        let block = core::mem::take(&mut *bytes);
        assert_eq!(freed_holding(&[&SECRET], || drop(block)), 0);
    }
}
