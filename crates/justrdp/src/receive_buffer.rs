use core::ops::Deref;
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
pub(crate) struct ReceiveBuffer(Zeroizing<Vec<u8>>);

impl ReceiveBuffer {
    pub(crate) fn append(&mut self, bytes: &[u8]) {
        let len = self.0.len() + bytes.len();
        if len > self.0.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(len.max(2 * self.0.capacity())));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn take_front(&mut self, len: usize) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.drain(..len).collect())
    }

    pub(crate) fn discard_front(&mut self, len: usize) {
        self.0.drain(..len);
    }

    pub(crate) fn zeroize_discarded(&mut self) {
        self.0.spare_capacity_mut().zeroize();
    }

    pub(crate) fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl From<Zeroizing<Vec<u8>>> for ReceiveBuffer {
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
}

impl Deref for ReceiveBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for ReceiveBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceiveBuffer")
            .field("len", &self.0.len())
            .finish()
    }
}
