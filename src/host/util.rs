//! Helpers of the host: overwriting secrets once they are used, and joining
//! octets.

use core::{
    hint::black_box,
    sync::atomic::{Ordering, compiler_fence},
};

/// Overwrites key material with zeros once it is no longer needed, so it
/// does not outlive its use in RAM.
#[inline]
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    // Keeps the compiler from dropping the stores to memory that is about
    // to be released.
    black_box(bytes);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites `value` with `blank` once it is no longer needed, as [`wipe`]
/// overwrites octets: a passkey with one out of the range of passkeys, a
/// received fragment with an empty one.
#[inline]
pub fn forget<T>(value: &mut T, blank: T) {
    *value = blank;
    // Keeps the compiler from dropping the store.
    black_box(value);
    compiler_fence(Ordering::SeqCst);
}

/// Copies `parts` in order into the start of `target`, as far as it holds
/// them, and returns the number of octets copied.
pub fn concat_into(target: &mut [u8], parts: &[&[u8]]) -> usize {
    let mut rest = target;
    let mut len: usize = 0;
    for part in parts {
        let (head, tail) = rest.split_at_mut(part.len().min(rest.len()));
        head.copy_from_slice(part.get(..head.len()).unwrap_or_default());
        len = len.saturating_add(head.len());
        rest = tail;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::{concat_into, forget, wipe};

    #[test]
    fn concat_into_copies_the_parts_as_far_as_the_target_holds_them() {
        let mut target = [0; 5];
        assert_eq!(concat_into(&mut target, &[&[1, 2], &[3, 4, 5, 6]]), 5);
        assert_eq!(target, [1, 2, 3, 4, 5]);
        let mut roomy = [9; 4];
        assert_eq!(concat_into(&mut roomy, &[&[1], &[], &[2]]), 2);
        assert_eq!(roomy, [1, 2, 9, 9]);
    }

    #[test]
    fn wipe_and_forget_overwrite_the_secret() {
        let mut key = [0xA5; 16];
        wipe(&mut key);
        assert_eq!(key, [0; 16]);
        let mut passkey = 123_456_u32;
        forget(&mut passkey, u32::MAX);
        assert_eq!(passkey, u32::MAX);
    }
}
