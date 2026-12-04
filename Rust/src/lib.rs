//! Venium's native Windows SDK.
pub mod ffi;
pub mod markers;

use core::ffi::{c_char, c_void, CStr};
use core::marker::PhantomData;
use core::mem::size_of;
use core::{ptr, slice};

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugScope {
    User = 0,
    Kernel = 1,
}

pub fn is_shielded() -> bool {
    unsafe { ffi::vn_is_shielded() }
}

pub fn check_debug(scope: DebugScope) -> bool {
    unsafe { ffi::vn_check_debug(scope as u32) }
}

pub fn check_sandbox() -> bool {
    unsafe { ffi::vn_check_sandbox() }
}

pub fn verify_image() -> bool {
    unsafe { ffi::vn_verify_image() }
}

pub fn api_verify() -> bool {
    unsafe { ffi::vn_api_verify() }
}

pub fn verify_environment(reject_sandbox: bool) -> bool {
    if reject_sandbox && check_sandbox() {
        return false;
    }
    if is_shielded() {
        return api_verify();
    }
    !check_debug(DebugScope::User) && verify_image() && api_verify()
}

/// A value that can be stored and reconstructed byte for byte.
///
/// # Safety
/// Every byte must be initialized (no padding), every bit pattern must be
/// valid, and the representation must contain no pointers or references.
pub unsafe trait VaultValue: Copy {}

macro_rules! vault_numbers {
    ($($ty:ty),*) => { $(unsafe impl VaultValue for $ty {})* };
}
vault_numbers!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64);
unsafe impl<T: VaultValue, const N: usize> VaultValue for [T; N] {}

fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

struct ByteMask {
    constant: u8,
    linear: u8,
    quadratic: u8,
    cubic: u8,
    rotation: u32,
}

impl ByteMask {
    fn new(nonce: u64, domain: u64, index: usize) -> Self {
        let key = mix64(nonce ^ domain ^ (index as u64).wrapping_mul(0x517C_C1B7_2722_0A95));
        Self {
            constant: key as u8,
            linear: (key >> 8) as u8 | 1,
            quadratic: (key >> 16) as u8 & 0xfe,
            cubic: (key >> 24) as u8 & 0xfe,
            rotation: ((key >> 32) % 7 + 1) as u32,
        }
    }

    fn polynomial(&self, x: u8) -> u8 {
        let high = self.quadratic.wrapping_add(self.cubic.wrapping_mul(x));
        let low = self.linear.wrapping_add(high.wrapping_mul(x));
        self.constant.wrapping_add(low.wrapping_mul(x))
    }

    fn decode(&self, byte: u8) -> u8 {
        let y = byte.rotate_right(self.rotation);
        // The derivative is odd. Flipping bit k of x flips bit k of P(x)
        // and preserves every lower bit, giving the exact inverse modulo 256.
        let mut x = y.wrapping_sub(self.constant);
        for bit in 1..8 {
            x ^= (self.polynomial(x) ^ y) & (1 << bit);
        }
        x
    }
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        unsafe { ptr::write_volatile(byte, 0) };
    }
}

fn value_bytes<T: VaultValue>(value: &mut T) -> &mut [u8] {
    // VaultValue guarantees a fully initialized, padding-free representation.
    unsafe { slice::from_raw_parts_mut(ptr::from_mut(value).cast(), size_of::<T>()) }
}

fn mask_next(input: &[u8], output: &mut [u8], previous: u64, domain: u64, address: usize) -> u64 {
    let mut nonce = mix64(previous ^ domain ^ address as u64 ^ 0x9E37_79B9_7F4A_7C15);
    loop {
        if nonce != 0 && nonce != previous {
            for (index, (&plain, encoded)) in input.iter().zip(output.iter_mut()).enumerate() {
                let mask = ByteMask::new(nonce, domain, index);
                *encoded = mask.polynomial(plain).rotate_left(mask.rotation);
            }
            if input != output {
                return nonce;
            }
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Owns a fixed-address vault slot and its rolling mask.
pub struct VaultSlot<T: Copy> {
    slot: Box<T>,
    domain: u64,
    bound: bool,
    fallback: bool,
    nonce: u64,
    ready: bool,
}

impl<T: VaultValue> VaultSlot<T> {
    pub fn new(mut initial: T, domain: u64) -> Option<Self> {
        let size = size_of::<T>();
        if size == 0 || size > 64 || domain == 0 {
            return None;
        }
        let mut storage = Box::<T>::new_uninit();
        let address = storage.as_mut_ptr();
        let mut buffer = [0; 64];
        let masked = &mut buffer[..size];
        let bytes = value_bytes(&mut initial);
        let nonce = mask_next(bytes, masked, 0, domain, address as usize);
        wipe(bytes);
        // Only the encoded representation is written to the heap.
        unsafe { ptr::copy_nonoverlapping(masked.as_ptr(), address.cast(), size) };
        wipe(masked);
        let mut slot = unsafe { storage.assume_init() };
        let bound =
            unsafe { ffi::vn_vault_bind(ptr::from_mut(&mut *slot).cast(), size as u32, domain) };
        let fallback = !bound && !is_shielded();
        let result = Self {
            slot,
            domain,
            bound,
            fallback,
            nonce,
            ready: bound || fallback,
        };
        if result.ready {
            Some(result)
        } else {
            None
        } // Drop wipes a rejected slot.
    }

    pub fn is_bound(&self) -> bool {
        self.bound
    }

    pub fn load(&self) -> Option<T> {
        if !self.ready {
            return None;
        }
        let size = size_of::<T>();
        let slot = ptr::from_ref(&*self.slot);
        let mut buffer = [0; 64];
        let bytes = &mut buffer[..size];
        let loaded = if self.bound {
            unsafe {
                ffi::vn_vault_load(
                    slot.cast(),
                    bytes.as_mut_ptr().cast(),
                    size as u32,
                    self.domain,
                )
            }
        } else if self.fallback {
            unsafe { ptr::copy_nonoverlapping(slot.cast(), bytes.as_mut_ptr(), size) };
            true
        } else {
            false
        };
        let value = loaded.then(|| {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = ByteMask::new(self.nonce, self.domain, index).decode(*byte);
            }
            unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
        });
        wipe(bytes);
        value
    }

    pub fn store(&mut self, mut value: T) -> bool {
        if !self.ready {
            return false;
        }
        let size = size_of::<T>();
        let slot = ptr::from_mut(&mut *self.slot);
        let mut buffer = [0; 64];
        let masked = &mut buffer[..size];
        let bytes = value_bytes(&mut value);
        let next = mask_next(bytes, masked, self.nonce, self.domain, slot as usize);
        wipe(bytes);
        let stored = if self.bound {
            unsafe {
                ffi::vn_vault_store(
                    slot.cast(),
                    masked.as_ptr().cast(),
                    size as u32,
                    self.domain,
                )
            }
        } else if self.fallback {
            unsafe { ptr::copy_nonoverlapping(masked.as_ptr(), slot.cast(), size) };
            true
        } else {
            false
        };
        wipe(masked);
        if stored {
            self.nonce = next;
        }
        stored
    }
}

impl<T: Copy> Drop for VaultSlot<T> {
    fn drop(&mut self) {
        let size = size_of::<T>();
        let slot = ptr::from_mut(&mut *self.slot);
        if self.bound {
            unsafe { ffi::vn_vault_unbind(slot.cast(), size as u32, self.domain) };
        }
        // Construction requires VaultValue, so a zero representation is valid.
        wipe(unsafe { slice::from_raw_parts_mut(slot.cast(), size) });
        unsafe { ptr::write_volatile(&mut self.nonce, 0) };
    }
}

/// Holds a runtime reveal until drop, keeping borrowed development input alive.
pub struct RevealedStr<'a> {
    ptr: *const c_char,
    input: PhantomData<&'a CStr>,
}

impl RevealedStr<'_> {
    pub fn as_c_str(&self) -> &CStr {
        unsafe { CStr::from_ptr(self.ptr) }
    }

    pub fn to_str(&self) -> Result<&str, core::str::Utf8Error> {
        self.as_c_str().to_str()
    }

    pub fn as_ptr(&self) -> *const c_char {
        self.ptr
    }
}

impl Drop for RevealedStr<'_> {
    fn drop(&mut self) {
        unsafe { ffi::vn_str_scrub(self.ptr.cast::<c_void>()) };
    }
}

#[inline(always)]
pub fn reveal_str(encoded: &CStr) -> Option<RevealedStr<'_>> {
    let ptr = unsafe { ffi::vn_str_reveal_a(encoded.as_ptr()) };
    (!ptr.is_null()).then(|| RevealedStr {
        ptr,
        input: PhantomData,
    })
}

#[inline(always)]
pub fn reveal_api(endpoint: &CStr) -> Option<RevealedStr<'_>> {
    let ptr = unsafe { ffi::vn_api_reveal_a(endpoint.as_ptr()) };
    (!ptr.is_null()).then(|| RevealedStr {
        ptr,
        input: PhantomData,
    })
}

/// Exits the runtime region on the thread that entered it.
#[must_use]
pub struct ScopeGuard(PhantomData<*mut ()>);

impl ScopeGuard {
    #[inline(always)]
    pub fn enter(tag: &CStr) -> Self {
        unsafe { ffi::vn_region_enter(tag.as_ptr()) };
        Self(PhantomData)
    }

    #[inline(always)]
    pub fn enter_vm(tag: &CStr) -> Self {
        unsafe { ffi::vn_region_enter_vm(tag.as_ptr()) };
        Self(PhantomData)
    }

    #[inline(always)]
    pub fn enter_mutate(tag: &CStr) -> Self {
        unsafe { ffi::vn_region_enter_mutate(tag.as_ptr()) };
        Self(PhantomData)
    }

    #[inline(always)]
    pub fn enter_shield(tag: &CStr) -> Self {
        unsafe { ffi::vn_region_enter_shield(tag.as_ptr()) };
        Self(PhantomData)
    }
}

impl Drop for ScopeGuard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ffi::vn_region_exit() };
    }
}

pub fn msgbox(title: &str, message: &str, flags: u32) -> i32 {
    let title: Vec<_> = title.encode_utf16().chain([0]).collect();
    let message: Vec<_> = message.encode_utf16().chain([0]).collect();
    unsafe { ffi::vn_msgbox_w(title.as_ptr(), message.as_ptr(), flags) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use markers::{function_record, sentinel_head, sentinel_tail, MetaRecord, Mode};

    #[test]
    fn marker_abi_and_crc_vectors() {
        assert_eq!(size_of::<MetaRecord>(), 64);
        assert_eq!(core::mem::align_of::<MetaRecord>(), 1);
        assert_eq!(core::mem::offset_of!(MetaRecord, crc32), 60);
        assert_eq!({ sentinel_head().crc32 }, 0x9035_0768);
        assert_eq!({ sentinel_tail().crc32 }, 0xd6e7_56b9);
        let record = function_record(Mode::Virtualize, 0x1234_5679, ptr::null(), 42);
        assert_eq!({ record.crc32 }, 0xa57b_8ab6);
    }

    #[test]
    fn slot_roundtrip() {
        let mut slot = VaultSlot::new(0x1122_3344_5566_7788u64, 7).unwrap();
        assert_eq!(slot.load(), Some(0x1122_3344_5566_7788));
        if !slot.is_bound() {
            assert_ne!(*slot.slot, 0x1122_3344_5566_7788);
        }
        let previous = slot.nonce;
        assert!(slot.store(0xcafe_babe_1337_c0de));
        assert_ne!(previous, slot.nonce);
        assert_eq!(slot.load(), Some(0xcafe_babe_1337_c0de));
        drop(slot);
        assert!(VaultSlot::new(1u64, 0).is_none());
        assert!(VaultSlot::new([0u8; 65], 1).is_none());
        assert!(VaultSlot::new([0u8; 0], 1).is_none());
    }

    #[test]
    fn reveals() {
        let banner = reveal_str(c"Venium").unwrap();
        let endpoint = reveal_api(c"example.test").unwrap();
        assert_eq!(banner.to_str(), Ok("Venium"));
        assert_eq!(endpoint.as_c_str(), c"example.test");
    }
}
