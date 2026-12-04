//! Raw C ABI. Pointer arguments must satisfy the corresponding native API contract.
use core::ffi::{c_char, c_int, c_uint, c_void};

#[cfg(not(feature = "plain"))]
#[cfg_attr(
    all(feature = "dynamic-sdk", target_arch = "x86_64"),
    link(name = "VeniumSDK64", kind = "dylib")
)]
#[cfg_attr(
    all(not(feature = "dynamic-sdk"), target_arch = "x86_64"),
    link(name = "vn_sdk64", kind = "static")
)]
#[cfg_attr(
    all(feature = "dynamic-sdk", target_arch = "x86"),
    link(name = "VeniumSDK32", kind = "dylib")
)]
#[cfg_attr(
    all(not(feature = "dynamic-sdk"), target_arch = "x86"),
    link(name = "vn_sdk32", kind = "static")
)]
extern "system" {
    pub fn vn_region_enter(tag: *const c_char);
    pub fn vn_region_enter_vm(tag: *const c_char);
    pub fn vn_region_enter_mutate(tag: *const c_char);
    pub fn vn_region_enter_shield(tag: *const c_char);
    pub fn vn_region_exit();
    pub fn vn_is_shielded() -> bool;
    pub fn vn_check_debug(scope: c_uint) -> bool;
    pub fn vn_check_sandbox() -> bool;
    pub fn vn_verify_image() -> bool;
    pub fn vn_vault_bind(slot: *mut c_void, size: c_uint, domain: u64) -> bool;
    pub fn vn_vault_load(slot: *const c_void, out: *mut c_void, size: c_uint, domain: u64) -> bool;
    pub fn vn_vault_store(
        slot: *mut c_void,
        value: *const c_void,
        size: c_uint,
        domain: u64,
    ) -> bool;
    pub fn vn_vault_unbind(slot: *mut c_void, size: c_uint, domain: u64) -> bool;
    pub fn vn_str_reveal_a(encoded: *const c_char) -> *const c_char;
    pub fn vn_str_reveal_w(encoded: *const u16) -> *const u16;
    pub fn vn_str_scrub(revealed: *const c_void) -> bool;
    pub fn vn_api_reveal_a(endpoint: *const c_char) -> *const c_char;
    pub fn vn_api_reveal_w(endpoint: *const u16) -> *const u16;
    pub fn vn_api_verify() -> bool;
    pub fn vn_msgbox_a(title: *const c_char, message: *const c_char, flags: c_uint) -> c_int;
    pub fn vn_msgbox_w(title: *const u16, message: *const u16, flags: c_uint) -> c_int;
}

#[cfg(feature = "plain")]
pub use plain::*;

#[cfg(feature = "plain")]
mod plain {
    use super::*;

    #[inline]
    pub unsafe extern "system" fn vn_region_enter(_tag: *const c_char) {}

    #[inline]
    pub unsafe extern "system" fn vn_region_enter_vm(_tag: *const c_char) {}

    #[inline]
    pub unsafe extern "system" fn vn_region_enter_mutate(_tag: *const c_char) {}

    #[inline]
    pub unsafe extern "system" fn vn_region_enter_shield(_tag: *const c_char) {}

    #[inline]
    pub unsafe extern "system" fn vn_region_exit() {}

    #[inline]
    pub unsafe extern "system" fn vn_is_shielded() -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_check_debug(_scope: c_uint) -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_check_sandbox() -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_verify_image() -> bool {
        true
    }

    #[inline]
    pub unsafe extern "system" fn vn_vault_bind(
        _slot: *mut c_void,
        _size: c_uint,
        _domain: u64,
    ) -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_vault_load(
        _slot: *const c_void,
        _out: *mut c_void,
        _size: c_uint,
        _domain: u64,
    ) -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_vault_store(
        _slot: *mut c_void,
        _value: *const c_void,
        _size: c_uint,
        _domain: u64,
    ) -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_vault_unbind(
        _slot: *mut c_void,
        _size: c_uint,
        _domain: u64,
    ) -> bool {
        false
    }

    #[inline]
    pub unsafe extern "system" fn vn_str_reveal_a(encoded: *const c_char) -> *const c_char {
        encoded
    }

    #[inline]
    pub unsafe extern "system" fn vn_str_reveal_w(encoded: *const u16) -> *const u16 {
        encoded
    }

    #[inline]
    pub unsafe extern "system" fn vn_str_scrub(_revealed: *const c_void) -> bool {
        true
    }

    #[inline]
    pub unsafe extern "system" fn vn_api_reveal_a(endpoint: *const c_char) -> *const c_char {
        endpoint
    }

    #[inline]
    pub unsafe extern "system" fn vn_api_reveal_w(endpoint: *const u16) -> *const u16 {
        endpoint
    }

    #[inline]
    pub unsafe extern "system" fn vn_api_verify() -> bool {
        true
    }

    #[inline]
    pub unsafe extern "system" fn vn_msgbox_a(
        _title: *const c_char,
        _message: *const c_char,
        _flags: c_uint,
    ) -> c_int {
        0
    }

    #[inline]
    pub unsafe extern "system" fn vn_msgbox_w(
        _title: *const u16,
        _message: *const u16,
        _flags: c_uint,
    ) -> c_int {
        0
    }
}
