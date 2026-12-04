//! Version 1 Venium PE metadata. CRCs exclude the relocation-bearing addresses.
use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};

pub const META_VERSION: u8 = 1;
pub const META_RECORD_STRIDE: usize = 64;
pub const BUILD_MAGIC: u32 = 0x564E_4D31;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    None = 0,
    Mutate = 1,
    Virtualize = 2,
    Shield = 3,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    SentinelHead = 0x01,
    SentinelTail = 0x02,
    Point = 0x10,
    RegionBegin = 0x11,
    RegionEnd = 0x12,
    Function = 0x13,
    Decoy = 0x7E,
}

pub mod flags {
    pub const NONE: u8 = 0x00;
    pub const PROTECTED_BUILD: u8 = 0x01;
    pub const KEY_LOCKED: u8 = 0x02;
    pub const EXPORTED_ANCHOR: u8 = 0x04;
    pub const HAS_SCOPE_PAIR: u8 = 0x08;
    pub const DIRECT_TARGET: u8 = 0x10;
}

#[repr(C, packed)]
pub struct AnchorSlot {
    pub fn_ptr: *const c_void,
    #[cfg(target_pointer_width = "32")]
    pub pad: u32,
}

#[repr(C, packed)]
pub struct MetaRecord {
    pub magic: u32,
    pub version: u8,
    pub kind: u8,
    pub mode: u8,
    pub flags: u8,
    pub id: u32,
    pub pair_id: u32,
    pub anchor_va: AnchorSlot,
    pub aux_va: u64,
    pub line: u32,
    pub reserved: [u32; 6],
    pub crc32: u32,
}

// The anchor is an address for the PE parser. Shared access never dereferences it.
unsafe impl Sync for MetaRecord {}

const _: () = {
    assert!(size_of::<AnchorSlot>() == 8);
    assert!(size_of::<MetaRecord>() == META_RECORD_STRIDE);
    assert!(align_of::<MetaRecord>() == 1);
    assert!(offset_of!(MetaRecord, crc32) == 60);
};

pub const fn fnv1a32(bytes: &[u8], seed: u32) -> u32 {
    let mut hash = seed;
    let mut index = 0;
    while index < bytes.len() {
        hash = (hash ^ bytes[index] as u32).wrapping_mul(0x0100_0193);
        index += 1;
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

pub const fn compute_record_crc32(
    magic: u32,
    version: u8,
    kind: u8,
    mode: u8,
    flags: u8,
    id: u32,
    pair_id: u32,
    line: u32,
) -> u32 {
    let words = [
        magic,
        u32::from_le_bytes([version, kind, mode, flags]),
        id,
        pair_id,
        line,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let mut crc = u32::MAX;
    let mut i = 0;
    while i < words.len() {
        crc ^= words[i];
        let mut bit = 0;
        while bit < 32 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
            bit += 1;
        }
        i += 1;
    }
    !crc
}

const fn record(
    kind: RecordKind,
    mode: Mode,
    flags: u8,
    id: u32,
    anchor: *const c_void,
    line: u32,
) -> MetaRecord {
    MetaRecord {
        magic: BUILD_MAGIC,
        version: META_VERSION,
        kind: kind as u8,
        mode: mode as u8,
        flags,
        id,
        pair_id: 0,
        anchor_va: AnchorSlot {
            fn_ptr: anchor,
            #[cfg(target_pointer_width = "32")]
            pad: 0,
        },
        aux_va: 0,
        line,
        reserved: [0; 6],
        crc32: compute_record_crc32(
            BUILD_MAGIC,
            META_VERSION,
            kind as u8,
            mode as u8,
            flags,
            id,
            0,
            line,
        ),
    }
}

pub const fn sentinel_head() -> MetaRecord {
    record(
        RecordKind::SentinelHead,
        Mode::None,
        flags::PROTECTED_BUILD,
        0,
        core::ptr::null(),
        0,
    )
}

pub const fn sentinel_tail() -> MetaRecord {
    record(
        RecordKind::SentinelTail,
        Mode::None,
        flags::PROTECTED_BUILD,
        u32::MAX,
        core::ptr::null(),
        0,
    )
}

pub const fn function_record(mode: Mode, id: u32, anchor: *const c_void, line: u32) -> MetaRecord {
    record(
        RecordKind::Function,
        mode,
        flags::PROTECTED_BUILD | flags::DIRECT_TARGET,
        id,
        anchor,
        line,
    )
}

pub const fn point_record(id: u32, anchor: *const c_void, line: u32) -> MetaRecord {
    record(
        RecordKind::Point,
        Mode::None,
        flags::PROTECTED_BUILD,
        id,
        anchor,
        line,
    )
}

/// Keep a relocation to a marker alive through CRT initialization.
///
/// # Safety
/// The first byte at `p` must be initialized and readable.
#[doc(hidden)]
pub unsafe fn keep_record_ptr(p: *const MetaRecord) {
    unsafe { core::ptr::read_volatile(p.cast::<u8>()) };
}

// Select the implementation here so feature names belong to the SDK crate.
#[cfg(not(feature = "plain"))]
#[macro_export]
macro_rules! vn_init_markers {
    () => {
        const _: () = {
            #[used]
            #[unsafe(link_section = ".vnmmeta$a")]
            static __VN_META_HEAD: $crate::markers::MetaRecord = $crate::markers::sentinel_head();
            #[used]
            #[unsafe(link_section = ".vnmmeta$z")]
            static __VN_META_TAIL: $crate::markers::MetaRecord = $crate::markers::sentinel_tail();

            extern "C" fn __vn_meta_keep_sentinels() {
                unsafe {
                    $crate::markers::keep_record_ptr(&raw const __VN_META_HEAD);
                    $crate::markers::keep_record_ptr(&raw const __VN_META_TAIL);
                }
            }

            #[used]
            #[unsafe(link_section = ".CRT$XCU")]
            static __VN_META_KEEP_SENTINELS: extern "C" fn() = __vn_meta_keep_sentinels;
        };
    };
}

#[cfg(feature = "plain")]
#[macro_export]
macro_rules! vn_init_markers {
    () => {};
}

#[cfg(not(feature = "plain"))]
#[macro_export]
macro_rules! vn_register_function {
    ($function:ident, $mode:expr) => {
        const _: () = {
            const ID: u32 = $crate::markers::fnv1a32(
                stringify!($function).as_bytes(),
                line!().wrapping_mul(0x9E37_79B1),
            ) | 1;
            #[used]
            #[unsafe(link_section = ".vnmmeta$m")]
            static REC: $crate::markers::MetaRecord = $crate::markers::function_record(
                $mode,
                ID,
                $function as *const () as *const ::core::ffi::c_void,
                line!(),
            );
            extern "C" fn keep() {
                unsafe { $crate::markers::keep_record_ptr(&raw const REC) };
            }
            #[used]
            #[unsafe(link_section = ".CRT$XCU")]
            static KEEP_INIT: extern "C" fn() = keep;
        };
    };
}

#[cfg(feature = "plain")]
#[macro_export]
macro_rules! vn_register_function {
    ($function:ident, $mode:expr) => {
        const _: () = {
            let _ = $function as *const ();
        };
    };
}

#[macro_export]
macro_rules! vn_register_morph {
    ($function:ident) => {
        $crate::vn_register_function!($function, $crate::markers::Mode::Mutate);
    };
}

#[macro_export]
macro_rules! vn_mutate {
    ($function:ident) => {
        $crate::vn_register_morph!($function);
    };
}

#[macro_export]
macro_rules! vn_register_vcore {
    ($function:ident) => {
        $crate::vn_register_function!($function, $crate::markers::Mode::Virtualize);
    };
}

#[macro_export]
macro_rules! vn_vm {
    ($function:ident) => {
        $crate::vn_register_vcore!($function);
    };
}

#[macro_export]
macro_rules! vn_register_obsidian {
    ($function:ident) => {
        $crate::vn_register_function!($function, $crate::markers::Mode::Shield);
    };
}

#[macro_export]
macro_rules! vn_shield {
    ($function:ident) => {
        $crate::vn_register_obsidian!($function);
    };
}
