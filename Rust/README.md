# Venium Rust SDK

`dist/SDK/Rust/` is a standalone Cargo crate for x86 and x64 Windows MSVC targets.
Add `venium-sdk = { path = "path/to/SDK/Rust" }` to your application's dependencies.
Use Rust 1.82 or later. The crate uses only the standard library.

| Cargo feature | Linking and runtime behavior |
| --- | --- |
| `static-sdk` (default) | Links `vn_sdk32.lib` or `vn_sdk64.lib`. Function markers work without an SDK DLL. Runtime calls use the development stubs. |
| `dynamic-sdk` | Links the matching `VeniumSDK*.lib`. For unpacked execution, put the DLL from `bin/` beside the executable or on `PATH`. Packing redirects SDK imports to the protected runtime and removes the SDK DLL dependency. |
| `plain` | Builds portable passthrough stubs and omits the marker sections and SDK link requirements. |

Cargo combines features. `plain` takes precedence over `dynamic-sdk`, which takes
precedence over static linking. To override library discovery, set
`VENIUM_SDK_LIB_DIR` to a directory containing the selected architecture's library.
The build script also checks the packaged `lib/`, the sibling C SDK, and repository build outputs.

The static development archive uses the static MSVC C runtime. If your application
link reports LNK4098, selecting `-C target-feature=+crt-static` in its Rust flags
aligns the two runtime choices.

## Register functions

Call `vn_init_markers!()` once at module scope in your binary. Register each concrete
function beside its definition. Use `#[inline(never)]` to preserve calls to the marked body.

```rust
use venium_sdk::{vn_init_markers, vn_register_morph};

vn_init_markers!();

#[inline(never)]
fn mix(input: u64) -> u64 {
    input.rotate_left(17).wrapping_mul(0x9e37_79b1_85eb_ca87)
}
vn_register_morph!(mix);
```

`vn_register_morph!`, `vn_register_vcore!`, and `vn_register_obsidian!` select
Morph (Mutate), V-Core (Virtualize), and Obsidian (Shield). Their aliases are
`vn_mutate!`, `vn_vm!`, and `vn_shield!`. These macros emit CRC-checked
`.vnmmeta` records with function addresses. The markers themselves require no DLL.

## Runtime API

- `is_shielded()`, `check_debug(DebugScope::User)`, `check_sandbox()`, `verify_image()`, and `api_verify()` query the runtime. `verify_environment(reject_sandbox)` combines the SDK's environment checks.
- `VaultSlot::new(value, domain)` requires a nonzero domain and 1 to 64 bytes. `load()` and `store(value)` round-trip the value. `is_bound()` reports resident runtime binding. Development builds use a rolling masked fallback. A shielded build returns `None` if binding fails.
- Vault values implement `VaultValue`. Numeric primitives and arrays of supported elements are built in. A custom unsafe implementation requires initialized bytes throughout, no padding or pointers, and validity for every bit pattern.
- `reveal_str(c"text")` and `reveal_api(c"endpoint")` return an optional `RevealedStr`. Keep the guard alive while using `as_c_str()`, `to_str()`, or `as_ptr()`. Dropping it scrubs the reveal.
- `ScopeGuard::enter_shield(c"tag")` enters a runtime region until drop. `msgbox(title, message, flags)` calls the UTF-16 Windows dialog API. The `ffi` module exposes all 21 native functions.
