# Venium C/C++ SDK Guide

The Venium C/C++ SDK provides compile-time code/data protection markers, runtime integrity and anti-analysis queries, tamper-resistant resident state containers, and a zero-offline-key server vault for Windows native x64 and x86 targets.

---

## 1. Overview & Package Layout

```text
SDK/C/
├── README.md
├── sdk_manifest.json
├── include/
│   ├── venium.h              # Unified entry header (C and C++14+)
│   ├── vn_api.h              # Core C API declarations and autolink pragmas
│   ├── vn_markers.h          # Zero-DLL markers, string encryption, Sealed<T>, MBA, CFF
│   ├── vn_state.h            # SealedState<T> & VaultVar<T> resident state containers
│   └── vn_server_vault.h     # Server-keyed ChaCha20 + HMAC-SHA256 vault
├── lib/
│   ├── vn_sdk64.lib          # x64 static stub library (portable COFF, no /GL)
│   ├── vn_sdk32.lib          # x86 static stub library (portable COFF, no /GL)
│   ├── VeniumSDK64.lib       # x64 import library for VeniumSDK64.dll
│   └── VeniumSDK32.lib       # x86 import library for VeniumSDK32.dll
└── bin/
    ├── VeniumSDK64.dll       # x64 development/staging DLL for VN_DYNAMIC_SDK
    └── VeniumSDK32.dll       # x86 development/staging DLL for VN_DYNAMIC_SDK
```

### Header & Library Summary

| Component | Purpose | Language | Linking Requirement |
| --- | --- | --- | --- |
| `venium.h` | Includes `vn_api.h`, plus `vn_markers.h`, `vn_state.h`, and `vn_server_vault.h` in C++ | C / C++14+ | See Linking Modes |
| `vn_api.h` | 19 `__stdcall` (`VN_CALL`) runtime/region/vault/string C entry points (`vn_sdk.def`) | C / C++ | `vn_sdk*.lib` (stub) or `VeniumSDK*.lib` (`VN_DYNAMIC_SDK`) |
| `vn_markers.h` | `.vnmmeta` PE markers (`VN_VM`, `VN_VM_ENTER`, `VN_STR`, `Sealed<T>`, MBA, flatten) | C++14+ | Zero-DLL (`vn_sdk*.lib` or header-only) |
| `vn_state.h` | `vn::SealedState<T>` and `vn::VaultVar<T>` tamper-resistant containers | C++14+ | `VaultVar<T>` works static; `SealedState<T>` requires `VN_DYNAMIC_SDK` |
| `vn_server_vault.h` | Header-only AEAD vault unlocked at runtime via a server-supplied 256-bit key | C++14+ | Header-only (`Windows` builds call Win32/ntdll APIs) |
| `vn_sdk64.lib` / `vn_sdk32.lib` | Default static stubs for zero-dependency builds (VS 2022 `v143` & VS 2026 `v145` compatible) | — | Auto-linked by default or with `-DVN_STATIC_SDK` |
| `VeniumSDK64.lib` / `VeniumSDK32.lib` | Import libs paired with `bin/VeniumSDK64.dll` / `bin/VeniumSDK32.dll` | — | Auto-linked when `-DVN_DYNAMIC_SDK` is defined |

> **Repository source note:** The source tree also includes compatibility wrapper `sdk/venium_server_vault.h` (`venium::server_vault` / `VENIUM_SRV_*` aliases used by `examples/venium_keyauth_example.cpp` and headers emitted by `tools/venium_keygen.py`), while the staged `SDK/C/` package standardizes on `vn_server_vault.h` (`vn::vault` / `VN_SRV_*`).

---

## 2. Quick Start & Linking Modes

Add `SDK/C/include` to your include directories and `SDK/C/lib` to your library directories, then include the unified header:

```cpp
#include <venium.h>
```

### Packer-Assembled Essential SDK

Build with `VN_DYNAMIC_SDK` for the packer-assembled C++ SDK.

| API | Purpose |
| --- | --- |
| `VN_API("https://example.test/v1")`, `VN_WAPI(L"https://example.test/v1")` | Register ANSI or UTF-16 endpoint literals for extraction. The runtime checks the caller, network environment, and hosts-file overrides before returning plaintext. Discovered endpoint calls enable AEAD for the selected string vault. |
| `VN_PACK_STR("message")`, `VN_PACK_WSTR(L"message")` | Register ANSI or UTF-16 literals for extraction into the protected string vault. |
| `VN_GUARD()` | Returns whether live debugger, image integrity, network export, proxy environment, and loaded interceptor checks pass. |
| `VN_CHECK_ENV()` | Combines the guard with the SDK debugger and image checks. |
| `VN_CHECK_ENV_STRICT()` | Adds the SDK sandbox and virtual-machine check. |
| `VN_ZONE_LOCK(tag)` / `VN_ZONE_UNLOCK()` | Mark the boundaries of a Shield region inside a function. |
| `VN_SCOPE(tag)` | Marks a Shield region with a C++ scope guard that calls `vn_region_exit()` on scope exit. |
| `vn::GuardSlot<T>` | Keeps a caller-owned slot masked and provides checked `store()` and `load()` operations. `T` must be trivially copyable, hold up to 64 bytes, and be a non-pointer type. |

When the packer can resolve the enclosing function for `VN_GUARD()`, `VN_API`, `VN_WAPI`, or a guarded-state SDK call, it selects that function for Shield mode. It uses x64 unwind metadata or code symbols. Supply a matching MAP or PDB when unwind metadata does not describe the function.

Initialize a backing slot before constructing a `GuardSlot<T>` and access its logical value through `store()` and `load()`. The mask rolls on each successful store. Packed builds protect the masked bytes with a vault integrity tag. Unpacked builds also store masked bytes, and `bound()` reports whether the runtime vault was bound. Destruction unbinds the slot and leaves its bytes masked.

The short string macros keep the revealed pointer alive through the current full expression. Use `VN_API_SCOPED`, `VN_WAPI_SCOPED`, `VN_PACK_STR_SCOPED`, or `VN_PACK_WSTR_SCOPED` when the pointer must span multiple statements. Keep the returned object alive for as long as you use its `c_str()` pointer.

Full endpoint and guard checks require the 40-export native runtime packs. During bootstrap, older packs reveal endpoints through the string vault and use the image CRC check for `VN_GUARD()`.

Choose between two linking modes depending on which SDK features your target uses:

### Mode A — Zero-DLL Compile-Time Markers (Default / Static SDK)

- **When to use**: You only need compile-time markers (`vn_markers.h`), `vn::VaultVar<T>`, or `vn::vault` (`vn_server_vault.h`).
- **How it links**: By default (or when `-DVN_STATIC_SDK` is defined), `vn_api.h` auto-links `vn_sdk64.lib` (x64) or `vn_sdk32.lib` (x86). Both static libraries are built with `/GL` disabled so they link cleanly under Visual Studio 2022 (`v143`) and Visual Studio 2026 (`v145`).
- **Deployment**: **Zero SDK DLL dependencies** before and after protection. Note that in static mode the C functions in `vn_api.h` resolve to inert stubs (e.g., `vn_is_shielded()` returns `false`).

### Mode B — Dynamic Runtime SDK (`-DVN_DYNAMIC_SDK`)

- **When to use**: Required for the Essential SDK, `vn::SealedState<T>`, and live protected-runtime calls in `vn_api.h`.
- **How it works**:
  1. **Unprotected dev/test builds**: `#define VN_DYNAMIC_SDK` auto-links `VeniumSDK64.lib` / `VeniumSDK32.lib` and runs against `bin/VeniumSDK64.dll` / `bin/VeniumSDK32.dll`.
  2. **Protected builds**: When `venium-cli.exe` packs the binary, it resolves every `VeniumSDK*.dll` import directly to the protected Venium runtime and strips `VeniumSDK*.dll` from the Import Table.
- **Deployment**: After packing, your protected EXE/DLL has **0 SDK DLL dependencies** (do not redistribute `VeniumSDK64.dll` or `VeniumSDK32.dll` to end users).

### Build Configuration Macros

| Macro | Effect |
| --- | --- |
| *(none)* or `VN_STATIC_SDK` | Static mode; auto-links `vn_sdk64.lib` or `vn_sdk32.lib`. Takes precedence over `VN_DYNAMIC_SDK` if both are defined. |
| `VN_DYNAMIC_SDK` | Imports `vn_*` symbols via `__declspec(dllimport)` and auto-links `VeniumSDK64.lib` / `VeniumSDK32.lib`. |
| `VN_NO_AUTOLINK` | Suppresses `#pragma comment(lib, ...)` so custom MSBuild / CMake link lines can specify libraries explicitly. |
| `VN_PLAIN` | Compiles out `.vnmmeta` sections, marker anchors, `VN_STR` encryption, `Sealed<T>`, MBA transforms, and `SealedState<T>` checks for uninstrumented builds. |
| `VN_BUILD_MAGIC=<uint32>` | Overrides the compile-time metadata magic across translation units (default deterministic value: `0x564E4D31u`). Must match across all `.obj` files if overridden. |

### MSVC `cl.exe` Examples

Zero-DLL markers build (x64):

```bat
cl /nologo /std:c++17 /O2 /EHsc /MT app.cpp ^
   /I "SDK\C\include" ^
   /Fe:app.exe ^
   /link /LIBPATH:"SDK\C\lib" /DYNAMICBASE
```

Dynamic Runtime SDK build (x64 & x86):

```bat
:: x64
cl /nologo /std:c++17 /O2 /EHsc /MD /DVN_DYNAMIC_SDK app.cpp ^
   /I "SDK\C\include" ^
   /Fe:app_x64.exe ^
   /link /LIBPATH:"SDK\C\lib" /DYNAMICBASE

:: x86 (with SafeSEH recommended)
cl /nologo /std:c++17 /O2 /EHsc /MD /DVN_DYNAMIC_SDK app.cpp ^
   /I "SDK\C\include" ^
   /Fe:app_x86.exe ^
   /link /LIBPATH:"SDK\C\lib" /DYNAMICBASE /SAFESEH
```

*(Copy `SDK\C\bin\VeniumSDK64.dll` or `VeniumSDK32.dll` next to the unprotected EXE only if you execute it before packing with `venium-cli.exe`.)*

### CMake Snippet

```cmake
cmake_minimum_required(VERSION 3.20)
project(MyApp LANGUAGES CXX)

set(VENIUM_SDK_DIR "${CMAKE_CURRENT_SOURCE_DIR}/SDK/C")

add_executable(MyApp src/main.cpp)
target_compile_features(MyApp PRIVATE cxx_std_17)
target_include_directories(MyApp PRIVATE "${VENIUM_SDK_DIR}/include")
target_compile_definitions(MyApp PRIVATE VN_DYNAMIC_SDK VN_NO_AUTOLINK)

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    target_link_libraries(MyApp PRIVATE "${VENIUM_SDK_DIR}/lib/VeniumSDK64.lib")
else()
    target_link_libraries(MyApp PRIVATE "${VENIUM_SDK_DIR}/lib/VeniumSDK32.lib")
    target_link_options(MyApp PRIVATE "/SAFESEH")
endif()
```

---

## 3. Compile-Time Markers & Code Hardening (`vn_markers.h`, C++14+)

`vn_markers.h` emits 64-byte CRC-protected metadata records into PE sections `.vnmmeta$a`, `.vnmmeta$m`, and `.vnmmeta$z`. During packing, `venium-cli.exe` reads those anchors, applies the requested protection pass, and strips `.vnmmeta` from the final binary. Multi-translation-unit builds are supported automatically.

### Protection Modes (`vn::Mode`)

| Enumerator | Value | Meaning |
| --- | --- | --- |
| `vn::Mode::None` | `0` | Marker anchor only (no transform) |
| `vn::Mode::Mutate` | `1` | Instruction/control-flow mutation |
| `vn::Mode::Virtualize` | `2` | Virtualized bytecode execution |
| `vn::Mode::Shield` | `3` | Shielded/hardened protection mode |

### Function-Level Markers

| Macro | Placement | Purpose |
| --- | --- | --- |
| `VN_PROTECTED_FN(mode, ret_sig)` | Function declaration prefix | Ensures `noinline` frame boundaries (`__declspec(noinline) ret_sig`) |
| `VN_MUTATE(fn)` | Namespace/file scope after `fn` | Marks `fn` for `vn::Mode::Mutate` |
| `VN_VM(fn)` | Namespace/file scope after `fn` | Marks `fn` for `vn::Mode::Virtualize` |
| `VN_SHIELD(fn)` | Namespace/file scope after `fn` | Marks `fn` for `vn::Mode::Shield` |
| `VN_PROTECT_FUNC(fn, mode)` | Inside a function body | Registers `fn` dynamically at compile time with explicit `vn::Mode` |

```cpp
VN_PROTECTED_FN(vn::Mode::Virtualize, uint32_t) CheckLicenseToken(uint32_t seed)
{
    return (seed * 0x45D9F3Bu) ^ 0xA5A55A5Au;
}
VN_VM(CheckLicenseToken);
```

### Scoped Region & Point Markers

| Macro | Purpose |
| --- | --- |
| `VN_SCOPE_ENTER(tag, mode)` / `VN_SCOPE_EXIT(tag)` | Marks a contiguous block inside a function with `vn::Mode` |
| `VN_VM_ENTER(tag)` / `VN_VM_EXIT(tag)` | Shorthand for `vn::Mode::Virtualize` region |
| `VN_SHIELD_ENTER(tag)` / `VN_SHIELD_EXIT(tag)` | Shorthand for `vn::Mode::Shield` region |
| `VN_POINT(tag)` | Emits an anchor checkpoint marker (`RecordKind::Point`) |

> **Pairing rules**:
> - Keep `VN_*_ENTER(tag)` and `VN_*_EXIT(tag)` in the **same function block** and with the same `tag`.
> - Ensure all control-flow paths between `ENTER` and `EXIT` pass cleanly through `EXIT` (avoid early `return`, `goto`, or throwing past `EXIT`).
> - Note: Under `VN_DYNAMIC_SDK`, C callers can also use `vn_region_enter*` / `vn_region_exit()`; for C++, prefer `vn_markers.h` compile-time markers.

### Compile-Time Encrypted Strings

| Macro | Lifetime & Safety |
| --- | --- |
| `VN_STR("literal")` | Decrypts two secret shares (`share_a_`, `share_b_`) onto a stack `ScopedPlain` temporary and returns `const char *`. Zeroes stack storage immediately at the end of the full-expression (`;`). **Do not save the returned pointer for later lines.** |
| `VN_STR_SCOPED("literal")` | Returns `ScopedPlain` (RAII movable handle with `.c_str()` / `operator const char *()`). Safe to hold in a `const auto` local variable across multiple statements; zeroes plaintext deterministically when leaving scope. |

```cpp
// Safe inline usage (full-expression lifetime):
OutputDebugStringA(VN_STR("Venium active"));

// Safe multi-line usage (RAII scope lifetime):
auto msg = VN_STR_SCOPED("AuthEndpoint:/v1/verify");
SendRequest(msg.c_str()); // scrubbed automatically on scope exit
```

### Sealed Stack/Member Values (`vn::Sealed<T>`)

Stores a non-pointer trivially copyable value (`sizeof(T) <= 64`) split across three keyed shares (`s0_`, `s1_`, `s2_`) with a 64-bit integrity canary and scrubs all shares on destruction.

```cpp
vn::Sealed<uint64_t> credits(100ULL);
credits.set(250ULL);

uint64_t current = 0;
if (credits.try_get(current)) {
    // integrity verified; current == 250ULL
}
```

### MBA Arithmetic & Control-Flow Flattening

- `vn::mba::add(a, b)`, `vn::mba::sub(a, b)`, `vn::mba::xor_op(a, b)`: Mixed Boolean-Arithmetic identities for integral types.
- `vn::opaque_true(seed)` / `vn::opaque_false(seed)`: Stack-entropy opaque predicates.
- `VN_FLATTEN_BEGIN(state_var, initial_state)` / `VN_FLATTEN_CASE(state_id)` / `VN_FLATTEN_NEXT(state_var, next_state)` / `VN_FLATTEN_EXIT()` / `VN_FLATTEN_END()`: XOR-masked dispatcher loop for control-flow flattening:

```cpp
int RunStateMachine(int input)
{
    int acc = input;
    VN_FLATTEN_BEGIN(st, 1)
        VN_FLATTEN_CASE(1)
            acc = vn::mba::add(acc, 10);
            VN_FLATTEN_NEXT(st, 2);
        VN_FLATTEN_CASE(2)
            acc = vn::mba::xor_op(acc, 0x33);
            VN_FLATTEN_EXIT();
    VN_FLATTEN_END()
    return acc;
}
```

---

## 4. C Runtime API (`vn_api.h`, C & C++)

All `vn_api.h` functions use `VN_CALL` (`__stdcall`) and require `-DVN_DYNAMIC_SDK` so `venium-cli.exe` binds their IAT entries directly into the live runtime during protection.

### Complete API Reference

| Category | Function Signature | Notes |
| --- | --- | --- |
| **Region** | `void VN_CALL vn_region_enter(const char *tag)` | Legacy/C default protected region enter |
| **Region** | `void VN_CALL vn_region_enter_vm(const char *tag)` | Marks dynamic region enter (VM mode) |
| **Region** | `void VN_CALL vn_region_enter_mutate(const char *tag)` | Marks dynamic region enter (Mutate mode) |
| **Region** | `void VN_CALL vn_region_enter_shield(const char *tag)` | Marks dynamic region enter (Shield mode) |
| **Region** | `void VN_CALL vn_region_exit(void)` | Closes matching `vn_region_enter*` block |
| **Status** | `bool VN_CALL vn_is_shielded(void)` | Returns `true` when executing inside a live Venium-protected image |
| **Anti-Debug** | `bool VN_CALL vn_check_debug(unsigned int scope)` | Probes user (`VN_DBG_USER = 0`) and kernel (`VN_DBG_KERNEL = 1`) debuggers |
| **Anti-VM** | `bool VN_CALL vn_check_sandbox(void)` | Queries runtime sandbox/virtualization detection |
| **Integrity** | `bool VN_CALL vn_verify_image(void)` | Verifies live PE/hook integrity in protected runtime |
| **Vault** | `bool VN_CALL vn_vault_bind(void *slot, unsigned int size, unsigned long long domain)` | Binds caller-owned state slot (`1 <= size <= 64`, `domain != 0`) |
| **Vault** | `bool VN_CALL vn_vault_load(const void *slot, void *out, unsigned int size, unsigned long long domain)` | Verifies & loads bound slot into `out` |
| **Vault** | `bool VN_CALL vn_vault_store(void *slot, const void *value, unsigned int size, unsigned long long domain)` | Updates bound slot and runtime verification tag |
| **Vault** | `bool VN_CALL vn_vault_unbind(void *slot, unsigned int size, unsigned long long domain)` | Unbinds caller slot cleanly before storage release |
| **Strings** | `const char * VN_CALL vn_str_reveal_a(const char *encoded)` | Reveals encoded ANSI string at runtime for C callers |
| **Strings** | `const wchar_t * VN_CALL vn_str_reveal_w(const wchar_t *encoded)` | Reveals encoded UTF-16 string at runtime for C callers |
| **Strings** | `bool VN_CALL vn_str_scrub(const void *revealed)` | Scrubs a pointer previously returned by a string or endpoint reveal call |
| **Endpoints** | `const char * VN_CALL vn_api_reveal_a(const char *endpoint)` | Reveals an ANSI endpoint after verifying the environment |
| **Endpoints** | `const wchar_t * VN_CALL vn_api_reveal_w(const wchar_t *endpoint)` | Reveals a UTF-16 endpoint after verifying the environment |
| **Integrity** | `bool VN_CALL vn_api_verify(void)` | Verifies debugger, image, hook, and network stack integrity |

### Unprotected Stub vs Protected Runtime Behavior

| API | Unprotected (`vn_sdk*.lib` or `VeniumSDK*.dll` pre-pack) | Protected Binary (built with `VN_DYNAMIC_SDK`) |
| --- | --- | --- |
| `vn_is_shielded()` | Returns `false` | Returns `true` |
| `vn_check_debug(scope)` | Checks `::IsDebuggerPresent() != FALSE` | Runs runtime debug probes for `VN_DBG_USER` / `VN_DBG_KERNEL` |
| `vn_check_sandbox()` | Returns `false` | Runs runtime environment/sandbox probes |
| `vn_verify_image()` | Returns `true` | Verifies runtime hooks & image integrity; returns `false` on tamper |
| `vn_vault_bind/store/load/unbind` | `bind/store/unbind` return `false`; `load` zeroes `out` (`<= 64` B) and returns `false` | Binds & integrity-tracks slot in Venium CodeVault |
| `vn_str_reveal_a/w` & `vn_str_scrub` | Returns input pointer unchanged; `scrub` returns `true` | Decrypts string via protected runtime and wipes buffer on `scrub` |
| `vn_api_reveal_a/w` & `vn_api_verify` | Reveal returns the input pointer and verify returns `true` | Verifies the environment before revealing endpoints |

---

## 5. Resident Tamper-Resistant State (`vn_state.h`, C++14+)

`vn_state.h` provides two RAII C++ wrappers for sensitive scalar/struct state (`std::is_trivially_copyable<T>::value`, non-pointer, `sizeof(T) <= 64` bytes).

### `vn::SealedState<T>` (Runtime-Bound Slot)

Wraps caller-owned memory (`static`/heap/struct member allocated outside vaulted code pages) and binds it to the Venium CodeVault via `vn_vault_*`:

- **Constraints**: `sizeof(T) <= 64`, `domain != 0`, requires `VN_DYNAMIC_SDK` + packed runtime (under `VN_PLAIN`, operates as a passthrough wrapper). Storage must stay alive until `release()` or destructor runs.

```cpp
struct AuthFlags {
    uint32_t tier;
    uint32_t session_id;
};

static AuthFlags g_auth_slot = {};
vn::SealedState<AuthFlags> g_auth_state(g_auth_slot, 0x4155544830303031ULL);

if (g_auth_state.bind()) {
    g_auth_state.write(AuthFlags{2u, 0x9912u});
    AuthFlags copy = {};
    if (g_auth_state.try_read(copy)) {
        // copy verified against CodeVault critical state tag
    }
    g_auth_state.release();
}
```

### `vn::VaultVar<T>` (Self-Contained 4-Page Guarded Arena)

Allocates an isolated 4-page virtual arena (`VirtualAlloc` + `VirtualLock`) structured as:

```text
[ Page 0: PAGE_NOACCESS ] [ Page 1: PAGE_READONLY + VirtualLock ] [ Page 2: PAGE_NOACCESS ] [ Page 3: Honey Page (WorkingSetEx) ]
```

- **Protection model**: Encrypts each `write()` with ChaCha20 + HMAC-SHA256 bound to `ProcessCookie`, `KUSER_SHARED_DATA`, monotonic sequence number, and active debugger checks (`ProcessDebugPort` / `ProcessDebugFlags`).
- **Integration**: Automatically binds a shadow verification token into `vn_vault_*` when `VN_DYNAMIC_SDK` and protected runtime are active, and works standalone in zero-DLL mode without needing `VN_DYNAMIC_SDK`.

```cpp
vn::VaultVar<uint64_t> secret_key(0x564E564152313031ULL);
if (secret_key.write(0xDEADBEEFCAFEBABEULL)) {
    uint64_t val = 0;
    if (secret_key.read(val)) {
        // val == 0xDEADBEEFCAFEBABEULL and no debugger/honey tamper detected
    }
}
secret_key.wipe(); // scrubs and releases the 4-page arena
```

---

## 6. Server-Keyed Zero-Offline-Key Vault (`vn_server_vault.h`, C++14+)

`vn_server_vault.h` implements a **zero-offline-key** model: **no decryption key is embedded anywhere in the PE on disk**. Pre-encrypted items compiled into the binary remain unreadable until your server (license API, authentication server, etc.) delivers the 256-bit key (`64` hex characters or `32` raw bytes) after successful login/authorization.

### Security Model & Lifecycle

1. **Cryptographic format**: Encrypt-then-MAC using RFC 8439 **ChaCha20** + **HMAC-SHA256** (`VENIUM-ENC-v1` / `VENIUM-MAC-v1` subkeys) domain-separated across `id`, `ItemKind`, 96-bit `nonce`, and byte length.
2. **In-RAM key sealing**: `UnlockFromHex(...)` / `UnlockFromBytes(...)` seals the 256-bit master key inside a 4-page guarded arena (`PAGE_NOACCESS` | `PAGE_READONLY` + `VirtualLock` | `PAGE_NOACCESS` | Honey Page) masked with `ProcessCookie`, `KUSER_SHARED_DATA`, `GetCurrentProcessId()`, and an HMAC integrity tag.
3. **Silent poisoning**: If `ProcessDebugPort`, `ProcessDebugFlags`, arena page permissions, or the honey page indicate tampering, unwrapping silently poisons the derived key so HMAC authentication rejects cleanly instead of crashing predictably at a check branch.
4. **RAII secret buffers**: Decrypted strings/blobs live in `vn::vault::SecretString` and `vn::vault::SecretBuffer`, both non-copyable RAII types that scrub memory on scope exit or `.Clear()`.

### Supported APIs & Macros

| Symbol | Description |
| --- | --- |
| `vn::vault::UnlockFromHex(const char *hex64)` | Trims whitespace, parses 64 hex chars, seals 32-byte key into arena |
| `vn::vault::UnlockFromHex(std::string &mutable_hex64)` | Same as above and immediately zero-wipes `mutable_hex64` |
| `vn::vault::UnlockFromBytes(const uint8_t key32[32])` | Seals raw 32-byte key directly |
| `vn::vault::IsUnlocked()` / `LockAndWipe()` | Checks lock state or wipes and releases the key arena |
| `vn::vault::EncryptWithKey(key32, id, kind, nonce12, plain, out)` | Helper to generate `EncryptedItem<N>` test/server blobs |
| `VN_SRV_STR(item)` | Opens `EncryptedItem<N>` (`ItemKind::String` or `ApiName`) -> `SecretString` |
| `VN_SRV_BLOB(item)` | Opens `EncryptedItem<N>` (`ItemKind::BinaryBlob`) -> `SecretBuffer` |
| `VN_SRV_DATA(item, out_var)` | Decrypts `ItemKind::StructData` directly into trivially copyable `out_var` |
| `VN_SRV_API(FnType, dll_item, fn_item)` | Dynamically resolves a Win32 API pointer using server-encrypted DLL & proc names |

```cpp
struct GameOffsets {
    uint32_t entity_list;
    uint32_t local_player;
};

// Populated ahead of time on build/server using the 32-byte server key:
extern const ::vn::vault::EncryptedItem<sizeof(GameOffsets)> kEncOffsets;
extern const ::vn::vault::EncryptedItem<23> kEncEndpoint;

void OnServerLogin(std::string &server_hex_key64)
{
    if (!vn::vault::UnlockFromHex(server_hex_key64)) {
        return; // server_hex_key64 is already zeroed
    }

    GameOffsets offsets{};
    if (VN_SRV_DATA(kEncOffsets, offsets)) {
        auto url = VN_SRV_STR(kEncEndpoint);
        if (url.valid()) {
            // Use offsets and url.c_str()
        }
    }

    vn::vault::LockAndWipe();
}
```

In the repository source tree, `tools/venium_keygen.py` generates 256-bit server keys (`genkey`), runs the RFC 8439 self-test (`selftest`), and generates `EncryptedItem<N>` headers (`header --spec <spec.json> --out <generated_secrets.hpp>`); note those generated headers include `"venium_server_vault.h"` (see `examples/venium_keyauth_example.cpp`), or you can switch the include/namespace to `vn_server_vault.h` and `vn::vault` when compiling solely against `SDK/C/include`.

---

## 7. Complete End-to-End Example & Protecting with `venium-cli.exe`

### Sample Program (`example.cpp`)

```cpp
#include <cstdio>
#include <cstdint>
#include <venium.h>

static uint32_t request_count = 0;

int main()
{
    if (!VN_GUARD())
        return 1;

    auto endpoint = VN_API_SCOPED("https://example.test/v1");
    if (!endpoint.ok())
        return 1;

    vn::GuardSlot<uint32_t> guarded(request_count, 0x1122334455667788ULL);
    uint32_t count = 0;
    if (!guarded.store(1u) || !guarded.load(count))
        return 1;

    std::printf("%s %s (%u)\n", VN_PACK_STR("Endpoint ready"), endpoint.c_str(), count);
    return 0;
}
```

### Build & Protect Commands (x64 & x86)

```bat
:: 1. Build with VN_DYNAMIC_SDK and emit a MAP for call-site resolution
cl /nologo /std:c++17 /O2 /EHsc /MD /DVN_DYNAMIC_SDK example.cpp ^
   /I "SDK\C\include" ^
   /Fe:example_in.exe ^
   /link /LIBPATH:"SDK\C\lib" /DYNAMICBASE /MAP

:: 2. Protect with venium-cli.exe (produces standalone binary with 0 VeniumSDK*.dll imports)
venium-cli.exe example_in.exe example_protected.exe
```

### `venium-cli.exe` Reference

```text
Usage: venium-cli.exe File [Output File] [-p|--project Project File] [-s|--script Script File] [-t|--tag Build Tag] [--vm-count <1..10>] [--runtime-dir <dir>] [--profile <file>] [--plain] [--sdk-dry-run] [--selftest] [-W|--strict-warnings] [--]
Exit codes: 0 completed, 1 failed, 2 output written before post-processing (OnBuildFinished) failed.
```

- `--sdk-dry-run`: Loads the PE target and verifies `.vnmmeta` SDK marker records (`[SDK-DRY-RUN] PASS`) without generating protected output.
- `--plain`: Strips image packing, encrypted pack, memory protection, and resource protection options for build-side comparison. (For C++ source builds without `.vnmmeta` markers or `VN_STR` transforms, compile with `-DVN_PLAIN`.)
- `--profile <file>`: Applies a protection profile file to discovered targets.
- `--selftest`: Runs built-in CLI verification (`[SELFTEST] PASS`).

### Recommended Compiler, Linker & Deployment Practices

- **Runtime CRT**: Supports both `/MT` (static CRT) and `/MD` (dynamic UCRT) for EXEs and DLLs.
- **ASLR & Exceptions**: Link EXEs/DLLs with `/DYNAMICBASE /FIXED:NO`; on x86 builds, enable `/SAFESEH`.
- **x64 Unwind & Metadata**: Multi-TU `.vnmmeta` sections and modern MSVC `/O2` shrink-wrapped `.pdata` chains are supported natively and stripped automatically during packing.
- **Authenticode Signing**: Sign protected binaries **after** `venium-cli.exe` finishes (Venium preserves `WIN_CERTIFICATE` / `DataDirectory[4]` validation boundaries for post-pack signing).
- **Redistribution**: Protected outputs contain embedded runtime support and **0 imports from `VeniumSDK64.dll` / `VeniumSDK32.dll`** — ship only your protected EXE/DLL.

---

## 8. Troubleshooting & FAQ

- **`vn_is_shielded()` returns `false` even after packing**
  Ensure your source compiled with `-DVN_DYNAMIC_SDK` (so calls go through `VeniumSDK64.lib`/`VeniumSDK32.lib` IAT entries rather than the inert static stub in `vn_sdk*.lib`) and that `VN_STATIC_SDK` / `VN_PLAIN` are not defined.
- **Garbage or empty string from `VN_STR("...")`**
  `VN_STR` returns a temporary `const char *` that is zero-wiped at the semicolon ending the expression. Store strings across multiple statements using `auto s = VN_STR_SCOPED("...");` instead.
- **`vn_vault_bind(...)` or `vn::SealedState<T>::bind()` returns `false`**
  Verify `1 <= sizeof(T) <= 64`, `domain != 0`, `slot` is in writable application data/heap (not vaulted code pages), and the binary was compiled with `-DVN_DYNAMIC_SDK` and packed.
- **Unprotected dev binary says `VeniumSDK64.dll` / `VeniumSDK32.dll` was not found**
  When testing **unpacked** binaries compiled with `-DVN_DYNAMIC_SDK`, place the matching DLL from `SDK\C\bin\` beside the executable or on `PATH`. Once packed with `venium-cli.exe`, the DLL is no longer required.
- **Multi-TU `.vnmmeta` builds**
  No extra flags are required: `vn_markers.h` uses a deterministic `0x564E4D31u` build magic and folds `__FILE__` into scoped pair IDs. If you define `-DVN_BUILD_MAGIC=...`, pass the same non-zero 32-bit value to every translation unit.
- **Validating `.vnmmeta` markers before packing**
  Run `venium-cli.exe your_app.exe --sdk-dry-run` to confirm the compiler parses `.vnmmeta` sentinels, region begin/end pairs, and record CRCs cleanly (`[SDK-DRY-RUN] PASS`).
- **Linking `vn_sdk64.lib` / `vn_sdk32.lib` on VS 2022 (`v143`)**
  Static SDK libs are built with whole-program optimization (`/GL`) disabled specifically to stay link-compatible across VS 2022 (`v143`) and VS 2026 (`v145`). If your build system overrides library paths via `VN_NO_AUTOLINK`, check that `SDK\C\lib` matches your architecture (`64` for x64, `32` for x86).
