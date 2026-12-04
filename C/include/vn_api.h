#pragma once
#ifndef VN_API_H
#define VN_API_H

#ifndef _WIN32
#error Venium SDK requires Windows.
#endif

#if !defined(__cplusplus)
#include <stdbool.h>
#endif
#include <wchar.h>

#if defined(VN_DYNAMIC_SDK) && !defined(VN_STATIC_SDK)
#define VN_IMPORT __declspec(dllimport)
#ifndef VN_NO_AUTOLINK
#ifdef _WIN64
#pragma comment(lib, "VeniumSDK64.lib")
#else
#pragma comment(lib, "VeniumSDK32.lib")
#endif
#endif
#else
#define VN_IMPORT
#ifndef VN_NO_AUTOLINK
#ifdef _WIN64
#pragma comment(lib, "vn_sdk64.lib")
#else
#pragma comment(lib, "vn_sdk32.lib")
#endif
#endif
#endif

#define VN_CALL __stdcall

#ifdef __cplusplus
extern "C" {
#endif

typedef enum vn_debug_scope {
	VN_DBG_USER   = 0u,
	VN_DBG_KERNEL = 1u
} vn_debug_scope_t;

// Code region protection markers (require VN_DYNAMIC_SDK when packing runtime stubs;
// prefer vn_markers.h macros such as VN_VM / VN_SHIELD / VN_SCOPE_ENTER for zero-DLL protection).
VN_IMPORT void VN_CALL vn_region_enter(const char *tag);
VN_IMPORT void VN_CALL vn_region_enter_vm(const char *tag);
VN_IMPORT void VN_CALL vn_region_enter_mutate(const char *tag);
VN_IMPORT void VN_CALL vn_region_enter_shield(const char *tag);
VN_IMPORT void VN_CALL vn_region_exit(void);

// Runtime telemetry & integrity status
VN_IMPORT bool VN_CALL vn_is_shielded(void);
VN_IMPORT bool VN_CALL vn_check_debug(unsigned int scope);
VN_IMPORT bool VN_CALL vn_check_sandbox(void);
VN_IMPORT bool VN_CALL vn_verify_image(void);

// Resident tamper-resistant state vault (1..64 bytes, nonzero domain)
VN_IMPORT bool VN_CALL vn_vault_bind(void *slot, unsigned int size, unsigned long long domain);
VN_IMPORT bool VN_CALL vn_vault_load(const void *slot, void *out, unsigned int size, unsigned long long domain);
VN_IMPORT bool VN_CALL vn_vault_store(void *slot, const void *value, unsigned int size, unsigned long long domain);
VN_IMPORT bool VN_CALL vn_vault_unbind(void *slot, unsigned int size, unsigned long long domain);

// Runtime string reveal helpers. Release a revealed pointer with vn_str_scrub.
VN_IMPORT const char * VN_CALL vn_str_reveal_a(const char *encoded);
VN_IMPORT const wchar_t * VN_CALL vn_str_reveal_w(const wchar_t *encoded);
VN_IMPORT bool VN_CALL vn_str_scrub(const void *revealed);

// Packer-assembled API / host / request transport guard:
// Strips literal from disk, auto-shields the calling function during packing,
// and verifies live image/hook/network-stack integrity before revealing.
VN_IMPORT const char * VN_CALL vn_api_reveal_a(const char *endpoint);
VN_IMPORT const wchar_t * VN_CALL vn_api_reveal_w(const wchar_t *endpoint);
VN_IMPORT bool VN_CALL vn_api_verify(void);

// Service-notification dialog (UTF-8 / UTF-16LE). Takes Win32 MB_* flags and returns a button ID or 0 on failure.
VN_IMPORT int VN_CALL vn_msgbox_a(const char *title, const char *message, unsigned int flags);
VN_IMPORT int VN_CALL vn_msgbox_w(const wchar_t *title, const wchar_t *message, unsigned int flags);

#ifdef __cplusplus
}
#endif

#endif // VN_API_H
