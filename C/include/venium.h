#pragma once

// Venium Unified C/C++ SDK
// Copyright 2026 Venium
//
// Includes:
// - Venium runtime / static C API (vn_api.h)
// - Zero-DLL compile-time markers & stack strings (vn_markers.h) [C++]
// - Resident tamper-resistant state wrapper (vn_state.h) [C++]
// - Server-keyed zero-offline-key vault (vn_server_vault.h) [C++]

#include "vn_api.h"

#ifdef __cplusplus
#include "vn_markers.h"
#include "vn_state.h"
#include "vn_server_vault.h"
#include <mutex>

namespace vn {

// Packer-assembled strings stay revealed for the lifetime of their scope guard.
class VN_NODISCARD PackStrA {
public:
	explicit PackStrA(const char *raw) noexcept : ptr_(::vn_str_reveal_a(raw)) {}
	PackStrA(PackStrA &&other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
	PackStrA(const PackStrA &) = delete;
	PackStrA &operator=(const PackStrA &) = delete;
	~PackStrA() noexcept { if (ptr_) ::vn_str_scrub(ptr_); }

	const char *c_str() const noexcept { return ptr_ ? ptr_ : ""; }
	operator const char *() const noexcept { return c_str(); }
	bool empty() const noexcept { return !ptr_ || ptr_[0] == '\0'; }

private:
	const char *ptr_;
};

class VN_NODISCARD PackStrW {
public:
	explicit PackStrW(const wchar_t *raw) noexcept : ptr_(::vn_str_reveal_w(raw)) {}
	PackStrW(PackStrW &&other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
	PackStrW(const PackStrW &) = delete;
	PackStrW &operator=(const PackStrW &) = delete;
	~PackStrW() noexcept { if (ptr_) ::vn_str_scrub(ptr_); }

	const wchar_t *c_str() const noexcept { return ptr_ ? ptr_ : L""; }
	operator const wchar_t *() const noexcept { return c_str(); }
	bool empty() const noexcept { return !ptr_ || ptr_[0] == L'\0'; }

private:
	const wchar_t *ptr_;
};

inline int MsgBoxA(const char *title, const char *message, unsigned int flags = 0u) noexcept {
	return ::vn_msgbox_a(title, message, flags);
}

inline int MsgBoxW(const wchar_t *title, const wchar_t *message, unsigned int flags = 0u) noexcept {
	return ::vn_msgbox_w(title, message, flags);
}

class VN_NODISCARD PackApiA {
public:
	explicit PackApiA(const char *endpoint) noexcept : ptr_(::vn_api_reveal_a(endpoint)) {}
	PackApiA(PackApiA &&other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
	PackApiA(const PackApiA &) = delete;
	PackApiA &operator=(const PackApiA &) = delete;
	~PackApiA() noexcept { if (ptr_) ::vn_str_scrub(ptr_); }

	const char *c_str() const noexcept { return ptr_ ? ptr_ : ""; }
	operator const char *() const noexcept { return c_str(); }
	bool ok() const noexcept { return ptr_ != nullptr && ptr_[0] != '\0'; }

private:
	const char *ptr_;
};

class VN_NODISCARD PackApiW {
public:
	explicit PackApiW(const wchar_t *endpoint) noexcept : ptr_(::vn_api_reveal_w(endpoint)) {}
	PackApiW(PackApiW &&other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
	PackApiW(const PackApiW &) = delete;
	PackApiW &operator=(const PackApiW &) = delete;
	~PackApiW() noexcept { if (ptr_) ::vn_str_scrub(ptr_); }

	const wchar_t *c_str() const noexcept { return ptr_ ? ptr_ : L""; }
	operator const wchar_t *() const noexcept { return c_str(); }
	bool ok() const noexcept { return ptr_ != nullptr && ptr_[0] != L'\0'; }

private:
	const wchar_t *ptr_;
};

template <typename T>
class GuardSlot {
	static_assert(std::is_trivially_copyable<T>::value && !std::is_pointer<T>::value && sizeof(T) <= 64,
		"GuardSlot requires a non-pointer trivially copyable type <= 64 bytes");
public:
	GuardSlot(T &slot, uint64_t domain) noexcept : slot_(slot), domain_(domain) {
		unsigned char initial[sizeof(T)];
		unsigned char masked[sizeof(T)];
		std::memcpy(initial, std::addressof(slot_), sizeof(T));
		const uint64_t next_nonce = MaskNext(masked, initial);
		std::memcpy(std::addressof(slot_), masked, sizeof(T));
		detail::SecureZero(initial, sizeof(initial));
		detail::SecureZero(masked, sizeof(masked));

		bound_ = ::vn_vault_bind(std::addressof(slot_), sizeof(T), domain_);
		fallback_ = !bound_ && !::vn_is_shielded();
		if (bound_ || fallback_) {
			nonce_ = next_nonce;
			ready_ = true;
		} else {
			detail::SecureZero(std::addressof(slot_), sizeof(T));
		}
	}
	GuardSlot(const GuardSlot &) = delete;
	GuardSlot &operator=(const GuardSlot &) = delete;
	~GuardSlot() noexcept { if (bound_) ::vn_vault_unbind(std::addressof(slot_), sizeof(T), domain_); }

	bool bound() const noexcept { return bound_; }
	bool ready() const noexcept {
		const std::lock_guard<std::mutex> lock(mutex_);
		return ready_;
	}
	bool store(const T &value) noexcept {
		if (!bound_ && !fallback_)
			return false;
		const std::lock_guard<std::mutex> lock(mutex_);
		unsigned char masked[sizeof(T)];
		const uint64_t next_nonce = MaskNext(masked,
			reinterpret_cast<const unsigned char *>(std::addressof(value)));

		bool stored = true;
		if (bound_)
			stored = ::vn_vault_store(std::addressof(slot_), masked, sizeof(T), domain_);
		else
			std::memcpy(std::addressof(slot_), masked, sizeof(T));
		detail::SecureZero(masked, sizeof(masked));
		if (stored) {
			nonce_ = next_nonce;
			ready_ = true;
		}
		return stored;
	}
	bool load(T &out) const noexcept {
		if (std::addressof(out) == std::addressof(slot_))
			return false;
		const std::lock_guard<std::mutex> lock(mutex_);
		if (!ready_)
			return false;
		unsigned char masked[sizeof(T)];
		bool loaded = true;
		if (bound_)
			loaded = ::vn_vault_load(std::addressof(slot_), masked, sizeof(T), domain_);
		else
			std::memcpy(masked, std::addressof(slot_), sizeof(T));
		if (loaded)
			UnmaskBytes(reinterpret_cast<unsigned char *>(std::addressof(out)), masked, nonce_);
		detail::SecureZero(masked, sizeof(masked));
		return loaded;
	}

private:
	uint64_t MaskNext(unsigned char *out, const unsigned char *in) const noexcept {
		uint64_t nonce = detail::Mix64(nonce_ ^ domain_
			^ reinterpret_cast<uintptr_t>(std::addressof(slot_)) ^ 0x9E3779B97F4A7C15ULL);
		// Ensure masked storage strictly differs from plaintext input.
		while (!nonce || nonce == nonce_ || !MaskBytes(out, in, nonce))
			++nonce;
		return nonce;
	}

	bool MaskBytes(unsigned char *out, const unsigned char *in, uint64_t nonce) const noexcept {
		uint8_t diff = 0u;
		for (size_t i = 0; i < sizeof(T); ++i) {
			const uint64_t k = detail::Mix64(nonce ^ domain_ ^ (i * 0x517CC1B727220A95ULL));
			const uint8_t a0 = static_cast<uint8_t>(k & 0xFFu);
			const uint8_t a1 = static_cast<uint8_t>(((k >> 8) & 0xFFu) | 1u);
			const uint8_t a2 = static_cast<uint8_t>((k >> 16) & 0xFEu);
			const uint8_t a3 = static_cast<uint8_t>((k >> 24) & 0xFEu);
			const unsigned rot = static_cast<unsigned>(((k >> 32) % 7u) + 1u);
			const uint8_t x = static_cast<uint8_t>(in[i]);
			const uint8_t y = detail::Rotl8(detail::PermPolyEval<uint8_t>(x, a0, a1, a2, a3), rot);
			out[i] = static_cast<unsigned char>(y);
			diff |= static_cast<uint8_t>(x ^ y);
		}
		return diff != 0u;
	}

	void UnmaskBytes(unsigned char *out, const unsigned char *in, uint64_t nonce) const noexcept {
		for (size_t i = 0; i < sizeof(T); ++i) {
			const uint64_t k = detail::Mix64(nonce ^ domain_ ^ (i * 0x517CC1B727220A95ULL));
			const uint8_t a0 = static_cast<uint8_t>(k & 0xFFu);
			const uint8_t a1 = static_cast<uint8_t>(((k >> 8) & 0xFFu) | 1u);
			const uint8_t a2 = static_cast<uint8_t>((k >> 16) & 0xFEu);
			const uint8_t a3 = static_cast<uint8_t>((k >> 24) & 0xFEu);
			const unsigned rot = static_cast<unsigned>(((k >> 32) % 7u) + 1u);
			const uint8_t y = detail::Rotr8(static_cast<uint8_t>(in[i]), rot);
			out[i] = static_cast<unsigned char>(detail::PermPolyInv<uint8_t>(y, a0, a1, a2, a3));
		}
	}

	T &slot_;
	const uint64_t domain_;
	bool bound_ = false;
	bool fallback_ = false;
	mutable std::mutex mutex_;
	uint64_t nonce_ = 0;
	bool ready_ = false;
};

class ScopeZone {
public:
	explicit ScopeZone(const char *tag) noexcept { ::vn_region_enter_shield(tag); }
	ScopeZone(const ScopeZone &) = delete;
	ScopeZone &operator=(const ScopeZone &) = delete;
	~ScopeZone() noexcept { ::vn_region_exit(); }
};

inline bool VerifyEnvironment(bool reject_virtual_machine = false) noexcept
{
	if (reject_virtual_machine && ::vn_check_sandbox())
		return false;
	if (::vn_is_shielded())
		return ::vn_api_verify();
	return !::vn_check_debug(VN_DBG_USER) && ::vn_verify_image() && ::vn_api_verify();
}

} // namespace vn

// VN_PACK_STR and VN_PACK_WSTR return pointers valid through the full-expression.
// Keep the matching scoped owner (e.g. VN_PACK_STR_SCOPED) for later statements.
#define VN_PACK_STR(literal) (::vn::PackStrA((literal)).c_str())
#define VN_PACK_WSTR(literal) (::vn::PackStrW((literal)).c_str())
#define VN_PACK_STR_SCOPED(literal) (::vn::PackStrA((literal)))
#define VN_PACK_WSTR_SCOPED(literal) (::vn::PackStrW((literal)))
#define VN_MSGBOX_A(title_lit, msg_lit, flags) \
	(::vn::MsgBoxA(::vn::PackStrA((title_lit)).c_str(), ::vn::PackStrA((msg_lit)).c_str(), (flags)))
#define VN_MSGBOX_W(title_lit, msg_lit, flags) \
	(::vn::MsgBoxW(::vn::PackStrW((title_lit)).c_str(), ::vn::PackStrW((msg_lit)).c_str(), (flags)))
// VN_API and VN_WAPI return pointers valid through the full-expression.
// Keep a VN_API_SCOPED or VN_WAPI_SCOPED owner to use a pointer across statements.
#define VN_API(endpoint) (::vn::PackApiA((endpoint)).c_str())
#define VN_WAPI(endpoint) (::vn::PackApiW((endpoint)).c_str())
#define VN_API_SCOPED(endpoint) (::vn::PackApiA((endpoint)))
#define VN_WAPI_SCOPED(endpoint) (::vn::PackApiW((endpoint)))
// The packer selects the enclosing function for Shield when it can resolve the call.
#define VN_GUARD() (::vn_api_verify())
#define VN_CHECK_ENV() (::vn::VerifyEnvironment(false))
#define VN_CHECK_ENV_STRICT() (::vn::VerifyEnvironment(true))
#define VN_ZONE_LOCK(tag) ::vn_region_enter_shield((tag))
#define VN_ZONE_UNLOCK() ::vn_region_exit()
#ifndef VN_PP_CAT
#define VN_PP_CAT_IMPL(a, b) a##b
#define VN_PP_CAT(a, b) VN_PP_CAT_IMPL(a, b)
#endif
#define VN_SCOPE(tag) const ::vn::ScopeZone VN_PP_CAT(_vn_zone_, __LINE__)((tag))

#if defined(VN_DYNAMIC_SDK) && !defined(VN_STATIC_SDK) && !defined(VN_PLAIN)
#undef VN_STR
#undef VN_STR_SCOPED
// The pointer from VN_STR is valid through the full-expression. Retain VN_STR_SCOPED
// for access to the same buffer in later statements.
#define VN_STR(literal) VN_PACK_STR(literal)
#define VN_STR_SCOPED(literal) VN_PACK_STR_SCOPED(literal)
#endif
#endif
