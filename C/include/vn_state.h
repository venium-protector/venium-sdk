#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <type_traits>

#if !defined(_WIN32)
#error SealedState requires a native Windows executable target.
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#if defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
#include <immintrin.h>
#endif
#include "vn_server_vault.h"

#if !defined(VN_PLAIN)
#include "vn_api.h"
#endif

namespace vn {

namespace state_detail {

inline uint32_t Rotl32(uint32_t x, int n) noexcept {
	return (x << n) | (x >> (32 - n));
}

inline uint32_t Rotr32(uint32_t x, int n) noexcept {
#ifdef _MSC_VER
	return _rotr(x, n);
#else
	return (x >> n) | (x << (32 - n));
#endif
}

inline uint32_t LoadLe32(const uint8_t *p) noexcept {
	return static_cast<uint32_t>(p[0])
		| (static_cast<uint32_t>(p[1]) << 8)
		| (static_cast<uint32_t>(p[2]) << 16)
		| (static_cast<uint32_t>(p[3]) << 24);
}

inline void StoreLe32(uint8_t *p, uint32_t v) noexcept {
	p[0] = static_cast<uint8_t>(v & 0xFFu);
	p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
	p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
	p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline uint32_t LoadBe32(const uint8_t *p) noexcept {
#ifdef _MSC_VER
	uint32_t word;
	std::memcpy(&word, p, sizeof(word));
	return _byteswap_ulong(word);
#else
	return (static_cast<uint32_t>(p[0]) << 24)
		| (static_cast<uint32_t>(p[1]) << 16)
		| (static_cast<uint32_t>(p[2]) << 8)
		| static_cast<uint32_t>(p[3]);
#endif
}

inline void StoreBe32(uint8_t *p, uint32_t v) noexcept {
#ifdef _MSC_VER
	v = _byteswap_ulong(v);
	std::memcpy(p, &v, sizeof(v));
#else
	p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
	p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
	p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
	p[3] = static_cast<uint8_t>(v & 0xFFu);
#endif
}

inline void StoreLe64(uint8_t *p, uint64_t v) noexcept {
	StoreLe32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
	StoreLe32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

inline void SecureZero(void *ptr, size_t n) noexcept {
	if (!ptr || !n)
		return;
	volatile unsigned char *p = static_cast<volatile unsigned char *>(ptr);
	while (n && (reinterpret_cast<uintptr_t>(p) % alignof(uintptr_t))) {
		*p++ = 0;
		--n;
	}
	while (n >= sizeof(uintptr_t)) {
		*reinterpret_cast<volatile uintptr_t *>(p) = 0;
		p += sizeof(uintptr_t);
		n -= sizeof(uintptr_t);
	}
	while (n--) *p++ = 0;
}

inline bool ConstantTimeEqual32(const uint8_t a[32], const uint8_t b[32]) noexcept {
	uint8_t diff = 0u;
	for (size_t i = 0u; i < 32u; ++i)
		diff |= static_cast<uint8_t>(a[i] ^ b[i]);
	return diff == 0u;
}

inline uint64_t Mix64(uint64_t x) noexcept {
	x = (x ^ (x >> 30)) * 0xD6E8FEB86659FD93ULL;
	x = (x ^ (x >> 27)) * 0xA5A3564E27F88659ULL;
	return x ^ (x >> 31);
}

struct Sha256 {
	uint32_t state[8];
	uint64_t total_len;
	uint8_t buf[64];
	size_t buf_len;

	void Init() noexcept {
		state[0] = 0x6A09E667u; state[1] = 0xBB67AE85u;
		state[2] = 0x3C6EF372u; state[3] = 0xA54FF53Au;
		state[4] = 0x510E527Fu; state[5] = 0x9B05688Cu;
		state[6] = 0x1F83D9ABu; state[7] = 0x5BE0CD19u;
		total_len = 0u;
		buf_len = 0u;
	}

	template <size_t Slot>
	static uint32_t ExpandWord(uint32_t (&w)[16]) noexcept {
		const uint32_t x = w[(Slot + 1u) & 15u], y = w[(Slot + 14u) & 15u];
		return w[Slot] += (Rotr32(x, 7) ^ Rotr32(x, 18) ^ (x >> 3))
			+ w[(Slot + 9u) & 15u] + (Rotr32(y, 17) ^ Rotr32(y, 19) ^ (y >> 10));
	}

	static void Round(uint32_t a, uint32_t b, uint32_t c, uint32_t &d,
		uint32_t e, uint32_t f, uint32_t g, uint32_t &h, uint32_t kw) noexcept {
		const uint32_t t1 = h + (Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25))
			+ (g ^ (e & (f ^ g))) + kw;
		d += t1;
		h = t1 + (Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22))
			+ ((a & b) | (c & (a | b)));
	}

#if defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
	static bool HasShaExtensions() noexcept {
		static const bool supported = []() {
			int regs[4];
			__cpuid(regs, 0);
			if (regs[0] < 7) return false;
			__cpuid(regs, 1);
			if (!(regs[2] & (1 << 9))) return false; // SSSE3 byte shuffle and align.
			__cpuidex(regs, 7, 0);
			return (regs[1] & (1 << 29)) != 0; // SHA instructions use XMM registers.
		}();
		return supported;
	}

	// Keep this entry point ISA-isolated even under whole-program optimization.
#if defined(__clang__)
	__attribute__((target("sha,ssse3")))
#endif
	__declspec(noinline) void CompressSha(const uint8_t *block, const uint32_t *k) noexcept {
		const __m128i abcd = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i *>(state)), 0xb1);
		const __m128i efgh = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i *>(state + 4)), 0xb1);
		const __m128i initial_abef = _mm_unpacklo_epi64(efgh, abcd);
		const __m128i initial_cdgh = _mm_unpackhi_epi64(efgh, abcd);
		__m128i abef = initial_abef, cdgh = initial_cdgh;
		const __m128i swap = _mm_setr_epi8(3,2,1,0,7,6,5,4,11,10,9,8,15,14,13,12);
		__m128i w[4];
		for (size_t i = 0; i < 4; ++i)
			w[i] = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(block + i * 16)), swap);
#define VN_STATE_SHA4(I, GROUP) do { \
		const __m128i kw = _mm_add_epi32(w[I], _mm_loadu_si128(reinterpret_cast<const __m128i *>(k + (GROUP) + 4 * (I)))); \
		cdgh = _mm_sha256rnds2_epu32(cdgh, abef, kw); \
		abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(kw, 0x0e)); \
	} while (false)
		VN_STATE_SHA4(0, 0); VN_STATE_SHA4(1, 0); VN_STATE_SHA4(2, 0); VN_STATE_SHA4(3, 0);
		for (size_t group = 16; group < 64; group += 16) {
#define VN_STATE_SHA4_NEXT(I) do { \
			w[I] = _mm_sha256msg1_epu32(w[I], w[((I) + 1) & 3]); \
			w[I] = _mm_add_epi32(w[I], _mm_alignr_epi8(w[((I) + 3) & 3], w[((I) + 2) & 3], 4)); \
			w[I] = _mm_sha256msg2_epu32(w[I], w[((I) + 3) & 3]); \
			VN_STATE_SHA4(I, group); \
		} while (false)
			VN_STATE_SHA4_NEXT(0); VN_STATE_SHA4_NEXT(1); VN_STATE_SHA4_NEXT(2); VN_STATE_SHA4_NEXT(3);
#undef VN_STATE_SHA4_NEXT
		}
#undef VN_STATE_SHA4
		abef = _mm_add_epi32(abef, initial_abef);
		cdgh = _mm_add_epi32(cdgh, initial_cdgh);
		_mm_storeu_si128(reinterpret_cast<__m128i *>(state), _mm_shuffle_epi32(_mm_unpackhi_epi64(abef, cdgh), 0xb1));
		_mm_storeu_si128(reinterpret_cast<__m128i *>(state + 4), _mm_shuffle_epi32(_mm_unpacklo_epi64(abef, cdgh), 0xb1));
		SecureZero(w, sizeof(w));
	}
#endif

	static const uint32_t *RoundConstants() noexcept {
		static const uint32_t kK[64] = {
			0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
			0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
			0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
			0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
			0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
			0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
			0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
			0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
		};
		return kK;
	}

	void Compress(const uint8_t block[64]) noexcept {
#if defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
		if (HasShaExtensions()) {
			CompressSha(block, RoundConstants());
			return;
		}
#endif
		CompressPortable(block);
	}

	void CompressPortable(const uint8_t block[64]) noexcept {
		const uint32_t *kK = RoundConstants();
		// Rolling 16-word schedule: round i only needs words i-16 through i-1.
		uint32_t w[16];
		for (size_t i = 0u; i < 16u; ++i)
			w[i] = LoadBe32(block + i * 4u);
		uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
		uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
		// Rotating arguments leaves only d and h to update in each round.
#define VN_STATE_SHA_EIGHT(I, KW) \
		Round(a,b,c,d,e,f,g,h,KW(I));   Round(h,a,b,c,d,e,f,g,KW(I+1)); \
		Round(g,h,a,b,c,d,e,f,KW(I+2)); Round(f,g,h,a,b,c,d,e,KW(I+3)); \
		Round(e,f,g,h,a,b,c,d,KW(I+4)); Round(d,e,f,g,h,a,b,c,KW(I+5)); \
		Round(c,d,e,f,g,h,a,b,KW(I+6)); Round(b,c,d,e,f,g,h,a,KW(I+7))
#define VN_STATE_SHA_INPUT(I) (kK[I] + w[I])
		VN_STATE_SHA_EIGHT(0, VN_STATE_SHA_INPUT);
		VN_STATE_SHA_EIGHT(8, VN_STATE_SHA_INPUT);
#undef VN_STATE_SHA_INPUT
		for (size_t group = 16; group < 64; group += 16) {
#define VN_STATE_SHA_EXPAND(I) (kK[group + (I)] + ExpandWord<I>(w))
			VN_STATE_SHA_EIGHT(0, VN_STATE_SHA_EXPAND);
			VN_STATE_SHA_EIGHT(8, VN_STATE_SHA_EXPAND);
#undef VN_STATE_SHA_EXPAND
		}
#undef VN_STATE_SHA_EIGHT
		state[0] += a; state[1] += b; state[2] += c; state[3] += d;
		state[4] += e; state[5] += f; state[6] += g; state[7] += h;
		SecureZero(w, sizeof(w));
	}

	void Update(const uint8_t *data, size_t len) noexcept {
		if (!data || !len)
			return;
		total_len += len;
		if (buf_len > 0u) {
			const size_t space = 64u - buf_len;
			const size_t take = len < space ? len : space;
			std::memcpy(buf + buf_len, data, take);
			buf_len += take;
			data += take;
			len -= take;
			if (buf_len == 64u) {
				Compress(buf);
				buf_len = 0u;
			}
		}
		while (len >= 64u) {
			Compress(data);
			data += 64u;
			len -= 64u;
		}
		if (len > 0u) {
			std::memcpy(buf, data, len);
			buf_len = len;
		}
	}

	void FinishState(uint8_t out[32]) noexcept {
		for (size_t i = 0u; i < 8u; ++i)
			StoreBe32(out + i * 4u, state[i]);
		SecureZero(state, sizeof(state));
	}

	void Final(uint8_t out[32]) noexcept {
		const uint64_t bit_len = total_len * 8ULL;
		total_len += (buf_len < 56u ? 64u : 128u) - buf_len;
		buf[buf_len++] = 0x80;
		if (buf_len > 56u) {
			std::memset(buf + buf_len, 0, sizeof(buf) - buf_len);
			Compress(buf);
			buf_len = 0;
		}
		std::memset(buf + buf_len, 0, 56u - buf_len);
		StoreBe32(buf + 56u, static_cast<uint32_t>(bit_len >> 32));
		StoreBe32(buf + 60u, static_cast<uint32_t>(bit_len));
		Compress(buf);
		buf_len = 0;
		FinishState(out);
		SecureZero(buf, sizeof(buf));
	}
};

struct HmacSha256 {
	Sha256 inner;
	uint8_t opad[64];

	void Init(const uint8_t *key, size_t key_len) noexcept {
		uint8_t kblock[64] = {};
		if (key_len > 64u) {
			Sha256 kh;
			kh.Init();
			kh.Update(key, key_len);
			kh.Final(kblock);
		} else if (key_len > 0u) {
			std::memcpy(kblock, key, key_len);
		}
		uint8_t ipad[64];
		for (size_t i = 0u; i < 64u; ++i) {
			ipad[i] = static_cast<uint8_t>(kblock[i] ^ 0x36u);
			opad[i] = static_cast<uint8_t>(kblock[i] ^ 0x5Cu);
		}
		inner.Init();
		inner.Update(ipad, 64u);
		SecureZero(kblock, sizeof(kblock));
		SecureZero(ipad, sizeof(ipad));
	}

	void Update(const uint8_t *data, size_t len) noexcept {
		inner.Update(data, len);
	}

	void Final(uint8_t out[32]) noexcept {
		uint8_t inner_hash[32];
		inner.Final(inner_hash);
		Sha256 outer;
		outer.Init();
		outer.Update(opad, 64u);
		outer.Update(inner_hash, 32u);
		outer.Final(out);
		SecureZero(inner_hash, sizeof(inner_hash));
		SecureZero(opad, sizeof(opad));
	}
};

inline void HashPaddedKeyWithTwoMessages(const uint8_t master[32], uint8_t pad_byte,
	const uint8_t *first_message, size_t first_size, uint8_t first_digest[32],
	const uint8_t *second_message, size_t second_size, uint8_t second_digest[32]) noexcept {
	uint8_t pad[64];
	std::memset(pad, pad_byte, sizeof(pad));
	for (size_t i = 0u; i < 32u; ++i)
		pad[i] ^= master[i];
	Sha256 first;
	first.Init();
	first.Compress(pad);
	Sha256 second;
	std::memcpy(second.state, first.state, sizeof(first.state));
	// Both key-derivation labels (or both inner digests) fit in one final block
	// and share its padding. Reuse that block for the two independent hashes.
	if (first_size == second_size && first_size <= 55u && (!first_size || (first_message && second_message))) {
		std::memset(pad, 0, sizeof(pad));
		pad[first_size] = 0x80;
		StoreBe32(pad + 60, static_cast<uint32_t>((sizeof(pad) + first_size) * 8u));
		if (first_size) std::memcpy(pad, first_message, first_size);
		first.Compress(pad);
		first.FinishState(first_digest);
		if (second_size) std::memcpy(pad, second_message, second_size);
		second.Compress(pad);
		second.FinishState(second_digest);
		SecureZero(pad, sizeof(pad));
		return;
	}
	SecureZero(pad, sizeof(pad));
	first.total_len = second.total_len = sizeof(pad);
	second.buf_len = 0;
	first.Update(first_message, first_size);
	first.Final(first_digest);
	second.Update(second_message, second_size);
	second.Final(second_digest);
}

inline void ChaChaQuarterRound(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d) noexcept {
	a += b; d ^= a; d = Rotl32(d, 16);
	c += d; b ^= c; b = Rotl32(b, 12);
	a += b; d ^= a; d = Rotl32(d, 8);
	c += d; b ^= c; b = Rotl32(b, 7);
}

inline void ChaCha20Xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
	const uint8_t *in, uint8_t *out, size_t len) noexcept {
	uint32_t state[16] = {
		0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u,
		LoadLe32(key + 0),  LoadLe32(key + 4),  LoadLe32(key + 8),  LoadLe32(key + 12),
		LoadLe32(key + 16), LoadLe32(key + 20), LoadLe32(key + 24), LoadLe32(key + 28),
		counter,
		LoadLe32(nonce + 0), LoadLe32(nonce + 4), LoadLe32(nonce + 8)
	};
	uint32_t w[16] = {};
	uint8_t ks[64] = {};
	size_t off = 0u;
	while (off < len) {
		std::memcpy(w, state, sizeof(w));
		for (int r = 0; r < 10; ++r) {
			ChaChaQuarterRound(w[0], w[4], w[8],  w[12]);
			ChaChaQuarterRound(w[1], w[5], w[9],  w[13]);
			ChaChaQuarterRound(w[2], w[6], w[10], w[14]);
			ChaChaQuarterRound(w[3], w[7], w[11], w[15]);
			ChaChaQuarterRound(w[0], w[5], w[10], w[15]);
			ChaChaQuarterRound(w[1], w[6], w[11], w[12]);
			ChaChaQuarterRound(w[2], w[7], w[8],  w[13]);
			ChaChaQuarterRound(w[3], w[4], w[9],  w[14]);
		}
		for (size_t i = 0u; i < 16u; ++i)
			StoreLe32(ks + i * 4u, w[i] + state[i]);
		const size_t take = (len - off) < 64u ? (len - off) : 64u;
		const uint8_t *src = in + off;
		uint8_t *dst = out + off;
		size_t i = 0u;
		for (; i + sizeof(uint64_t) <= take; i += sizeof(uint64_t)) {
			uint64_t a = 0u, b = 0u;
			std::memcpy(&a, src + i, sizeof(a));
			std::memcpy(&b, ks + i, sizeof(b));
			a ^= b;
			std::memcpy(dst + i, &a, sizeof(a));
		}
		for (; i < take; ++i)
			dst[i] = static_cast<uint8_t>(src[i] ^ ks[i]);
		++state[12];
		off += take;
	}
	SecureZero(w, sizeof(w));
	SecureZero(ks, sizeof(ks));
	SecureZero(state, sizeof(state));
}

typedef LONG (NTAPI *tNtQip)(HANDLE, ULONG, PVOID, ULONG, PULONG);

inline uintptr_t DeriveNtProcMask(const volatile void *slot, uint64_t tag) noexcept {
	volatile uintptr_t kuser_base = 0x7FFE0000u;
	const uint32_t kuser_cookie = *reinterpret_cast<const volatile uint32_t *>(kuser_base + 0x330u);
	return static_cast<uintptr_t>(Mix64(
		static_cast<uint64_t>(reinterpret_cast<uintptr_t>(slot))
		^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 21)
		^ (static_cast<uint64_t>(kuser_cookie) << 3)
		^ tag));
}

inline HMODULE FindNtdllModule() noexcept {
	static volatile PVOID s_masked_ntdll = nullptr;
	const uintptr_t mask = DeriveNtProcMask(&s_masked_ntdll, 0x564E4E54444C4C31ULL);
	PVOID enc = ::InterlockedCompareExchangePointer(&s_masked_ntdll, nullptr, nullptr);
	if (enc)
		return reinterpret_cast<HMODULE>(reinterpret_cast<uintptr_t>(enc) ^ mask);
	static const wchar_t kNt[] = { L'n',L't',L'd',L'l',L'l',L'.',L'd',L'l',L'l',0 };
	HMODULE mod = ::GetModuleHandleW(kNt);
	if (mod) {
		const uintptr_t encoded = reinterpret_cast<uintptr_t>(mod) ^ mask;
		if (encoded != 0u)
			::InterlockedCompareExchangePointer(&s_masked_ntdll, reinterpret_cast<PVOID>(encoded), nullptr);
	}
	return mod;
}

inline tNtQip ResolveNtQueryInformationProcess() noexcept {
	static volatile PVOID s_masked_qip = nullptr;
	const uintptr_t mask = DeriveNtProcMask(&s_masked_qip, 0x564E4E5451495033ULL);
	PVOID enc = ::InterlockedCompareExchangePointer(&s_masked_qip, nullptr, nullptr);
	if (enc)
		return reinterpret_cast<tNtQip>(reinterpret_cast<uintptr_t>(enc) ^ mask);
	HMODULE ntdll = FindNtdllModule();
	if (!ntdll)
		return nullptr;
	char fn[26] = {
		'N','t','Q','u','e','r','y','I','n','f','o','r','m','a','t','i','o','n','P','r','o','c','e','s','s',0
	};
	auto qip = reinterpret_cast<tNtQip>(::GetProcAddress(ntdll, fn));
	SecureZero(fn, sizeof(fn));
	if (qip) {
		const uintptr_t encoded = reinterpret_cast<uintptr_t>(qip) ^ mask;
		if (encoded != 0u)
			::InterlockedCompareExchangePointer(&s_masked_qip, reinterpret_cast<PVOID>(encoded), nullptr);
	}
	return qip;
}

using NtQueryVirtualMemoryFn = LONG (NTAPI *)(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);

inline NtQueryVirtualMemoryFn ResolveNtQueryVirtualMemory() noexcept {
	static volatile PVOID masked_query = nullptr;
	const uintptr_t mask = DeriveNtProcMask(&masked_query, 0x564E4E5451564D31ULL);
	const PVOID encoded = ::InterlockedCompareExchangePointer(&masked_query, nullptr, nullptr);
	if (encoded)
		return reinterpret_cast<NtQueryVirtualMemoryFn>(reinterpret_cast<uintptr_t>(encoded) ^ mask);
	const HMODULE ntdll = FindNtdllModule();
	if (!ntdll) return nullptr;
	char fn[21] = {
		'N','t','Q','u','e','r','y','V','i','r','t','u','a','l','M','e','m','o','r','y',0
	};
	const uintptr_t address = reinterpret_cast<uintptr_t>(::GetProcAddress(ntdll, fn));
	SecureZero(fn, sizeof(fn));
	if (address && (address ^ mask))
		::InterlockedCompareExchangePointer(&masked_query, reinterpret_cast<PVOID>(address ^ mask), nullptr);
	return reinterpret_cast<NtQueryVirtualMemoryFn>(address);
}

inline uintptr_t RotlPtr(uintptr_t x, unsigned r) noexcept {
	constexpr unsigned kBits = static_cast<unsigned>(sizeof(uintptr_t) * 8u);
	const unsigned s = r & (kBits - 1u);
	return s ? ((x << s) | (x >> (kBits - s))) : x;
}

inline uintptr_t RotrPtr(uintptr_t x, unsigned r) noexcept {
	constexpr unsigned kBits = static_cast<unsigned>(sizeof(uintptr_t) * 8u);
	const unsigned s = r & (kBits - 1u);
	return s ? ((x >> s) | (x << (kBits - s))) : x;
}

template <typename U>
constexpr U MulModState(U a, U b) noexcept {
	static_assert(std::is_unsigned<U>::value && !std::is_same<U, bool>::value,
		"MulModState requires non-bool unsigned integer");
	using W = typename std::conditional<(sizeof(U) < sizeof(unsigned)), unsigned, U>::type;
	return static_cast<U>(static_cast<W>(a) * static_cast<W>(b));
}

template <typename U>
constexpr U ModInvOddState(U a) noexcept {
	U odd_a = static_cast<U>(a | static_cast<U>(1u));
	U x = odd_a;
	// Every odd square is 1 mod 8. Each Newton step doubles the precision.
	constexpr int kIters = sizeof(U) <= 1u ? 2 : sizeof(U) <= 2u ? 3 : sizeof(U) <= 4u ? 4 : 5;
	for (int iter = 0; iter < kIters; ++iter)
		x = MulModState<U>(x, static_cast<U>(static_cast<U>(2u) - MulModState<U>(odd_a, x)));
	return x;
}

template <typename U>
constexpr U PermPolyEvalState(U x, U a0, U a1, U a2, U a3) noexcept {
	const U c1 = static_cast<U>(a1 | static_cast<U>(1u));
	const U c2 = static_cast<U>(a2 & static_cast<U>(~static_cast<U>(1u)));
	const U c3 = static_cast<U>(a3 & static_cast<U>(~static_cast<U>(1u)));
	const U t1 = static_cast<U>(c2 + MulModState<U>(c3, x));
	const U t2 = static_cast<U>(c1 + MulModState<U>(t1, x));
	return static_cast<U>(a0 + MulModState<U>(t2, x));
}

template <typename U>
constexpr U PermPolyInvState(U y, U a0, U a1, U a2, U a3) noexcept {
	const U c1 = static_cast<U>(a1 | static_cast<U>(1u));
	const U c2 = static_cast<U>(a2 & static_cast<U>(~static_cast<U>(1u)));
	const U c3 = static_cast<U>(a3 & static_cast<U>(~static_cast<U>(1u)));
	U x = static_cast<U>(y - a0);
	constexpr int kIters = sizeof(U) <= 1u ? 3 : sizeof(U) <= 2u ? 4 : sizeof(U) <= 4u ? 5 : 6;
	for (int iter = 0; iter < kIters; ++iter) {
		const U fx = static_cast<U>(PermPolyEvalState<U>(x, a0, c1, c2, c3) - y);
		const U d2 = MulModState<U>(static_cast<U>(2u), c2);
		const U d3 = MulModState<U>(static_cast<U>(3u), c3);
		const U dfx = static_cast<U>(c1 + MulModState<U>(x, static_cast<U>(d2 + MulModState<U>(d3, x))));
		x = static_cast<U>(x - MulModState<U>(fx, ModInvOddState<U>(dfx)));
	}
	return x;
}

// The coefficients supplied by UnwhitenVaultBytes already have odd/even/even parity.
inline uint8_t PermPolyInvByte(uint8_t y, uint8_t a0, uint8_t c1, uint8_t c2, uint8_t c3) noexcept {
	const auto error = [=](uint32_t x) {
		return a0 + x * (c1 + x * (c2 + x * c3)) - y;
	};
	// Starting at the low bit of z, all its positive powers equal that bit.
	// The first Newton lift thus reduces to this product modulo four.
	const uint32_t z = static_cast<uint32_t>(y) - a0;
	uint32_t x = (z * (2u - c1 - c2 - c3)) & 3u;
	// At precision k, error already contains k zero bits, so the reciprocal
	// needs only k bits. For k = 2, d^-1 = d = c1 + c3*x mod 4.
	x = (x - error(x) * (c1 + c3 * x)) & 15u;
	const uint32_t d = c1 + x * (2u * c2 + x * (3u * c3));
	// For k = 4, d's reciprocal differs from d in bit 3 exactly when d mod 8 is 3 or 5.
	const uint32_t inv = d ^ (((d << 2) ^ (d << 1)) & 8u);
	return static_cast<uint8_t>((x - error(x) * inv) & 0xffu);
}

inline uintptr_t DeriveArenaPtrMask(const volatile void *slot, uint64_t salt) noexcept {
	return static_cast<uintptr_t>(Mix64(
		static_cast<uint64_t>(reinterpret_cast<uintptr_t>(slot))
		^ salt
		^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 19)
		^ 0x7E4B91C305286DF4ULL));
}

inline void DeriveArenaPtrParams(const volatile void *slot, uint64_t salt,
	uintptr_t &mask, uintptr_t &mul, uintptr_t &bias, unsigned &rot) noexcept {
	const uint64_t h0 = Mix64(
		static_cast<uint64_t>(reinterpret_cast<uintptr_t>(slot))
		^ salt
		^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 19)
		^ 0x7E4B91C305286DF4ULL);
	const uint64_t h1 = Mix64(h0 ^ 0x517CC1B727220A95ULL);
	mask = static_cast<uintptr_t>(h0);
	mul = static_cast<uintptr_t>(h1) | static_cast<uintptr_t>(1u);
	bias = static_cast<uintptr_t>(Mix64(h1 ^ salt ^ 0x3C3CA5A55A5AC3C3ULL));
	rot = static_cast<unsigned>(((h0 >> 5) % (sizeof(uintptr_t) * 8u - 1u)) + 1u);
}

inline uintptr_t ArenaPtrForward(uintptr_t v, uintptr_t mask, uintptr_t mul, uintptr_t bias, unsigned rot) noexcept {
	return static_cast<uintptr_t>(RotlPtr(v ^ mask, rot) * mul + bias);
}

inline uintptr_t ArenaPtrInverse(uintptr_t enc, uintptr_t mask, uintptr_t mul, uintptr_t bias, unsigned rot) noexcept {
	const uintptr_t inv_mul = ModInvOddState<uintptr_t>(mul);
	return RotrPtr(static_cast<uintptr_t>((enc - bias) * inv_mul), rot) ^ mask;
}

inline uintptr_t EncodeArenaPtr(const void *ptr, const volatile void *slot, uint64_t salt) noexcept {
	if (!ptr)
		return 0u;
	uintptr_t mask = 0u, mul = 1u, bias = 0u;
	unsigned rot = 1u;
	DeriveArenaPtrParams(slot, salt, mask, mul, bias, rot);
	const uintptr_t raw = reinterpret_cast<uintptr_t>(ptr);
	const uintptr_t y = ArenaPtrForward(raw, mask, mul, bias, rot);
	return (y == 0u) ? ArenaPtrForward(0u, mask, mul, bias, rot) : y;
}

inline uint8_t *DecodeArenaPtr(uintptr_t enc, const volatile void *slot, uint64_t salt) noexcept {
	if (!enc)
		return nullptr;
	uintptr_t mask = 0u, mul = 1u, bias = 0u;
	unsigned rot = 1u;
	DeriveArenaPtrParams(slot, salt, mask, mul, bias, rot);
	const uintptr_t z = ArenaPtrForward(0u, mask, mul, bias, rot);
	const uintptr_t target = (enc == z) ? 0u : enc;
	return reinterpret_cast<uint8_t *>(ArenaPtrInverse(target, mask, mul, bias, rot));
}

inline uint64_t EncodeSeqCounter(uint64_t seq, uint64_t salt, uint64_t domain) noexcept {
	const uint64_t a0 = Mix64(salt ^ domain ^ 0x243F6A8885A308D3ULL);
	const uint64_t a1 = Mix64(salt ^ 0x13198A2E03707344ULL) | 1ULL;
	const uint64_t a2 = Mix64(domain ^ 0xA4093822299F31D0ULL) & ~1ULL;
	const uint64_t a3 = Mix64(salt ^ domain ^ 0x082EFA98EC4E6C89ULL) & ~1ULL;
	return PermPolyEvalState<uint64_t>(seq, a0, a1, a2, a3);
}

inline uint64_t DecodeSeqCounter(uint64_t enc, uint64_t salt, uint64_t domain) noexcept {
	const uint64_t a0 = Mix64(salt ^ domain ^ 0x243F6A8885A308D3ULL);
	const uint64_t a1 = Mix64(salt ^ 0x13198A2E03707344ULL) | 1ULL;
	const uint64_t a2 = Mix64(domain ^ 0xA4093822299F31D0ULL) & ~1ULL;
	const uint64_t a3 = Mix64(salt ^ domain ^ 0x082EFA98EC4E6C89ULL) & ~1ULL;
	return PermPolyInvState<uint64_t>(enc, a0, a1, a2, a3);
}

// Reserve a unique encryption sequence even if resealing or committing the shadow later fails.
inline bool AdvanceHighWaterSeq(uint64_t committed, uint64_t &high_water, uint64_t &next) noexcept {
	const uint64_t base = committed > high_water ? committed : high_water;
	if (base == UINT64_MAX) return false;
	next = base + 1ULL;
	high_water = next;
	return true;
}

inline void WhitenVaultBytes(uint8_t *buf, size_t len, uint64_t domain, uint64_t salt, uint64_t seq) noexcept {
	for (size_t i = 0u; i < len; ++i) {
		const uint64_t k = Mix64(domain ^ salt ^ (seq * 0x9E3779B97F4A7C15ULL) ^ (static_cast<uint64_t>(i) * 0xBF58476D1CE4E5B9ULL));
		const uint8_t a0 = static_cast<uint8_t>(k & 0xFFu);
		const uint8_t a1 = static_cast<uint8_t>(((k >> 8) & 0xFFu) | 1u);
		const uint8_t a2 = static_cast<uint8_t>((k >> 16) & 0xFEu);
		const uint8_t a3 = static_cast<uint8_t>((k >> 24) & 0xFEu);
		buf[i] = PermPolyEvalState<uint8_t>(buf[i], a0, a1, a2, a3);
	}
}

inline void UnwhitenVaultBytes(uint8_t *buf, size_t len, uint64_t domain, uint64_t salt, uint64_t seq) noexcept {
	for (size_t i = 0u; i < len; ++i) {
		const uint64_t k = Mix64(domain ^ salt ^ (seq * 0x9E3779B97F4A7C15ULL) ^ (static_cast<uint64_t>(i) * 0xBF58476D1CE4E5B9ULL));
		const uint8_t a0 = static_cast<uint8_t>(k & 0xFFu);
		const uint8_t a1 = static_cast<uint8_t>(((k >> 8) & 0xFFu) | 1u);
		const uint8_t a2 = static_cast<uint8_t>((k >> 16) & 0xFEu);
		const uint8_t a3 = static_cast<uint8_t>((k >> 24) & 0xFEu);
		buf[i] = PermPolyInvByte(buf[i], a0, a1, a2, a3);
	}
}

inline void DeriveKeys(const void *page1, uint64_t domain, uint64_t salt, uint64_t seq,
	bool check_debug, uint8_t out_enc[32], uint8_t out_mac[32], bool &out_debug_hit) noexcept {
	out_debug_hit = false;
	uint64_t s0 = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(page1)) ^ domain ^ salt ^ 0x4E56415232303236ULL;
	uint64_t s1 = seq ^ 0x9B05688C2B3E6C1FULL ^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 17);
	volatile uintptr_t kuser_base = 0x7FFE0000u;
	s1 ^= static_cast<uint64_t>(*reinterpret_cast<const volatile uint32_t *>(kuser_base + 0x330u));

	tNtQip qip = ResolveNtQueryInformationProcess();
	if (qip) {
		const auto &identity = vault::detail::CachedProcessIdentity(qip);
		s0 ^= static_cast<uint64_t>(identity.cookie) << 32;
		s1 ^= identity.creation_time;
		if (check_debug) {
			const uint32_t status_bits = vault::detail::QueryCachedProcessStatus(qip);
			if ((status_bits & 1u) != 0u) {
				s0 ^= 0xDEADFA11D00DFEEDULL;
				out_debug_hit = true;
			}
			if ((status_bits & 2u) != 0u) {
				s1 ^= 0xBAD0DEADFACEB00CULL;
				out_debug_hit = true;
			}
		}
	}

	uint8_t master[32];
	for (size_t i = 0u; i < 4u; ++i)
		StoreLe64(master + i * 8u, Mix64(s0 ^ (s1 + static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL)));

	static const uint8_t kEncLbl[9] = { 'V','N','V','A','R','-','E','N','C' };
	static const uint8_t kMacLbl[9] = { 'V','N','V','A','R','-','M','A','C' };
	uint8_t inner_enc[32], inner_mac[32];
	HashPaddedKeyWithTwoMessages(master, 0x36u, kEncLbl, sizeof(kEncLbl), inner_enc,
		kMacLbl, sizeof(kMacLbl), inner_mac);
	HashPaddedKeyWithTwoMessages(master, 0x5Cu, inner_enc, sizeof(inner_enc), out_enc,
		inner_mac, sizeof(inner_mac), out_mac);
	SecureZero(inner_enc, sizeof(inner_enc));
	SecureZero(inner_mac, sizeof(inner_mac));
	SecureZero(master, sizeof(master));
}

template <size_t N>
struct VaultArenaRecord {
	uint64_t seq;
	uint8_t cipher[N];
	uint8_t tag[32];
};

inline void ComputeRecordTag(const uint8_t mac_key[32], uint64_t domain, uint64_t salt,
	uint64_t seq, uint64_t shadow_tok, const uint8_t *cipher, size_t len, uint8_t out_tag[32]) noexcept {
	uint8_t hdr[42] = { 'V','N','V','R','1', 0u };
	StoreLe64(hdr + 6, domain);
	StoreLe64(hdr + 14, salt);
	StoreLe64(hdr + 22, seq);
	StoreLe64(hdr + 30, shadow_tok);
	StoreLe32(hdr + 38, static_cast<uint32_t>(len));
	HmacSha256 hmac;
	hmac.Init(mac_key, 32u);
	hmac.Update(hdr, sizeof(hdr));
	if (len && cipher)
		hmac.Update(cipher, len);
	hmac.Final(out_tag);
	SecureZero(hdr, sizeof(hdr));
}

inline void BuildNonce(uint64_t seq, uint64_t salt, uint64_t domain, uint8_t out_nonce[12]) noexcept {
	StoreLe64(out_nonce, seq ^ salt);
	StoreLe32(out_nonce + 8, static_cast<uint32_t>(domain ^ (domain >> 32)));
}

inline void ReleaseVaultArena(uint8_t *arena, size_t clear_bytes) noexcept {
	if (!arena)
		return;
	uint8_t *page1 = arena + 4096u;
	MEMORY_BASIC_INFORMATION mbi = {};
	if (::VirtualQuery(page1, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT) {
		DWORD old_prot = 0;
		if (::VirtualProtect(page1, 4096u, PAGE_READWRITE, &old_prot)) {
			SecureZero(page1, clear_bytes);
		}
	}
	::VirtualFree(arena, 0u, MEM_RELEASE);
}

struct ArenaMutex : vault::detail::SessionRwLock {
	void lock_shared() noexcept { LockShared(); }
	void unlock_shared() noexcept { UnlockShared(); }
	void lock() noexcept { LockExclusive(); }
	void unlock() noexcept { UnlockExclusive(); }
};

} // namespace state_detail

// Typed handle to caller-owned resident memory guarded by the Venium vault.
// Register once after startup, retain storage until release(), and allocate
// slot storage outside pages managed by the on-demand code vault.
// Synchronize bind(), release(), and destruction with all access to this handle.
// With VN_PLAIN, also synchronize reads and writes to the slot.
template <typename T>
class SealedState {
public:
	static_assert(std::is_trivially_copyable<T>::value && !std::is_pointer<T>::value && sizeof(T) <= 64u,
		"SealedState requires a non-pointer trivially copyable type <= 64 bytes");

	SealedState(T &slot, uint64_t domain) noexcept
		: slot_(std::addressof(slot)), domain_(domain), bound_(false) {}
	SealedState(const SealedState &) = delete;
	SealedState &operator=(const SealedState &) = delete;
	SealedState(SealedState &&) = delete;
	SealedState &operator=(SealedState &&) = delete;

	~SealedState() noexcept { release(); }

	bool bind() noexcept {
		if (bound_ || domain_ == 0u)
			return false;
#if defined(VN_PLAIN)
		bound_ = true;
#else
		bound_ = vn_vault_bind(slot_, static_cast<unsigned int>(sizeof(T)), domain_);
#endif
		return bound_;
	}

	bool try_read(T &out) const noexcept {
		T *destination = std::addressof(out);
		if (destination == slot_)
			return false;
		out = T{};
		if (!bound_)
			return false;
#if defined(VN_PLAIN)
		out = *slot_;
		return true;
#else
		return vn_vault_load(slot_, destination, static_cast<unsigned int>(sizeof(T)), domain_);
#endif
	}

	bool write(const T &value) noexcept {
		if (!bound_)
			return false;
#if defined(VN_PLAIN)
		*slot_ = value;
		return true;
#else
		return vn_vault_store(slot_, std::addressof(value), static_cast<unsigned int>(sizeof(T)), domain_);
#endif
	}

	bool release() noexcept {
		if (!bound_)
			return false;
#if defined(VN_PLAIN)
		bound_ = false;
		return true;
#else
		const bool ok = vn_vault_unbind(slot_, static_cast<unsigned int>(sizeof(T)), domain_);
		bound_ = false;
		return ok;
#endif
	}

private:
	T *slot_;
	uint64_t domain_;
	bool bound_;
};

// Self-sealing typed variable with a read-only record between two inaccessible pages.
// Encrypted per-write with ProcessCookie + KUSER_SHARED_DATA + monotonic sequence + HMAC-SHA256,
// and coupled to Venium CodeVault shadow monitoring when runtime protection is active.
template <typename T>
class VaultVar {
public:
	static_assert(std::is_trivially_copyable<T>::value && !std::is_pointer<T>::value && sizeof(T) <= 64u,
		"VaultVar requires a non-pointer trivially copyable type <= 64 bytes");

	explicit VaultVar(uint64_t domain = 0x564E564152313031ULL) noexcept
		: domain_(domain ? domain : 0x564E564152313031ULL)
		, instance_salt_(0ULL)
		, seq_xor_(0ULL)
		, seq_high_water_(0ULL)
		, arena_enc_(0u)
		, shadow_token_(0ULL)
		, shadow_domain_(0ULL)
		, armed_(false)
		, shadow_bound_(false) {
		instance_salt_ = state_detail::Mix64(
			static_cast<uint64_t>(__rdtsc())
			^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this))
			^ domain_
			^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 23));
		if (instance_salt_ == 0ULL)
			instance_salt_ = 0x9E3779B97F4A7C15ULL;
		shadow_domain_ = state_detail::Mix64(domain_ ^ instance_salt_ ^ 0xD6E8FEB86659FD93ULL);
		if (shadow_domain_ == 0ULL)
			shadow_domain_ = 0x517CC1B727220A95ULL;
		seq_xor_ = state_detail::EncodeSeqCounter(0ULL, instance_salt_, domain_);
		allocate_arena();
	}

	VaultVar(const VaultVar &) = delete;
	VaultVar &operator=(const VaultVar &) = delete;
	VaultVar(VaultVar &&) = delete;
	VaultVar &operator=(VaultVar &&) = delete;

	~VaultVar() noexcept {
		wipe();
	}

	bool write(const T &value) noexcept {
		std::unique_lock<state_detail::ArenaMutex> guard(lock_);
		uint8_t *arena = ensure_arena();
		if (!arena)
			return false;
		uint8_t *page1 = arena + 4096u;
		if (armed_ && !verify_arena_layout(arena))
			return false;

		const uint64_t cur_seq = state_detail::DecodeSeqCounter(seq_xor_, instance_salt_, domain_);
		uint64_t next_seq = 0;
		if (!state_detail::AdvanceHighWaterSeq(cur_seq, seq_high_water_, next_seq))
			return false;

#if !defined(VN_PLAIN)
		const bool previously_bound = shadow_bound_;
		if (!shadow_bound_) {
			shadow_token_ = state_detail::Mix64(instance_salt_ ^ static_cast<uint64_t>(__rdtsc()) ^ next_seq);
			if (vn_vault_bind(&shadow_token_, static_cast<unsigned int>(sizeof(shadow_token_)), shadow_domain_))
				shadow_bound_ = true;
		}
#endif
		const auto undo_new_binding = [&]() {
#if !defined(VN_PLAIN)
			if (shadow_bound_ && !previously_bound) {
				vn_vault_unbind(&shadow_token_, static_cast<unsigned int>(sizeof(shadow_token_)), shadow_domain_);
				shadow_bound_ = false;
				state_detail::SecureZero(&shadow_token_, sizeof(shadow_token_));
			}
#endif
		};

		uint64_t expected_shadow = state_detail::Mix64(
			next_seq ^ instance_salt_ ^ domain_ ^ 0x94D049BB133111EULL);
		if (shadow_bound_) {
#if !defined(VN_PLAIN)
			expected_shadow ^= state_detail::Mix64(static_cast<uint64_t>(__rdtsc()) ^ next_seq);
#endif
		}

		uint8_t enc_key[32] = {}, mac_key[32] = {};
		bool dbg_hit = false;
		state_detail::DeriveKeys(page1, domain_, instance_salt_, next_seq, false,
			enc_key, mac_key, dbg_hit);

		uint8_t plain[sizeof(T)] = {};
		std::memcpy(plain, std::addressof(value), sizeof(T));
		state_detail::WhitenVaultBytes(plain, sizeof(T), domain_, instance_salt_, next_seq);
		uint8_t cipher[sizeof(T)] = {};
		uint8_t nonce[12] = {};
		state_detail::BuildNonce(next_seq, instance_salt_, domain_, nonce);
		state_detail::ChaCha20Xor(enc_key, nonce, 1u, plain, cipher, sizeof(T));

		uint8_t tag[32] = {};
		state_detail::ComputeRecordTag(mac_key, domain_, instance_salt_, next_seq,
			expected_shadow, cipher, sizeof(T), tag);

		state_detail::SecureZero(plain, sizeof(plain));
		state_detail::SecureZero(enc_key, sizeof(enc_key));
		state_detail::SecureZero(mac_key, sizeof(mac_key));
		state_detail::SecureZero(nonce, sizeof(nonce));

		DWORD old_prot = 0;
		if (!::VirtualProtect(page1, 4096u, PAGE_READWRITE, &old_prot)) {
			undo_new_binding();
			state_detail::SecureZero(cipher, sizeof(cipher));
			state_detail::SecureZero(tag, sizeof(tag));
			state_detail::SecureZero(&expected_shadow, sizeof(expected_shadow));
			return false;
		}

		auto *rec = reinterpret_cast<state_detail::VaultArenaRecord<sizeof(T)> *>(page1);
		state_detail::VaultArenaRecord<sizeof(T)> prev_rec{};
		const bool had_prev = armed_;
		if (had_prev)
			std::memcpy(&prev_rec, rec, sizeof(prev_rec));

		rec->seq = next_seq;
		std::memcpy(rec->cipher, cipher, sizeof(T));
		std::memcpy(rec->tag, tag, 32u);
		state_detail::SecureZero(cipher, sizeof(cipher));
		state_detail::SecureZero(tag, sizeof(tag));

		if (!::VirtualProtect(page1, 4096u, PAGE_READONLY, &old_prot)) {
			if (had_prev)
				std::memcpy(rec, &prev_rec, sizeof(prev_rec));
			else
				state_detail::SecureZero(rec, sizeof(*rec));
			(void)::VirtualProtect(page1, 4096u, PAGE_READONLY, &old_prot);
			undo_new_binding();
			state_detail::SecureZero(&prev_rec, sizeof(prev_rec));
			state_detail::SecureZero(&expected_shadow, sizeof(expected_shadow));
			return false;
		}

		// Commit runtime shadow token ONLY AFTER page1 write and PAGE_READONLY lock succeed.
		if (shadow_bound_) {
#if !defined(VN_PLAIN)
			if (!vn_vault_store(&shadow_token_, &expected_shadow,
					static_cast<unsigned int>(sizeof(expected_shadow)), shadow_domain_)) {
				DWORD rollback_prot = 0;
				if (::VirtualProtect(page1, 4096u, PAGE_READWRITE, &rollback_prot)) {
					if (had_prev)
						std::memcpy(rec, &prev_rec, sizeof(prev_rec));
					else
						state_detail::SecureZero(rec, sizeof(*rec));
					(void)::VirtualProtect(page1, 4096u, PAGE_READONLY, &rollback_prot);
				}
				undo_new_binding();
				state_detail::SecureZero(&prev_rec, sizeof(prev_rec));
				state_detail::SecureZero(&expected_shadow, sizeof(expected_shadow));
				return false;
			}
#endif
		}

		state_detail::SecureZero(&prev_rec, sizeof(prev_rec));
		state_detail::SecureZero(&expected_shadow, sizeof(expected_shadow));
		seq_xor_ = state_detail::EncodeSeqCounter(next_seq, instance_salt_, domain_);
		armed_ = true;
		return true;
	}

	bool read(T &out) const noexcept {
		std::shared_lock<state_detail::ArenaMutex> guard(lock_);
		out = T{};
		if (!armed_)
			return false;
		uint8_t *arena = state_detail::DecodeArenaPtr(arena_enc_, &arena_enc_, instance_salt_);
		if (!arena || !verify_arena_layout(arena))
			return false;
		uint8_t *page1 = arena + 4096u;

		const auto *rec = reinterpret_cast<const state_detail::VaultArenaRecord<sizeof(T)> *>(page1);
		const uint64_t expected_seq = rec->seq;
		if (!expected_seq || state_detail::EncodeSeqCounter(expected_seq, instance_salt_, domain_) != seq_xor_)
			return false;

		uint64_t verified_shadow = state_detail::Mix64(
			expected_seq ^ instance_salt_ ^ domain_ ^ 0x94D049BB133111EULL);
		if (shadow_bound_) {
#if !defined(VN_PLAIN)
			if (!vn_vault_load(&shadow_token_, &verified_shadow,
					static_cast<unsigned int>(sizeof(verified_shadow)), shadow_domain_)) {
				state_detail::SecureZero(&verified_shadow, sizeof(verified_shadow));
				return false;
			}
#else
			return false;
#endif
		}

		uint8_t enc_key[32] = {}, mac_key[32] = {};
		bool dbg_hit = false;
		state_detail::DeriveKeys(page1, domain_, instance_salt_, expected_seq, true,
			enc_key, mac_key, dbg_hit);

		uint8_t expected_tag[32] = {};
		state_detail::ComputeRecordTag(mac_key, domain_, instance_salt_, expected_seq,
			verified_shadow, rec->cipher, sizeof(T), expected_tag);
		state_detail::SecureZero(&verified_shadow, sizeof(verified_shadow));
		state_detail::SecureZero(mac_key, sizeof(mac_key));

		const bool tag_ok = !dbg_hit && state_detail::ConstantTimeEqual32(expected_tag, rec->tag);
		state_detail::SecureZero(expected_tag, sizeof(expected_tag));
		if (!tag_ok) {
			state_detail::SecureZero(enc_key, sizeof(enc_key));
			return false;
		}

		uint8_t plain[sizeof(T)] = {};
		uint8_t nonce[12] = {};
		state_detail::BuildNonce(expected_seq, instance_salt_, domain_, nonce);
		state_detail::ChaCha20Xor(enc_key, nonce, 1u, rec->cipher, plain, sizeof(T));
		state_detail::UnwhitenVaultBytes(plain, sizeof(T), domain_, instance_salt_, expected_seq);
		state_detail::SecureZero(enc_key, sizeof(enc_key));
		state_detail::SecureZero(nonce, sizeof(nonce));

		std::memcpy(std::addressof(out), plain, sizeof(T));
		state_detail::SecureZero(plain, sizeof(plain));
		return true;
	}

	bool is_armed() const noexcept {
		std::shared_lock<state_detail::ArenaMutex> guard(lock_);
		return armed_ && arena_enc_ != 0u;
	}

	void wipe() noexcept {
		std::unique_lock<state_detail::ArenaMutex> guard(lock_);
		armed_ = false;
		if (shadow_bound_) {
#if !defined(VN_PLAIN)
			vn_vault_unbind(&shadow_token_, static_cast<unsigned int>(sizeof(shadow_token_)), shadow_domain_);
#endif
			shadow_bound_ = false;
		}
		state_detail::SecureZero(&shadow_token_, sizeof(shadow_token_));
		uint8_t *arena = state_detail::DecodeArenaPtr(arena_enc_, &arena_enc_, instance_salt_);
		arena_enc_ = 0u;
		if (arena)
			state_detail::ReleaseVaultArena(arena, sizeof(state_detail::VaultArenaRecord<sizeof(T)>));
		// Retain monotonic seq_high_water_ and rotate salt/shadow_domain to prevent post-wipe key/nonce reuse.
		instance_salt_ = state_detail::Mix64(
			instance_salt_ ^ seq_high_water_ ^ static_cast<uint64_t>(__rdtsc()) ^ 0xD6E8FEB86659FD93ULL);
		if (instance_salt_ == 0ULL)
			instance_salt_ = 0x9E3779B97F4A7C15ULL;
		shadow_domain_ = state_detail::Mix64(domain_ ^ instance_salt_ ^ 0xD6E8FEB86659FD93ULL);
		if (shadow_domain_ == 0ULL)
			shadow_domain_ = 0x517CC1B727220A95ULL;
		seq_xor_ = state_detail::EncodeSeqCounter(seq_high_water_, instance_salt_, domain_);
	}

private:
	bool allocate_arena() noexcept {
		if (arena_enc_ != 0u)
			return true;
		void *raw_arena = ::VirtualAlloc(nullptr, 3u * 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
		if (!raw_arena)
			return false;
		uint8_t *arena = static_cast<uint8_t *>(raw_arena);
		uint8_t *page1 = arena + 4096u;
		DWORD old_prot = 0;
		if (!::VirtualProtect(page1, 4096u, PAGE_READONLY, &old_prot)) {
			::VirtualFree(arena, 0u, MEM_RELEASE);
			return false;
		}
		arena_enc_ = state_detail::EncodeArenaPtr(arena, &arena_enc_, instance_salt_);
		return true;
	}

	uint8_t *ensure_arena() noexcept {
		if (!arena_enc_ && !allocate_arena())
			return nullptr;
		return state_detail::DecodeArenaPtr(arena_enc_, &arena_enc_, instance_salt_);
	}

	static bool verify_arena_layout(const uint8_t *arena) noexcept {
		if (!arena)
			return false;
		const auto query = state_detail::ResolveNtQueryVirtualMemory();
		const auto matches = [&](const uint8_t *page, DWORD protection) {
			MEMORY_BASIC_INFORMATION info{};
			SIZE_T length = 0;
			if (query) {
				if (query(::GetCurrentProcess(), page, 0, &info, sizeof(info), &length) < 0)
					return false;
			} else {
				length = ::VirtualQuery(page, &info, sizeof(info));
			}
			return length == sizeof(info) && info.BaseAddress == page && info.AllocationBase == arena
				&& info.RegionSize == 4096u && info.State == MEM_COMMIT && info.Protect == protection;
		};
		return matches(arena + 4096u, PAGE_READONLY) && matches(arena, PAGE_NOACCESS)
			&& matches(arena + 8192u, PAGE_NOACCESS);
	}

	mutable state_detail::ArenaMutex lock_{};
	uint64_t domain_;
	uint64_t instance_salt_;
	uint64_t seq_xor_;
	uint64_t seq_high_water_;
	uintptr_t arena_enc_;
	uint64_t shadow_token_;
	uint64_t shadow_domain_;
	bool armed_;
	bool shadow_bound_;
};

} // namespace vn
