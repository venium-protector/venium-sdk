#pragma once

// Venium Server-Keyed Vault SDK (Header-Only, C++14+)
// Copyright 2026 Venium
//
// Security model:
// - ZERO encryption keys are stored in the binary on disk.
// - Ciphertext records (strings, API names, structs/offsets, binary blobs)
//   use Encrypt-then-MAC: RFC 8439 ChaCha20 + HMAC-SHA256 with domain separation
//   bound to record id, kind, byte length, and 96-bit nonce.
// - Upon authentication (e.g. KeyAuth variable / custom license server),
//   UnlockFromHex(key) seals the 256-bit key in RAM XOR-bound to Ring-0
//   EPROCESS secrets + KUSER_SHARED_DATA + slot address, and wipes the input.
// - Active kernel/user debugger attachment (ProcessDebugPort / ProcessDebugFlags)
//   silently poisons key unwrapping so AEAD authentication rejects cleanly.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#endif

namespace vn {
namespace vault {

enum class ItemKind : uint8_t {
	String = 1,
	ApiName = 2,
	StructData = 3,
	BinaryBlob = 4
};

struct EncBlobView {
	uint32_t id;
	ItemKind kind;
	const uint8_t *nonce12;
	const uint8_t *cipher;
	size_t length; // The VNM1 wire length is an unsigned 32-bit byte count.
	const uint8_t *tag32;
};

template <size_t CipherSize>
struct EncryptedItem {
	uint32_t id;
	ItemKind kind;
	uint8_t nonce[12];
	uint8_t cipher[CipherSize];
	uint8_t tag[32];

	EncBlobView view() const noexcept {
		return EncBlobView{id, kind, nonce, cipher, CipherSize, tag};
	}
};

namespace detail {

inline void SecureZero(void *ptr, size_t size) noexcept {
	if (!ptr || !size)
		return;
	volatile uint8_t *p = reinterpret_cast<volatile uint8_t *>(ptr);
	size_t i = 0u;
#if defined(_WIN64) || defined(_M_X64) || defined(__x86_64__) || defined(_M_ARM64)
	while (i < size && (reinterpret_cast<uintptr_t>(p + i) & 7u) != 0u)
		p[i++] = 0u;
	volatile uint64_t *p64 = reinterpret_cast<volatile uint64_t *>(p + i);
	const size_t words = (size - i) / sizeof(uint64_t);
	for (size_t w = 0u; w < words; ++w)
		p64[w] = 0ULL;
	i += words * sizeof(uint64_t);
#else
	while (i < size && (reinterpret_cast<uintptr_t>(p + i) & 3u) != 0u)
		p[i++] = 0u;
	volatile uint32_t *p32 = reinterpret_cast<volatile uint32_t *>(p + i);
	const size_t words = (size - i) / sizeof(uint32_t);
	for (size_t w = 0u; w < words; ++w)
		p32[w] = 0u;
	i += words * sizeof(uint32_t);
#endif
	while (i < size)
		p[i++] = 0u;
}

// Clear caller-owned text and binary payloads, which can span many pages.
inline void WipePayload(void *ptr, size_t size) noexcept {
#if defined(_MSC_VER) && defined(_M_X64) && !defined(_M_ARM64EC) && !defined(RtlSecureZeroMemory)
	// Use the Windows SDK inline implementation when it does not require an import.
	if (size >= 32u && ptr) {
		SecureZeroMemory(ptr, size);
		return;
	}
#endif
	SecureZero(ptr, size);
}

inline void SecureZeroString(std::string &s) noexcept {
	if (!s.empty()) {
		WipePayload(&s[0], s.size());
		s.clear();
	}
}

inline uint32_t Rotl32(uint32_t v, int n) noexcept {
	return (v << n) | (v >> (32 - n));
}

inline uint32_t Rotr32(uint32_t v, int n) noexcept {
	return (v >> n) | (v << (32 - n));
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
	return (static_cast<uint32_t>(p[0]) << 24)
		| (static_cast<uint32_t>(p[1]) << 16)
		| (static_cast<uint32_t>(p[2]) << 8)
		| static_cast<uint32_t>(p[3]);
}

inline void StoreBe32(uint8_t *p, uint32_t v) noexcept {
	p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
	p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
	p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
	p[3] = static_cast<uint8_t>(v & 0xFFu);
}

// Standard FIPS 180-4 SHA-256
struct Sha256 {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t buf[64];
	size_t buf_len;

	void Init() noexcept {
		state[0] = 0x6a09e667u; state[1] = 0xbb67ae85u;
		state[2] = 0x3c6ef372u; state[3] = 0xa54ff53au;
		state[4] = 0x510e527fu; state[5] = 0x9b05688cu;
		state[6] = 0x1f83d9abu; state[7] = 0x5be0cd19u;
		bitlen = 0u;
		buf_len = 0u;
	}

	void Transform(const uint8_t block[64]) noexcept {
		static const uint32_t k[64] = {
			0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
			0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
			0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
			0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
			0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
			0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
			0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
			0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
		};
		// Round t only needs schedule words t-16 through t-1.
		uint32_t schedule[16];
		for (size_t i = 0u; i < 16u; ++i)
			schedule[i] = LoadBe32(block + i * 4u);
		uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
		uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
		for (size_t i = 0u; i < 64u; ++i) {
			const size_t slot = i & 15u;
			if (i >= 16u) {
				const uint32_t w15 = schedule[(i - 15u) & 15u];
				const uint32_t w2 = schedule[(i - 2u) & 15u];
				const uint32_t s0 = Rotr32(w15, 7) ^ Rotr32(w15, 18) ^ (w15 >> 3);
				const uint32_t s1 = Rotr32(w2, 17) ^ Rotr32(w2, 19) ^ (w2 >> 10);
				schedule[slot] += s0 + schedule[(i - 7u) & 15u] + s1;
			}
			const uint32_t S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
			const uint32_t ch = (e & f) ^ ((~e) & g);
			const uint32_t temp1 = h + S1 + ch + k[i] + schedule[slot];
			const uint32_t S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
			const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
			const uint32_t temp2 = S0 + maj;
			h = g; g = f; f = e; e = d + temp1;
			d = c; c = b; b = a; a = temp1 + temp2;
		}
		state[0] += a; state[1] += b; state[2] += c; state[3] += d;
		state[4] += e; state[5] += f; state[6] += g; state[7] += h;
		SecureZero(schedule, sizeof(schedule));
	}

	void Update(const void *data, size_t len) noexcept {
		if (!data || !len)
			return;
		const uint8_t *p = static_cast<const uint8_t *>(data);
		if (buf_len > 0u) {
			const size_t space = sizeof(buf) - buf_len;
			const size_t take = len < space ? len : space;
			std::memcpy(buf + buf_len, p, take);
			buf_len += take;
			p += take;
			len -= take;
			if (buf_len == sizeof(buf)) {
				Transform(buf);
				bitlen += 512u;
				buf_len = 0u;
			}
		}
		while (len >= sizeof(buf)) {
			Transform(p);
			bitlen += 512u;
			p += sizeof(buf);
			len -= sizeof(buf);
		}
		if (len > 0u) {
			std::memcpy(buf, p, len);
			buf_len = len;
		}
	}

	void Final(uint8_t out[32]) noexcept {
		size_t i = buf_len;
		if (buf_len < 56u) {
			buf[i++] = 0x80u;
			while (i < 56u) buf[i++] = 0u;
		} else {
			buf[i++] = 0x80u;
			while (i < 64u) buf[i++] = 0u;
			Transform(buf);
			std::memset(buf, 0, 56u);
		}
		bitlen += static_cast<uint64_t>(buf_len) * 8u;
		for (size_t b = 0u; b < 8u; ++b)
			buf[63u - b] = static_cast<uint8_t>((bitlen >> (b * 8u)) & 0xFFu);
		Transform(buf);
		for (size_t w = 0u; w < 8u; ++w)
			StoreBe32(out + w * 4u, state[w]);
		SecureZero(this, sizeof(*this));
	}
};

struct HmacSha256 {
	uint8_t opad[64];
	Sha256 ctx;

	void Init(const uint8_t *key, size_t key_len) noexcept {
		uint8_t ipad[64] = {};
		if (key_len > 64u) {
			Sha256 hk;
			hk.Init();
			hk.Update(key, key_len);
			hk.Final(ipad);
		} else if (key && key_len) {
			std::memcpy(ipad, key, key_len);
		}
		for (size_t i = 0u; i < 64u; ++i) {
			opad[i] = static_cast<uint8_t>(ipad[i] ^ 0x5Cu);
			ipad[i] ^= 0x36u;
		}
		ctx.Init();
		ctx.Update(ipad, sizeof(ipad));
		SecureZero(ipad, sizeof(ipad));
	}

	void Update(const void *data, size_t len) noexcept {
		ctx.Update(data, len);
	}

	void Final(uint8_t out[32]) noexcept {
		uint8_t inner[32];
		ctx.Final(inner);
		Sha256 outer;
		outer.Init();
		outer.Update(opad, sizeof(opad));
		outer.Update(inner, sizeof(inner));
		outer.Final(out);
		SecureZero(inner, sizeof(inner));
		SecureZero(opad, sizeof(opad));
	}
};

inline void ChaChaQuarterRound(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d) noexcept {
	a += b; d ^= a; d = Rotl32(d, 16);
	c += d; b ^= c; b = Rotl32(b, 12);
	a += b; d ^= a; d = Rotl32(d, 8);
	c += d; b ^= c; b = Rotl32(b, 7);
}

inline void ChaCha20Xor(const uint8_t key32[32], const uint8_t nonce12[12], uint32_t counter,
	const uint8_t *in, uint8_t *out, size_t len) noexcept {
	uint32_t base[16] = {
		0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
		LoadLe32(key32 + 0),  LoadLe32(key32 + 4),  LoadLe32(key32 + 8),  LoadLe32(key32 + 12),
		LoadLe32(key32 + 16), LoadLe32(key32 + 20), LoadLe32(key32 + 24), LoadLe32(key32 + 28),
		counter,
		LoadLe32(nonce12 + 0), LoadLe32(nonce12 + 4), LoadLe32(nonce12 + 8)
	};
	uint32_t x[16] = {};
	uint8_t ks[64] = {};
	size_t off = 0u;
	while (off < len) {
		std::memcpy(x, base, sizeof(x));
		for (int r = 0; r < 10; ++r) {
			ChaChaQuarterRound(x[0], x[4], x[8],  x[12]);
			ChaChaQuarterRound(x[1], x[5], x[9],  x[13]);
			ChaChaQuarterRound(x[2], x[6], x[10], x[14]);
			ChaChaQuarterRound(x[3], x[7], x[11], x[15]);
			ChaChaQuarterRound(x[0], x[5], x[10], x[15]);
			ChaChaQuarterRound(x[1], x[6], x[11], x[12]);
			ChaChaQuarterRound(x[2], x[7], x[8],  x[13]);
			ChaChaQuarterRound(x[3], x[4], x[9],  x[14]);
		}
		for (size_t i = 0u; i < 16u; ++i)
			StoreLe32(ks + i * 4u, x[i] + base[i]);
		const size_t chunk = (len - off < 64u) ? (len - off) : 64u;
		const uint8_t *src = in + off;
		uint8_t *dst = out + off;
		if (chunk == sizeof(ks) && in == out) {
			for (size_t i = 0u; i < sizeof(ks); i += sizeof(uint64_t)) {
				uint64_t a = 0u, b = 0u;
				std::memcpy(&a, dst + i, sizeof(a));
				std::memcpy(&b, ks + i, sizeof(b));
				a ^= b;
				std::memcpy(dst + i, &a, sizeof(a));
			}
		} else if (chunk == sizeof(ks)) {
			for (size_t i = 0u; i < sizeof(ks); i += sizeof(uint64_t)) {
				uint64_t a = 0u, b = 0u;
				std::memcpy(&a, src + i, sizeof(a));
				std::memcpy(&b, ks + i, sizeof(b));
				a ^= b;
				std::memcpy(dst + i, &a, sizeof(a));
			}
		} else {
			size_t i = 0u;
			for (; i + sizeof(uint64_t) <= chunk; i += sizeof(uint64_t)) {
				uint64_t a = 0u, b = 0u;
				std::memcpy(&a, src + i, sizeof(a));
				std::memcpy(&b, ks + i, sizeof(b));
				a ^= b;
				std::memcpy(dst + i, &a, sizeof(a));
			}
			for (; i < chunk; ++i)
				dst[i] = static_cast<uint8_t>(src[i] ^ ks[i]);
		}
		off += chunk;
		base[12] += 1u;
	}
	SecureZero(x, sizeof(x));
	SecureZero(ks, sizeof(ks));
	SecureZero(base, sizeof(base));
}

inline void HashPaddedKeyWithTwoMessages(const uint8_t master[32], uint8_t pad_byte,
	const void *first_message, size_t first_size, uint8_t first_digest[32],
	const void *second_message, size_t second_size, uint8_t second_digest[32]) noexcept {
	uint8_t pad[64];
	std::memset(pad, pad_byte, sizeof(pad));
	for (size_t i = 0u; i < 32u; ++i)
		pad[i] ^= master[i];
	Sha256 first{};
	first.Init();
	first.Update(pad, sizeof(pad));
	SecureZero(pad, sizeof(pad));

	Sha256 second = first;
	first.Update(first_message, first_size);
	first.Final(first_digest);
	second.Update(second_message, second_size);
	second.Final(second_digest);
}

inline void DeriveSubkeys(const uint8_t master[32], uint8_t enc_key[32], uint8_t mac_key[32]) noexcept {
	static const char kEncLabel[] = "VENIUM-ENC-v1";
	static const char kMacLabel[] = "VENIUM-MAC-v1";
	const std::less<const uint8_t *> before;
	// If the first output overlaps the input, the second HMAC reads the updated key.
	if (!master || (!before(master + 31u, enc_key) && !before(enc_key + 31u, master))) {
		HmacSha256 hmac;
		hmac.Init(master, 32u);
		hmac.Update(kEncLabel, sizeof(kEncLabel) - 1u);
		hmac.Final(enc_key);
		hmac.Init(master, 32u);
		hmac.Update(kMacLabel, sizeof(kMacLabel) - 1u);
		hmac.Final(mac_key);
		return;
	}

	uint8_t inner_enc[32], inner_mac[32];
	HashPaddedKeyWithTwoMessages(master, 0x36u, kEncLabel, sizeof(kEncLabel) - 1u,
		inner_enc, kMacLabel, sizeof(kMacLabel) - 1u, inner_mac);
	HashPaddedKeyWithTwoMessages(master, 0x5cu, inner_enc, sizeof(inner_enc),
		enc_key, inner_mac, sizeof(inner_mac), mac_key);
	SecureZero(inner_enc, sizeof(inner_enc));
	SecureZero(inner_mac, sizeof(inner_mac));
}

inline void ComputeRecordMac(const uint8_t mac_key[32], const EncBlobView &v, uint8_t out_tag[32]) noexcept {
	uint8_t hdr[13] = { 'V', 'N', 'M', '1' };
	StoreLe32(hdr + 4, v.id);
	hdr[8] = static_cast<uint8_t>(v.kind);
	StoreLe32(hdr + 9, static_cast<uint32_t>(v.length));
	HmacSha256 hmac;
	hmac.Init(mac_key, 32u);
	hmac.Update(hdr, sizeof(hdr));
	hmac.Update(v.nonce12, 12u);
	if (v.length && v.cipher)
		hmac.Update(v.cipher, v.length);
	hmac.Final(out_tag);
	SecureZero(hdr, sizeof(hdr));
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

#if defined(_WIN32)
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
	const uintptr_t mask = DeriveNtProcMask(&s_masked_ntdll, 0x564E53564E544431ULL);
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
	const uintptr_t mask = DeriveNtProcMask(&s_masked_qip, 0x564E535651495033ULL);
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
struct ProcessIdentity {
	ULONG cookie;
	uint64_t creation_time;
};

inline const ProcessIdentity &CachedProcessIdentity(tNtQip query) noexcept {
	static const ProcessIdentity identity = [query]() noexcept {
		ProcessIdentity result = {};
		HANDLE self = ::GetCurrentProcess();
		ULONG returned = 0, cookie = 0;
		if (query(self, 36u /* ProcessCookie */, &cookie, sizeof(cookie), &returned) >= 0)
			result.cookie = cookie;
		// ProcessTimes returns creation, exit, kernel and user times in this order.
		LARGE_INTEGER times[4] = {};
		if (query(self, 4u /* ProcessTimes */, times, sizeof(times), &returned) >= 0)
			result.creation_time = static_cast<uint64_t>(times[0].QuadPart);
		return result;
	}();
	return identity;
}

inline uint32_t QueryCachedProcessStatus(tNtQip query) noexcept {
	if (!query)
		return 0u;
	static std::atomic<uint64_t> s_read_count{0ULL};
	static std::atomic<uint64_t> s_last_tick{0ULL};
	static std::atomic<uint32_t> s_cached_bits{0u};
	const uint64_t count = s_read_count.fetch_add(1ULL, std::memory_order_relaxed);
#if !defined(_WIN32_WINNT) || (_WIN32_WINNT >= 0x0600)
	const uint64_t now = ::GetTickCount64();
#else
	const uint64_t now = static_cast<uint64_t>(::GetTickCount());
#endif
	const uint64_t last = s_last_tick.load(std::memory_order_relaxed);
	const bool due = (count == 0ULL) || ((count & 63ULL) == 0ULL) || (now < last) || ((now - last) >= 50ULL);
	if (!due)
		return s_cached_bits.load(std::memory_order_acquire);
	HANDLE self = ::GetCurrentProcess();
	ULONG ret_len = 0u;
	uintptr_t port_val = 0u;
	ULONG flag_val = 1u;
	uint32_t bits = 0u;
	if (query(self, 7u, &port_val, sizeof(port_val), &ret_len) >= 0 && port_val != 0u)
		bits |= 1u;
	if (query(self, 31u, &flag_val, sizeof(flag_val), &ret_len) >= 0 && flag_val == 0u)
		bits |= 2u;
	s_cached_bits.store(bits, std::memory_order_release);
	s_last_tick.store(now, std::memory_order_relaxed);
	return bits;
}
#endif

// Computes a deterministic per-process Ring-0 mask (with silent debugger poisoning).
inline void ComputeProcessSealMask(const volatile void *slot_addr, uint8_t out_mask[32], bool apply_debug_poison) noexcept {
	uint64_t s0 = reinterpret_cast<uintptr_t>(slot_addr) ^ 0x564E4D5345414C31ULL;
	uint64_t s1 = 0x243F6A8885A308D3ULL;
#if defined(_WIN32)
	const uint32_t pid = ::GetCurrentProcessId();
	s0 ^= static_cast<uint64_t>(pid) << 17;
	// KUSER_SHARED_DATA.Cookie (+0x330) without hardcoded literal folding.
	volatile uintptr_t kuser_base = 0x7FFE0000u;
	const uint32_t kuser_cookie = *reinterpret_cast<const volatile uint32_t *>(kuser_base + 0x330u);
	s1 ^= static_cast<uint64_t>(kuser_cookie);

	tNtQip qip = ResolveNtQueryInformationProcess();
	if (qip) {
		const auto &identity = CachedProcessIdentity(qip);
		s0 ^= static_cast<uint64_t>(identity.cookie) << 32;
		s1 ^= identity.creation_time;
		if (apply_debug_poison) {
			const uint32_t status_bits = QueryCachedProcessStatus(qip);
			if ((status_bits & 1u) != 0u)
				s0 ^= 0xDEADFA11D00DFEEDULL;
			if ((status_bits & 2u) != 0u)
				s1 ^= 0xBAD0DEADFACEB00CULL;
		}
	}
#endif
	for (size_t i = 0u; i < 4u; ++i) {
		const uint64_t w = Mix64(s0 ^ (s1 + static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL));
		for (size_t b = 0u; b < 8u; ++b)
			out_mask[i * 8u + b] = static_cast<uint8_t>((w >> (b * 8u)) & 0xFFu);
	}
}

struct SessionVaultArenaData {
	uint8_t sealed_key[32];
	uint64_t entropy_pad;
	uint8_t vault_mac[32];
};

#if defined(_WIN32)
inline uintptr_t DeriveArenaPtrMask(const volatile void *slot, uint64_t salt) noexcept {
	return static_cast<uintptr_t>(Mix64(
		static_cast<uint64_t>(reinterpret_cast<uintptr_t>(slot))
		^ salt
		^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 19)
		^ 0xA1E5B7C9D30482F1ULL));
}

inline uintptr_t EncodeArenaPtr(const void *ptr, const volatile void *slot, uint64_t salt) noexcept {
	if (!ptr)
		return 0u;
	return reinterpret_cast<uintptr_t>(ptr) ^ DeriveArenaPtrMask(slot, salt) ^ 0x5A5A3C3Cu;
}

inline uint8_t *DecodeArenaPtr(uintptr_t enc, const volatile void *slot, uint64_t salt) noexcept {
	if (!enc)
		return nullptr;
	return reinterpret_cast<uint8_t *>(enc ^ DeriveArenaPtrMask(slot, salt) ^ 0x5A5A3C3Cu);
}

inline void ComputeArenaMac(const uint8_t mask[32], const uint8_t sealed_key[32],
	uint64_t entropy_pad, const void *vault_page, uint8_t out_mac[32]) noexcept {
	static const uint8_t kDom[5] = { 'V','N','S','V','1' };
	uint8_t meta[16] = {};
	const uint64_t va = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(vault_page));
	StoreLe32(meta + 0, static_cast<uint32_t>(va & 0xFFFFFFFFu));
	StoreLe32(meta + 4, static_cast<uint32_t>((va >> 32) & 0xFFFFFFFFu));
	StoreLe32(meta + 8, static_cast<uint32_t>(entropy_pad & 0xFFFFFFFFu));
	StoreLe32(meta + 12, static_cast<uint32_t>((entropy_pad >> 32) & 0xFFFFFFFFu));
	HmacSha256 hmac;
	hmac.Init(mask, 32u);
	hmac.Update(kDom, sizeof(kDom));
	hmac.Update(meta, sizeof(meta));
	hmac.Update(sealed_key, 32u);
	hmac.Final(out_mac);
	SecureZero(meta, sizeof(meta));
}

inline void ReleaseSessionArena(uint8_t *arena) noexcept {
	if (!arena)
		return;
	uint8_t *page1 = arena + 4096u;
	MEMORY_BASIC_INFORMATION mbi = {};
	if (::VirtualQuery(page1, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT) {
		DWORD old_prot = 0;
		if (::VirtualProtect(page1, 4096u, PAGE_READWRITE, &old_prot)) {
			SecureZero(page1, sizeof(SessionVaultArenaData));
			::VirtualUnlock(page1, 4096u);
		}
	}
	::VirtualFree(arena, 0u, MEM_RELEASE);
}
#endif

struct SessionRwLock {
#if !defined(_WIN32_WINNT) || (_WIN32_WINNT >= 0x0600)
	SRWLOCK srw = SRWLOCK_INIT;
	inline void LockShared() noexcept { ::AcquireSRWLockShared(&srw); }
	inline void UnlockShared() noexcept { ::ReleaseSRWLockShared(&srw); }
	inline void LockExclusive() noexcept { ::AcquireSRWLockExclusive(&srw); }
	inline void UnlockExclusive() noexcept { ::ReleaseSRWLockExclusive(&srw); }
#else
	volatile LONG state = 0; // 0 = unlocked, >0 = shared reader count, -1 = exclusive writer
	inline void LockShared() noexcept {
		for (;;) {
			const LONG cur = ::InterlockedCompareExchange(&state, 0, 0);
			if (cur >= 0 && ::InterlockedCompareExchange(&state, cur + 1, cur) == cur)
				return;
			::SwitchToThread();
		}
	}
	inline void UnlockShared() noexcept { ::InterlockedDecrement(&state); }
	inline void LockExclusive() noexcept {
		for (;;) {
			if (::InterlockedCompareExchange(&state, -1, 0) == 0)
				return;
			::SwitchToThread();
		}
	}
	inline void UnlockExclusive() noexcept { ::InterlockedExchange(&state, 0); }
#endif
};

struct SessionState {
	volatile LONG armed;
#if defined(_WIN32)
	uintptr_t arena_enc;
	uint64_t arena_salt;
	SessionRwLock lock;
#else
	uint8_t sealed_key[32];
	uint64_t entropy_pad;
#endif
};

inline SessionState &GetState() noexcept {
	static SessionState state = { 0,
#if defined(_WIN32)
		0u, 0ULL,
#if !defined(_WIN32_WINNT) || (_WIN32_WINNT >= 0x0600)
		{ SRWLOCK_INIT }
#else
		{ 0 }
#endif
#else
		{}, 0ULL
#endif
	};
	return state;
}

inline bool UnsealSessionSubkeys(uint8_t out_enc[32], uint8_t out_mac[32]) noexcept {
	SessionState &st = GetState();
#if defined(_WIN32)
	st.lock.LockShared();
	const bool ready = (::InterlockedCompareExchange(&st.armed, 0, 0) == 1);
	uint8_t *arena = ready ? DecodeArenaPtr(st.arena_enc, &st.arena_enc, st.arena_salt) : nullptr;
	if (!ready || !arena) {
		st.lock.UnlockShared();
		return false;
	}
	uint8_t *page0 = arena;
	uint8_t *page1 = arena + 4096u;
	uint8_t *page2 = arena + (2u * 4096u);
	MEMORY_BASIC_INFORMATION mbi0 = {}, mbi1 = {}, mbi2 = {};
	const bool q0 = (::VirtualQuery(page0, &mbi0, sizeof(mbi0)) == sizeof(mbi0));
	const bool q1 = (::VirtualQuery(page1, &mbi1, sizeof(mbi1)) == sizeof(mbi1));
	const bool q2 = (::VirtualQuery(page2, &mbi2, sizeof(mbi2)) == sizeof(mbi2));
	const bool prot_ok = q0 && q1 && q2
		&& mbi0.State == MEM_COMMIT && (mbi0.Protect & 0xFFu) == PAGE_NOACCESS
		&& mbi1.State == MEM_COMMIT && (mbi1.Protect & 0xFFu) == PAGE_READONLY
		&& mbi2.State == MEM_COMMIT && (mbi2.Protect & 0xFFu) == PAGE_NOACCESS;
	const DWORD p1 = mbi1.Protect & 0xFFu;
	const bool readable1 = q1 && mbi1.State == MEM_COMMIT
		&& (p1 == PAGE_READONLY || p1 == PAGE_READWRITE || p1 == PAGE_EXECUTE_READ || p1 == PAGE_EXECUTE_READWRITE);
	bool poison = !prot_ok;
	uint8_t mask[32] = {};
	ComputeProcessSealMask(page1, mask, true);
	uint8_t raw[32] = {};
	if (readable1) {
		const SessionVaultArenaData *vp = reinterpret_cast<const SessionVaultArenaData *>(page1);
		uint8_t expected_mac[32] = {};
		ComputeArenaMac(mask, vp->sealed_key, vp->entropy_pad, page1, expected_mac);
		if (!ConstantTimeEqual32(expected_mac, vp->vault_mac))
			poison = true;
		for (size_t i = 0u; i < 32u; ++i) {
			const uint8_t ep = static_cast<uint8_t>((vp->entropy_pad >> ((i & 7u) * 8u)) & 0xFFu);
			raw[i] = static_cast<uint8_t>(vp->sealed_key[i] ^ mask[i] ^ ep);
		}
		SecureZero(expected_mac, sizeof(expected_mac));
	} else {
		poison = true;
	}
	if (poison) {
		for (size_t i = 0u; i < 32u; ++i)
			raw[i] ^= static_cast<uint8_t>(0xA5u ^ i);
	}
	st.lock.UnlockShared();
#else
	if (st.armed != 1)
		return false;
	uint8_t mask[32];
	ComputeProcessSealMask(st.sealed_key, mask, true);
	uint8_t raw[32];
	for (size_t i = 0u; i < 32u; ++i) {
		const uint8_t ep = static_cast<uint8_t>((st.entropy_pad >> ((i & 7u) * 8u)) & 0xFFu);
		raw[i] = static_cast<uint8_t>(st.sealed_key[i] ^ mask[i] ^ ep);
	}
#endif
	DeriveSubkeys(raw, out_enc, out_mac);
	SecureZero(mask, sizeof(mask));
	SecureZero(raw, sizeof(raw));
	return true;
}

inline int HexVal(char c) noexcept {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

inline bool IsHexPadding(char c) noexcept {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

inline constexpr bool IsRecordLengthRepresentable(size_t length) noexcept {
	return length <= UINT32_MAX;
}

inline bool IsRecordViewValid(const EncBlobView &item) noexcept {
	return IsRecordLengthRepresentable(item.length) && item.nonce12 && item.tag32
		&& (item.length == 0u || item.cipher);
}

inline bool OpenRawWithSubkeys(const uint8_t enc_key[32], const uint8_t mac_key[32],
	const EncBlobView &item, ItemKind expected_kind, uint8_t *out_buf) noexcept {
	if (item.kind != expected_kind || !IsRecordViewValid(item)
		|| (item.length > 0u && !out_buf))
		return false;

	uint8_t expected_tag[32];
	ComputeRecordMac(mac_key, item, expected_tag);
	const bool mac_ok = ConstantTimeEqual32(expected_tag, item.tag32);
	SecureZero(expected_tag, sizeof(expected_tag));
	if (!mac_ok) {
		if (out_buf && item.length)
			WipePayload(out_buf, item.length);
		return false;
	}

	if (item.length)
		ChaCha20Xor(enc_key, item.nonce12, 1u, item.cipher, out_buf, item.length);
	return true;
}

} // namespace detail

// RAII secret UTF-8/ASCII string that wipes its buffer cleanly on scope exit.
class SecretString {
public:
	SecretString() noexcept : len_(0u) { inline_[0] = '\0'; }
	~SecretString() { Clear(); }
	SecretString(const SecretString &) = delete;
	SecretString &operator=(const SecretString &) = delete;
	SecretString(SecretString &&other) noexcept : len_(other.len_), heap_(std::move(other.heap_)) {
		std::memcpy(inline_, other.inline_, sizeof(inline_));
		other.Clear();
	}
	SecretString &operator=(SecretString &&other) noexcept {
		if (this != &other) {
			Clear();
			len_ = other.len_;
			heap_ = std::move(other.heap_);
			std::memcpy(inline_, other.inline_, sizeof(inline_));
			other.Clear();
		}
		return *this;
	}

	const char *c_str() const noexcept {
		return heap_.empty() ? inline_ : heap_.data();
	}
	size_t size() const noexcept { return len_; }
	bool empty() const noexcept { return len_ == 0u; }
	bool valid() const noexcept { return len_ > 0u; }
	explicit operator bool() const noexcept { return valid(); }

	std::string copy_unmanaged() const {
		return valid() ? std::string(c_str(), len_) : std::string();
	}

	void Clear() noexcept {
		detail::WipePayload(inline_, sizeof(inline_));
		if (!heap_.empty()) {
			detail::WipePayload(heap_.data(), heap_.size());
			heap_.clear();
		}
		len_ = 0u;
	}

	// Internal builder helper.
	char *Prepare(size_t n) {
		Clear();
		if (n < sizeof(inline_)) {
			inline_[n] = '\0';
			len_ = n;
			return inline_;
		}
		if (n >= heap_.max_size())
			throw std::length_error("Secret string exceeds maximum size");
		heap_.assign(n + 1u, '\0');
		len_ = n;
		return heap_.data();
	}

private:
	friend SecretString OpenString(const EncBlobView &item);
	static constexpr size_t kInlineCap = 128u;
	char inline_[kInlineCap];
	size_t len_;
	std::vector<char> heap_;
};

// RAII secret binary buffer that wipes on scope exit.
class SecretBuffer {
public:
	SecretBuffer() noexcept = default;
	~SecretBuffer() { Clear(); }
	SecretBuffer(const SecretBuffer &) = delete;
	SecretBuffer &operator=(const SecretBuffer &) = delete;
	SecretBuffer(SecretBuffer &&other) noexcept : data_(std::move(other.data_)) {}
	SecretBuffer &operator=(SecretBuffer &&other) noexcept {
		if (this != &other) {
			Clear();
			data_ = std::move(other.data_);
		}
		return *this;
	}

	const uint8_t *data() const noexcept { return data_.empty() ? nullptr : data_.data(); }
	size_t size() const noexcept { return data_.size(); }
	bool empty() const noexcept { return data_.empty(); }
	explicit operator bool() const noexcept { return !data_.empty(); }

	void Clear() noexcept {
		if (!data_.empty()) {
			detail::WipePayload(data_.data(), data_.size());
			data_.clear();
		}
	}

	uint8_t *Prepare(size_t n) {
		Clear();
		data_.resize(n, 0u);
		return n ? data_.data() : nullptr;
	}

private:
	friend SecretBuffer OpenBlob(const EncBlobView &item);
	std::vector<uint8_t> data_;
};

inline bool IsUnlocked() noexcept {
	detail::SessionState &st = detail::GetState();
#if defined(_WIN32)
	return ::InterlockedCompareExchange(&st.armed, 0, 0) == 1;
#else
	return st.armed == 1;
#endif
}

inline void LockAndWipe() noexcept {
	detail::SessionState &st = detail::GetState();
#if defined(_WIN32)
	st.lock.LockExclusive();
	::InterlockedExchange(&st.armed, 0);
	uint8_t *arena = detail::DecodeArenaPtr(st.arena_enc, &st.arena_enc, st.arena_salt);
	st.arena_enc = 0u;
	st.arena_salt = 0u;
	detail::ReleaseSessionArena(arena);
	st.lock.UnlockExclusive();
#else
	st.armed = 0;
	detail::SecureZero(st.sealed_key, sizeof(st.sealed_key));
	st.entropy_pad = 0ULL;
#endif
}

inline bool UnlockFromBytes(const uint8_t key32[32]) noexcept {
	if (!key32)
		return false;
	detail::SessionState &st = detail::GetState();
#if defined(_WIN32)
	st.lock.LockExclusive();
	::InterlockedExchange(&st.armed, 0);
	uint8_t *old_arena = detail::DecodeArenaPtr(st.arena_enc, &st.arena_enc, st.arena_salt);
	st.arena_enc = 0u;
	st.arena_salt = 0u;
	detail::ReleaseSessionArena(old_arena);

	void *raw_arena = ::VirtualAlloc(nullptr, 3u * 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
	if (!raw_arena) {
		st.lock.UnlockExclusive();
		return false;
	}
	uint8_t *arena = static_cast<uint8_t *>(raw_arena);
	uint8_t *page1 = arena + 4096u;
	DWORD old_prot = 0;
	if (!::VirtualProtect(page1, 4096u, PAGE_READWRITE, &old_prot)) {
		::VirtualFree(arena, 0u, MEM_RELEASE);
		st.lock.UnlockExclusive();
		return false;
	}
	(void)::VirtualLock(page1, 4096u);
	const uint64_t ep = static_cast<uint64_t>(__rdtsc()) ^ reinterpret_cast<uintptr_t>(page1)
		^ (static_cast<uint64_t>(::GetCurrentProcessId()) << 21);
	uint8_t mask[32] = {};
	detail::ComputeProcessSealMask(page1, mask, false);
	auto *vp = reinterpret_cast<detail::SessionVaultArenaData *>(page1);
	vp->entropy_pad = ep;
	for (size_t i = 0u; i < 32u; ++i) {
		const uint8_t epb = static_cast<uint8_t>((ep >> ((i & 7u) * 8u)) & 0xFFu);
		vp->sealed_key[i] = static_cast<uint8_t>(key32[i] ^ mask[i] ^ epb);
	}
	detail::ComputeArenaMac(mask, vp->sealed_key, vp->entropy_pad, page1, vp->vault_mac);
	detail::SecureZero(mask, sizeof(mask));
	if (!::VirtualProtect(page1, 4096u, PAGE_READONLY, &old_prot)) {
		detail::ReleaseSessionArena(arena);
		st.lock.UnlockExclusive();
		return false;
	}
	st.arena_salt = ep ^ 0x9E3779B97F4A7C15ULL;
	st.arena_enc = detail::EncodeArenaPtr(arena, &st.arena_enc, st.arena_salt);
	::InterlockedExchange(&st.armed, 1);
	st.lock.UnlockExclusive();
#else
	uint64_t ep = reinterpret_cast<uintptr_t>(&st) ^ 0x517CC1B727220A95ULL;
	uint8_t mask[32];
	detail::ComputeProcessSealMask(st.sealed_key, mask, false);
	st.entropy_pad = ep;
	for (size_t i = 0u; i < 32u; ++i) {
		const uint8_t epb = static_cast<uint8_t>((ep >> ((i & 7u) * 8u)) & 0xFFu);
		st.sealed_key[i] = static_cast<uint8_t>(key32[i] ^ mask[i] ^ epb);
	}
	detail::SecureZero(mask, sizeof(mask));
	st.armed = 1;
#endif
	return true;
}

inline bool UnlockFromHex(const char *hex64) noexcept {
	if (!hex64)
		return false;
	while (detail::IsHexPadding(*hex64))
		++hex64;
	if (detail::HexVal(*hex64) < 0)
		return false;
	size_t len = std::strlen(hex64);
	while (len && detail::IsHexPadding(hex64[len - 1u]))
		--len;
	if (len != 64u)
		return false;
	uint8_t raw[32];
	for (size_t i = 0u; i < 32u; ++i) {
		const int hi = detail::HexVal(hex64[i * 2u]);
		const int lo = detail::HexVal(hex64[i * 2u + 1u]);
		if (hi < 0 || lo < 0) {
			detail::SecureZero(raw, sizeof(raw));
			return false;
		}
		raw[i] = static_cast<uint8_t>((hi << 4) | lo);
	}
	const bool ok = UnlockFromBytes(raw);
	detail::SecureZero(raw, sizeof(raw));
	return ok;
}

// Overload that automatically wipes the caller's server response string after locking.
inline bool UnlockFromHex(std::string &mutable_hex64) noexcept {
	const bool ok = UnlockFromHex(mutable_hex64.c_str());
	detail::SecureZeroString(mutable_hex64);
	return ok;
}

inline bool OpenRaw(const EncBlobView &item, ItemKind expected_kind, uint8_t *out_buf) noexcept {
	if (item.kind != expected_kind || !detail::IsRecordViewValid(item)
		|| (item.length > 0u && !out_buf))
		return false;

	uint8_t enc_key[32], mac_key[32];
	if (!detail::UnsealSessionSubkeys(enc_key, mac_key))
		return false;

	const bool ok = detail::OpenRawWithSubkeys(enc_key, mac_key, item, expected_kind, out_buf);
	detail::SecureZero(enc_key, sizeof(enc_key));
	detail::SecureZero(mac_key, sizeof(mac_key));
	return ok;
}

inline SecretString OpenString(const EncBlobView &item) {
	SecretString out;
	if (item.length == 0u || (item.kind != ItemKind::String && item.kind != ItemKind::ApiName)
		|| !detail::IsRecordViewValid(item))
		return out;
	char *dst = out.Prepare(item.length);
	if (!OpenRaw(item, item.kind, reinterpret_cast<uint8_t *>(dst))) {
		out.Clear();
		// Clear keeps capacity for reuse. A rejected record can give that memory back.
		out.heap_.shrink_to_fit();
	}
	return out;
}

template <size_t N>
inline SecretString OpenString(const EncryptedItem<N> &item) {
	return OpenString(item.view());
}

inline SecretBuffer OpenBlob(const EncBlobView &item) {
	SecretBuffer out;
	if (item.kind != ItemKind::BinaryBlob || !detail::IsRecordViewValid(item))
		return out;
	uint8_t *dst = out.Prepare(item.length);
	if (!OpenRaw(item, ItemKind::BinaryBlob, dst)) {
		out.Clear();
		out.data_.shrink_to_fit();
	}
	return out;
}

template <size_t N>
inline SecretBuffer OpenBlob(const EncryptedItem<N> &item) {
	return OpenBlob(item.view());
}

template <typename T, size_t N>
inline bool OpenData(const EncryptedItem<N> &item, T &out_value) noexcept {
	static_assert(std::is_trivially_copyable<T>::value, "VN_SRV_DATA requires trivially copyable struct/scalar");
	static_assert(N == sizeof(T), "EncryptedItem size does not match target struct size");
	auto *destination = reinterpret_cast<uint8_t *>(std::addressof(out_value));
	if (!OpenRaw(item.view(), ItemKind::StructData, destination)) {
		detail::WipePayload(destination, sizeof(out_value));
		return false;
	}
	return true;
}

#if defined(_WIN32)
template <typename FnPtr, size_t N1, size_t N2>
inline FnPtr ResolveApi(const EncryptedItem<N1> &dll_item, const EncryptedItem<N2> &fn_item) noexcept {
	const EncBlobView dll_view = dll_item.view();
	const EncBlobView fn_view = fn_item.view();
	if (dll_view.length == 0u || fn_view.length == 0u
		|| (dll_view.kind != ItemKind::String && dll_view.kind != ItemKind::ApiName)
		|| (fn_view.kind != ItemKind::String && fn_view.kind != ItemKind::ApiName)
		|| !detail::IsRecordViewValid(dll_view) || !detail::IsRecordViewValid(fn_view))
		return nullptr;

	uint8_t enc_key[32], mac_key[32];
	if (!detail::UnsealSessionSubkeys(enc_key, mac_key))
		return nullptr;

	SecretString dll;
	SecretString fn;
	bool ok = false;
	try {
		char *dll_dst = dll.Prepare(dll_view.length);
		char *fn_dst = fn.Prepare(fn_view.length);
		ok = detail::OpenRawWithSubkeys(enc_key, mac_key, dll_view, dll_view.kind,
				reinterpret_cast<uint8_t *>(dll_dst))
			&& detail::OpenRawWithSubkeys(enc_key, mac_key, fn_view, fn_view.kind,
				reinterpret_cast<uint8_t *>(fn_dst));
	} catch (...) {
		ok = false;
	}
	detail::SecureZero(enc_key, sizeof(enc_key));
	detail::SecureZero(mac_key, sizeof(mac_key));
	if (!ok) {
		dll.Clear();
		fn.Clear();
		return nullptr;
	}

	HMODULE mod = ::GetModuleHandleA(dll.c_str());
	if (!mod)
		mod = ::LoadLibraryA(dll.c_str());
	if (!mod)
		return nullptr;
	FARPROC proc = ::GetProcAddress(mod, fn.c_str());
	return reinterpret_cast<FnPtr>(proc);
}
#endif

// Reference host-side encryption helper (useful in test harnesses and tools).
template <size_t N>
inline bool EncryptWithKey(const uint8_t key32[32], uint32_t id, ItemKind kind,
	const uint8_t nonce12[12], const void *plain, EncryptedItem<N> &out) noexcept {
	if (!detail::IsRecordLengthRepresentable(N) || !key32 || !nonce12 || (N > 0u && !plain))
		return false;
	out.id = id;
	out.kind = kind;
	std::memcpy(out.nonce, nonce12, 12u);
	uint8_t enc_key[32], mac_key[32];
	detail::DeriveSubkeys(key32, enc_key, mac_key);
	if (N > 0u)
		detail::ChaCha20Xor(enc_key, nonce12, 1u, static_cast<const uint8_t *>(plain), out.cipher, N);
	detail::ComputeRecordMac(mac_key, out.view(), out.tag);
	detail::SecureZero(enc_key, sizeof(enc_key));
	detail::SecureZero(mac_key, sizeof(mac_key));
	return true;
}

} // namespace vault
} // namespace vn

#define VN_SRV_STR(item) (::vn::vault::OpenString(item))
#define VN_SRV_BLOB(item) (::vn::vault::OpenBlob(item))
#define VN_SRV_DATA(item, out_var) (::vn::vault::OpenData((item), (out_var)))
#define VN_SRV_API(FnType, dll_item, fn_item) (::vn::vault::ResolveApi<FnType>((dll_item), (fn_item)))
