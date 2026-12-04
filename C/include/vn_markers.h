#pragma once

// Venium Zero-Dependency Header-Only Protection Markers (C++14+)
// Format ABI Version: 1
//
// - Emits sorted PE metadata records into .vnmmeta$a / .vnmmeta$m / .vnmmeta$z.
// - Defining VN_PLAIN compiles out all sections, anchors, and string/value transforms.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <type_traits>

#if defined(_WIN32) && defined(_MSC_VER)
#define VN_WIN_TOOLCHAIN 1
#else
#define VN_WIN_TOOLCHAIN 0
#endif

#if (defined(_MSVC_LANG) && _MSVC_LANG >= 201703L) || __cplusplus >= 201703L
#define VN_NODISCARD [[nodiscard]]
#else
#define VN_NODISCARD
#endif

namespace vn {

enum class Mode : uint8_t {
	None = 0,
	Mutate = 1,
	Virtualize = 2,
	Shield = 3
};

enum class RecordKind : uint8_t {
	SentinelHead = 0x01,
	SentinelTail = 0x02,
	Point = 0x10,
	RegionBegin = 0x11,
	RegionEnd = 0x12,
	Function = 0x13,
	Decoy = 0x7E
};

enum RecordFlags : uint8_t {
	kFlagNone = 0x00,
	kFlagProtectedBuild = 0x01,
	kFlagKeyLocked = 0x02,
	kFlagExportedAnchor = 0x04,
	kFlagHasScopePair = 0x08,
	kFlagDirectTarget = 0x10
};

static constexpr uint8_t kMetaVersion = 1;
static constexpr size_t kMetaRecordStride = 64;

#pragma pack(push, 1)
struct AnchorSlot {
	void (*fn)();
#if !defined(_WIN64) && !defined(__x86_64__) && !defined(__LP64__)
	uint32_t pad;
#define VN_ANCHOR_SLOT(ptr) { (ptr), 0u }
#else
#define VN_ANCHOR_SLOT(ptr) { (ptr) }
#endif
};
static_assert(sizeof(AnchorSlot) == 8, "AnchorSlot must remain 8 bytes across x86/x64");

struct MetaRecord {
	uint32_t magic;
	uint8_t version;
	uint8_t kind;
	uint8_t mode;
	uint8_t flags;
	uint32_t id;
	uint32_t pair_id;
	AnchorSlot anchor_va;
	uint64_t aux_va;
	uint32_t line;
	uint32_t reserved0;
	uint32_t reserved1;
	uint32_t reserved2;
	uint32_t reserved3;
	uint32_t reserved4;
	uint32_t reserved5;
	uint32_t crc32;
};
#pragma pack(pop)

static_assert(sizeof(MetaRecord) == kMetaRecordStride, "Venium MetaRecord ABI size must stay 64 bytes");
static_assert(alignof(MetaRecord) == 1, "Venium MetaRecord must be 1-byte packed");
static_assert(offsetof(MetaRecord, crc32) == 60, "Venium MetaRecord crc32 offset changed without ABI bump");

namespace detail {

constexpr uint32_t Fnv1a32(const char *s, uint32_t seed = 0x811C9DC5u) noexcept {
	uint32_t h = seed;
	while (*s) {
		h ^= static_cast<uint8_t>(*s++);
		h *= 0x01000193u;
	}
	return h;
}

constexpr uint32_t BuildMagic() noexcept {
#ifdef VN_BUILD_MAGIC
	return static_cast<uint32_t>(VN_BUILD_MAGIC) ? static_cast<uint32_t>(VN_BUILD_MAGIC) : 0x564E4D31u;
#else
	// Deterministic across all translation units in a build unless overridden via -DVN_BUILD_MAGIC.
	return 0x564E4D31u;
#endif
}

constexpr uint32_t kBuildMagic = BuildMagic();

constexpr uint32_t Crc32ByteStep(uint32_t crc, uint8_t b) noexcept {
	crc ^= b;
	for (int k = 0; k < 8; ++k) {
		crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
	}
	return crc;
}

constexpr uint32_t Crc32Feed32(uint32_t crc, uint32_t v) noexcept {
	crc = Crc32ByteStep(crc, static_cast<uint8_t>(v & 0xFFu));
	crc = Crc32ByteStep(crc, static_cast<uint8_t>((v >> 8) & 0xFFu));
	crc = Crc32ByteStep(crc, static_cast<uint8_t>((v >> 16) & 0xFFu));
	return Crc32ByteStep(crc, static_cast<uint8_t>((v >> 24) & 0xFFu));
}

constexpr uint32_t ComputeRecordCrc32(
	uint32_t magic,
	uint8_t version,
	uint8_t kind,
	uint8_t mode,
	uint8_t flags,
	uint32_t id,
	uint32_t pair_id,
	uint32_t line) noexcept
{
	uint32_t crc = 0xFFFFFFFFu;
	crc = Crc32Feed32(crc, magic);
	crc = Crc32ByteStep(crc, version);
	crc = Crc32ByteStep(crc, kind);
	crc = Crc32ByteStep(crc, mode);
	crc = Crc32ByteStep(crc, flags);
	crc = Crc32Feed32(crc, id);
	crc = Crc32Feed32(crc, pair_id);
	crc = Crc32Feed32(crc, line);
	for (int r = 0; r < 6; ++r)
		crc = Crc32Feed32(crc, 0u);
	return crc ^ 0xFFFFFFFFu;
}

inline void SecureZero(volatile void *ptr, size_t len) noexcept {
	volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
	for (size_t i = 0; i < len; ++i)
		p[i] = 0;
}

constexpr uint32_t Mix32(uint32_t x) noexcept {
	x ^= x >> 16;
	x *= 0x7FEB352Du;
	x ^= x >> 15;
	x *= 0x846CA68Bu;
	x ^= x >> 16;
	return x;
}

constexpr uint64_t Mix64(uint64_t x) noexcept {
	x ^= x >> 30;
	x *= 0xBF58476D1CE4E5B9ull;
	x ^= x >> 27;
	x *= 0x94D049BB133111EBull;
	x ^= x >> 31;
	return x;
}

constexpr uint32_t TuSalt(const char *file, uint32_t line, uint32_t id, const char *tag = "") noexcept {
	return Mix32(
		Fnv1a32(file, 0x811C9DC5u)
		^ Mix32(Fnv1a32(tag, 0x9E3779B1u) ^ (line * 0x85EBCA6Bu))
		^ (id * 0xC2B2AE35u));
}

constexpr uint8_t Rotl8(uint8_t x, unsigned r) noexcept {
	return static_cast<uint8_t>(
		((static_cast<unsigned>(x) << (r & 7u)) | (static_cast<unsigned>(x) >> ((8u - (r & 7u)) & 7u))) & 0xFFu);
}

constexpr uint8_t Rotr8(uint8_t x, unsigned r) noexcept {
	return static_cast<uint8_t>(
		((static_cast<unsigned>(x) >> (r & 7u)) | (static_cast<unsigned>(x) << ((8u - (r & 7u)) & 7u))) & 0xFFu);
}

// UB-free modular multiplication mod 2^w (avoids signed int promotion overflow for uint16_t).
template <typename U>
constexpr U MulMod(U a, U b) noexcept {
	static_assert(std::is_unsigned<U>::value && !std::is_same<U, bool>::value,
		"MulMod requires non-bool unsigned integer");
	using W = typename std::conditional<(sizeof(U) < sizeof(unsigned)), unsigned, U>::type;
	return static_cast<U>(static_cast<W>(a) * static_cast<W>(b));
}

// Exact modular multiplicative inverse modulo 2^w for any odd unsigned integer via Newton-Hensel lifting.
template <typename U>
constexpr U ModInvOdd(U a) noexcept {
	U odd_a = static_cast<U>(a | static_cast<U>(1u));
	U x = odd_a; // odd_a * odd_a == 1 (mod 8)
	for (int iter = 0; iter < 6; ++iter) {
		const U prod = MulMod<U>(odd_a, x);
		const U corr = static_cast<U>(static_cast<U>(2u) - prod);
		x = MulMod<U>(x, corr);
	}
	return x;
}

static_assert(ModInvOdd<uint16_t>(0xFFFFu) == 0xFFFFu,
	"ModInvOdd<uint16_t> must stay constexpr UB-free");

// Rivest degree-3 permutation polynomial modulo 2^w:
// P(x) = a0 + a1*x + a2*x^2 + a3*x^3 (mod 2^w) is bijective iff a1 is odd, a2 is even, a3 is even.
template <typename U>
constexpr U PermPolyEval(U x, U a0, U a1, U a2, U a3) noexcept {
	const U c1 = static_cast<U>(a1 | static_cast<U>(1u));
	const U c2 = static_cast<U>(a2 & static_cast<U>(~static_cast<U>(1u)));
	const U c3 = static_cast<U>(a3 & static_cast<U>(~static_cast<U>(1u)));
	const U t1 = static_cast<U>(c2 + MulMod<U>(c3, x));
	const U t2 = static_cast<U>(c1 + MulMod<U>(t1, x));
	return static_cast<U>(a0 + MulMod<U>(t2, x));
}

// Exact inverse P^{-1}(y) mod 2^w via quadratic Hensel lifting (converges >= 127 bits in 6 steps).
template <typename U>
constexpr U PermPolyInv(U y, U a0, U a1, U a2, U a3) noexcept {
	const U c1 = static_cast<U>(a1 | static_cast<U>(1u));
	const U c2 = static_cast<U>(a2 & static_cast<U>(~static_cast<U>(1u)));
	const U c3 = static_cast<U>(a3 & static_cast<U>(~static_cast<U>(1u)));
	U x = static_cast<U>(y - a0); // Exact mod 2 since c1 is odd and c2, c3 are even.
	for (int iter = 0; iter < 6; ++iter) {
		const U fx = static_cast<U>(PermPolyEval<U>(x, a0, c1, c2, c3) - y);
		const U d2 = MulMod<U>(static_cast<U>(2u), c2);
		const U d3 = MulMod<U>(static_cast<U>(3u), c3);
		const U dfx = static_cast<U>(c1 + MulMod<U>(x, static_cast<U>(d2 + MulMod<U>(d3, x))));
		x = static_cast<U>(x - MulMod<U>(fx, ModInvOdd<U>(dfx)));
	}
	return x;
}

} // namespace detail
} // namespace vn

#if defined(VN_PLAIN)

#define VN_NOINLINE
#define VN_PROTECTED_FN(mode, ret_sig) ret_sig
#define VN_POINT(tag) ((void)0)
#define VN_SCOPE_ENTER(tag, mode) ((void)0)
#define VN_SCOPE_EXIT(tag) ((void)0)
#define VN_VM_ENTER(tag) ((void)0)
#define VN_VM_EXIT(tag) ((void)0)
#define VN_SHIELD_ENTER(tag) ((void)0)
#define VN_SHIELD_EXIT(tag) ((void)0)
#define VN_PROTECT_FUNC(fn, mode) ((void)0)
#define VN_MUTATE(fn)
#define VN_VM(fn)
#define VN_SHIELD(fn)

namespace vn {
namespace detail {
struct PlainStringView {
	const char *p;
	const char *c_str() const noexcept { return p; }
	operator const char *() const noexcept { return p; }
};
} // namespace detail
} // namespace vn
#define VN_STR(literal) (literal)
#define VN_STR_SCOPED(literal) (::vn::detail::PlainStringView{ (literal) })

namespace vn {
template <typename T>
class Sealed {
public:
	static_assert(std::is_trivially_copyable<T>::value && !std::is_pointer<T>::value,
		"Sealed requires a non-pointer trivially copyable type");

	Sealed() noexcept : v_{} {}
	explicit Sealed(T v) noexcept : v_(v) {}
	Sealed(const Sealed &) noexcept = default;
	Sealed(Sealed &&) noexcept = default;
	Sealed &operator=(const Sealed &) noexcept = default;
	Sealed &operator=(Sealed &&) noexcept = default;
	~Sealed() noexcept = default;

	T get() const noexcept { return v_; }
	bool try_get(T &out) const noexcept { out = v_; return true; }
	void set(T v) noexcept { v_ = v; }
	explicit operator T() const noexcept { return v_; }

private:
	alignas(T) T v_;
};

namespace mba {
template <typename T>
inline T add(T a, T b) noexcept { return static_cast<T>(a + b); }
template <typename T>
inline T sub(T a, T b) noexcept { return static_cast<T>(a - b); }
template <typename T>
inline T xor_op(T a, T b) noexcept { return static_cast<T>(a ^ b); }
} // namespace mba

inline bool opaque_true(uint64_t = 0) noexcept { return true; }
inline bool opaque_false(uint64_t = 0) noexcept { return false; }
} // namespace vn

#define VN_FLATTEN_BEGIN(state_var, initial_state) \
	uint32_t state_var = static_cast<uint32_t>(initial_state); \
	for (bool _vn_cff_run = true; _vn_cff_run;) { \
		switch (state_var) {
#define VN_FLATTEN_CASE(state_id) \
		case static_cast<uint32_t>(state_id):
#define VN_FLATTEN_NEXT(state_var, next_state) \
		do { (state_var) = static_cast<uint32_t>(next_state); } while (0); break
#define VN_FLATTEN_EXIT() \
		do { _vn_cff_run = false; } while (0); break
#define VN_FLATTEN_END() \
		default: _vn_cff_run = false; break; \
		} \
	}

#else // Protected / Data-Contract Mode

#if VN_WIN_TOOLCHAIN
#pragma section(".vnmmeta$a", read)
#pragma section(".vnmmeta$m", read)
#pragma section(".vnmmeta$z", read)
#define VN_ALLOC_HEAD __declspec(allocate(".vnmmeta$a"))
#define VN_ALLOC_MID  __declspec(allocate(".vnmmeta$m"))
#define VN_ALLOC_TAIL __declspec(allocate(".vnmmeta$z"))
#define VN_NOINLINE   __declspec(noinline)
#define VN_OPT_OFF    __pragma(optimize("", off))
#define VN_OPT_ON     __pragma(optimize("", on))
#else
#define VN_ALLOC_HEAD __attribute__((section(".vnmmeta$a"), used))
#define VN_ALLOC_MID  __attribute__((section(".vnmmeta$m"), used))
#define VN_ALLOC_TAIL __attribute__((section(".vnmmeta$z"), used))
#define VN_NOINLINE   __attribute__((noinline))
#define VN_OPT_OFF
#define VN_OPT_ON
#endif

namespace vn {
namespace detail {

#if (defined(_MSVC_LANG) && _MSVC_LANG >= 201703L) || __cplusplus >= 201703L
#define VN_INLINE_CONSTEXPR inline constexpr
#else
#define VN_INLINE_CONSTEXPR static constexpr
#endif

#if VN_WIN_TOOLCHAIN
VN_ALLOC_HEAD VN_INLINE_CONSTEXPR MetaRecord kHeadSentinel = {
	kBuildMagic,
	kMetaVersion,
	static_cast<uint8_t>(RecordKind::SentinelHead),
	static_cast<uint8_t>(Mode::None),
	kFlagProtectedBuild,
	0u,
	0u,
	VN_ANCHOR_SLOT(nullptr),
	0ull,
	0u,
	0u, 0u, 0u, 0u, 0u, 0u,
	ComputeRecordCrc32(kBuildMagic, kMetaVersion,
		static_cast<uint8_t>(RecordKind::SentinelHead),
		static_cast<uint8_t>(Mode::None),
		kFlagProtectedBuild, 0u, 0u, 0u)
};

VN_ALLOC_TAIL VN_INLINE_CONSTEXPR MetaRecord kTailSentinel = {
	kBuildMagic,
	kMetaVersion,
	static_cast<uint8_t>(RecordKind::SentinelTail),
	static_cast<uint8_t>(Mode::None),
	kFlagProtectedBuild,
	0xFFFFFFFFu,
	0u,
	VN_ANCHOR_SLOT(nullptr),
	0ull,
	0u,
	0u, 0u, 0u, 0u, 0u, 0u,
	ComputeRecordCrc32(kBuildMagic, kMetaVersion,
		static_cast<uint8_t>(RecordKind::SentinelTail),
		static_cast<uint8_t>(Mode::None),
		kFlagProtectedBuild, 0xFFFFFFFFu, 0u, 0u)
};
#endif

VN_OPT_OFF
template <uint32_t Id, uint32_t Salt = 0u>
VN_NOINLINE static void MarkerAnchor() noexcept {
	volatile uint32_t sink = (Id * 0x9E3779B1u) ^ Salt ^ kBuildMagic;
	(void)sink;
}
VN_OPT_ON

inline void KeepMetaRecord(const MetaRecord *rec, const void *head, const void *tail) noexcept {
	volatile uintptr_t anchor = reinterpret_cast<uintptr_t>(rec)
		^ reinterpret_cast<uintptr_t>(head)
		^ reinterpret_cast<uintptr_t>(tail);
	(void)anchor;
}

inline int KeepMetaRecordValue(const MetaRecord *rec, const void *head, const void *tail) noexcept {
	KeepMetaRecord(rec, head, tail);
	return 0;
}

template <size_t N, uint32_t Seed>
class ConstString {
public:
	static_assert(N > 0, "Empty ConstString is invalid");

	constexpr explicit ConstString(const char (&plain)[N]) noexcept
		: masked_len_(static_cast<uint32_t>(N) ^ Mix32(Seed ^ 0xA55A5AA5u)),
		  integrity_tag_(0u),
		  share_a_{},
		  share_b_{}
	{
		uint32_t st = Mix32(Seed ^ (static_cast<uint32_t>(N) * 0x9E3779B1u) ^ 0x517CC1B7u);
		uint32_t mac = Mix32(Seed ^ 0xD1B54A35u);
		for (size_t i = 0; i < N; ++i) {
			st = Mix32(st ^ (static_cast<uint32_t>(i) * 0x9E3779B1u + 0x7F4A7C15u));
			const uint32_t s2 = Mix32(st ^ 0x6C8E9CF5u);
			const uint8_t mask = static_cast<uint8_t>(s2 & 0xFFu);
			const uint8_t p = static_cast<uint8_t>(plain[i]);

			const uint8_t a0 = static_cast<uint8_t>((st >> 1) & 0xFFu);
			const uint8_t a1 = static_cast<uint8_t>(((st >> 8) & 0xFFu) | 1u);
			const uint8_t a2 = static_cast<uint8_t>((st >> 16) & 0xFEu);
			const uint8_t a3 = static_cast<uint8_t>((s2 >> 16) & 0xFEu);
			const unsigned rot = static_cast<unsigned>(((st >> 24) % 7u) + 1u);
			const uint8_t bias = static_cast<uint8_t>(st & 0xFFu);

			const uint8_t q = PermPolyEval<uint8_t>(p, a0, a1, a2, a3);
			const uint8_t sa = static_cast<uint8_t>(Rotl8(static_cast<uint8_t>(q ^ mask), rot) + bias);

			const uint8_t b0 = static_cast<uint8_t>((s2 >> 3) & 0xFFu);
			const uint8_t b1 = static_cast<uint8_t>(((s2 >> 11) & 0xFFu) | 1u);
			const uint8_t b2 = static_cast<uint8_t>((s2 >> 20) & 0xFEu);
			const uint8_t sb = PermPolyEval<uint8_t>(mask, b0, b1, b2, 0u);

			share_a_[i] = sa;
			share_b_[i] = sb;
			mac = Mix32(mac ^ (static_cast<uint32_t>(sa) | (static_cast<uint32_t>(sb) << 8)
				| (static_cast<uint32_t>(i & 0xFFFFu) << 16)));
			// Ciphertext feedback binds every subsequent byte key to both encoded shares (sa & sb).
			st = Mix32(st ^ (static_cast<uint32_t>(sa) * 0x27D4EB2Du) ^ (static_cast<uint32_t>(sb) * 0x85EBCA6Bu));
		}
		integrity_tag_ = mac ^ Mix32(masked_len_ ^ Seed);
	}

	class VN_NODISCARD ScopedPlain {
	public:
		explicit ScopedPlain(const ConstString &owner) noexcept : buf_{} {
			owner.decrypt_to(buf_);
		}
		ScopedPlain(ScopedPlain &&other) noexcept : buf_{} {
			for (size_t i = 0; i < N; ++i)
				buf_[i] = other.buf_[i];
			SecureZero(other.buf_, sizeof(other.buf_));
		}
		ScopedPlain(const ScopedPlain &) = delete;
		ScopedPlain &operator=(const ScopedPlain &) = delete;
		ScopedPlain &operator=(ScopedPlain &&) = delete;
		~ScopedPlain() noexcept {
			SecureZero(buf_, sizeof(buf_));
		}
		const char *c_str() const noexcept { return buf_; }
		operator const char *() const noexcept { return buf_; }

	private:
		char buf_[N];
	};

	void decrypt_to(char (&out)[N]) const noexcept {
		const size_t real_len = static_cast<size_t>(masked_len_ ^ Mix32(Seed ^ 0xA55A5AA5u));
		if (real_len != N) {
			SecureZero(out, sizeof(out));
			return;
		}
		uint32_t st = Mix32(Seed ^ (static_cast<uint32_t>(N) * 0x9E3779B1u) ^ 0x517CC1B7u);
		uint32_t mac = Mix32(Seed ^ 0xD1B54A35u);
		for (size_t i = 0; i < N; ++i) {
			st = Mix32(st ^ (static_cast<uint32_t>(i) * 0x9E3779B1u + 0x7F4A7C15u));
			const uint32_t s2 = Mix32(st ^ 0x6C8E9CF5u);
			const uint8_t sa = share_a_[i];
			const uint8_t sb = share_b_[i];
			mac = Mix32(mac ^ (static_cast<uint32_t>(sa) | (static_cast<uint32_t>(sb) << 8)
				| (static_cast<uint32_t>(i & 0xFFFFu) << 16)));

			const uint8_t b0 = static_cast<uint8_t>((s2 >> 3) & 0xFFu);
			const uint8_t b1 = static_cast<uint8_t>(((s2 >> 11) & 0xFFu) | 1u);
			const uint8_t b2 = static_cast<uint8_t>((s2 >> 20) & 0xFEu);
			const uint8_t mask = PermPolyInv<uint8_t>(sb, b0, b1, b2, 0u);

			const uint8_t a0 = static_cast<uint8_t>((st >> 1) & 0xFFu);
			const uint8_t a1 = static_cast<uint8_t>(((st >> 8) & 0xFFu) | 1u);
			const uint8_t a2 = static_cast<uint8_t>((st >> 16) & 0xFEu);
			const uint8_t a3 = static_cast<uint8_t>((s2 >> 16) & 0xFEu);
			const unsigned rot = static_cast<unsigned>(((st >> 24) % 7u) + 1u);
			const uint8_t bias = static_cast<uint8_t>(st & 0xFFu);

			const uint8_t q = static_cast<uint8_t>(Rotr8(static_cast<uint8_t>(sa - bias), rot) ^ mask);
			out[i] = static_cast<char>(PermPolyInv<uint8_t>(q, a0, a1, a2, a3));
			st = Mix32(st ^ (static_cast<uint32_t>(sa) * 0x27D4EB2Du) ^ (static_cast<uint32_t>(sb) * 0x85EBCA6Bu));
		}
		if ((mac ^ Mix32(masked_len_ ^ Seed)) != integrity_tag_) {
			SecureZero(out, sizeof(out));
		}
	}

	ScopedPlain reveal() const noexcept { return ScopedPlain(*this); }

private:
	uint32_t masked_len_;
	uint32_t integrity_tag_;
	uint8_t share_a_[N];
	uint8_t share_b_[N];
};

template <size_t N, uint32_t Seed>
constexpr ConstString<N, Seed> MakeConstString(const char (&plain)[N]) noexcept {
	return ConstString<N, Seed>(plain);
}

} // namespace detail

template <typename T>
class Sealed {
public:
	static_assert(std::is_trivially_copyable<T>::value && !std::is_pointer<T>::value && sizeof(T) <= 64,
		"Sealed requires a non-pointer trivially copyable type <= 64 bytes");

	Sealed() noexcept {
		init_from(T{}, detail::Mix64(static_cast<uint64_t>(detail::kBuildMagic)
			^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this))
			^ 0x9E3779B97F4A7C15ull));
	}

	explicit Sealed(T v) noexcept {
		init_from(v, detail::Mix64(static_cast<uint64_t>(detail::kBuildMagic)
			^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this))
			^ 0x9E3779B97F4A7C15ull));
	}

	Sealed(const Sealed &other) noexcept
		: salt_(other.salt_),
		  canary_(other.canary_),
		  bias_(other.bias_)
	{
		for (size_t i = 0; i < sizeof(T); ++i) {
			s0_[i] = other.s0_[i];
			s1_[i] = other.s1_[i];
			s2_[i] = other.s2_[i];
		}
	}

	Sealed(Sealed &&other) noexcept
		: salt_(other.salt_),
		  canary_(other.canary_),
		  bias_(other.bias_)
	{
		for (size_t i = 0; i < sizeof(T); ++i) {
			s0_[i] = other.s0_[i];
			s1_[i] = other.s1_[i];
			s2_[i] = other.s2_[i];
		}
		other.scrub();
	}

	Sealed &operator=(const Sealed &other) noexcept {
		if (this != &other) {
			T v{};
			if (other.try_get(v)) {
				const uint64_t new_salt = detail::Mix64(salt_
					^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this))
					^ 0xD6E8FEB86659FD93ull);
				init_from(v, new_salt);
			} else {
				scrub();
				canary_ = other.canary_ ^ 0xA5A55A5A5A5A5A5Aull;
				bias_ = 1u;
			}
		}
		return *this;
	}

	Sealed &operator=(Sealed &&other) noexcept {
		if (this != &other) {
			salt_ = other.salt_;
			canary_ = other.canary_;
			bias_ = other.bias_;
			for (size_t i = 0; i < sizeof(T); ++i) {
				s0_[i] = other.s0_[i];
				s1_[i] = other.s1_[i];
				s2_[i] = other.s2_[i];
			}
			other.scrub();
		}
		return *this;
	}

	~Sealed() noexcept {
		scrub();
	}

	bool try_get(T &out) const noexcept {
		out = T{};
		if (canary_ != compute_canary(salt_, s0_, s1_, s2_) || bias_ != 0u)
			return false;
		alignas(T) uint8_t raw[sizeof(T)]{};
		uint8_t mismatch = 0u;
		for (size_t i = 0; i < sizeof(T); ++i) {
			const uint64_t k0w = detail::Mix64(salt_ ^ (static_cast<uint64_t>(i) * 0x9E3779B185EBCA87ull) ^ 0x13u);
			const uint64_t k1w = detail::Mix64(salt_ ^ (static_cast<uint64_t>(i) * 0xC2B2AE3D27D4EB4Full) ^ 0x57u);
			const uint64_t k2w = detail::Mix64(salt_ ^ (static_cast<uint64_t>(i) * 0x94D049BB133111EBull) ^ 0x9Du);

			const uint8_t a0 = static_cast<uint8_t>(k0w & 0xFFu);
			const uint8_t a1 = static_cast<uint8_t>(((k0w >> 8) & 0xFFu) | 1u);
			const uint8_t a2 = static_cast<uint8_t>((k0w >> 16) & 0xFEu);
			const uint8_t a3 = static_cast<uint8_t>((k0w >> 24) & 0xFEu);
			const uint8_t d0 = detail::PermPolyInv<uint8_t>(s0_[i], a0, a1, a2, a3);

			const uint8_t k1 = static_cast<uint8_t>(k1w & 0xFFu);
			const uint8_t m1 = static_cast<uint8_t>(((k1w >> 8) & 0xFFu) | 1u);
			const uint8_t b1 = static_cast<uint8_t>((k1w >> 16) & 0xFFu);
			const unsigned r1 = static_cast<unsigned>(((k1w >> 24) % 7u) + 1u);
			const uint8_t t1 = detail::MulMod<uint8_t>(detail::ModInvOdd<uint8_t>(m1), static_cast<uint8_t>(s1_[i] - b1));
			const uint8_t d1 = static_cast<uint8_t>(detail::Rotr8(t1, r1) ^ k1);

			const uint8_t k2a = static_cast<uint8_t>(k2w & 0xFFu);
			const uint8_t k2b = static_cast<uint8_t>((k2w >> 8) & 0xFFu);
			const unsigned r2 = static_cast<unsigned>(((k2w >> 16) % 7u) + 1u);
			const uint8_t mix2 = static_cast<uint8_t>(s0_[i] ^ detail::Rotl8(s1_[i], 3u));
			const uint8_t d2 = static_cast<uint8_t>(
				static_cast<uint8_t>(detail::Rotr8(static_cast<uint8_t>(s2_[i] ^ k2b), r2) ^ mix2) - k2a);

			mismatch |= static_cast<uint8_t>((d0 ^ d1) | (d1 ^ d2));
			raw[i] = d0;
		}
		if (mismatch == 0u)
			std::memcpy(std::addressof(out), raw, sizeof(T));
		detail::SecureZero(raw, sizeof(raw));
		return mismatch == 0u;
	}

	T get() const noexcept {
		T out{};
		try_get(out);
		return out;
	}

	void set(T v) noexcept {
		const uint64_t new_salt = detail::Mix64(salt_ ^ 0x9E3779B97F4A7C15ull ^ reinterpret_cast<uintptr_t>(this));
		init_from(v, new_salt);
	}

	explicit operator T() const noexcept { return get(); }

private:
	static uint64_t compute_canary(uint64_t salt, const uint8_t *a, const uint8_t *b, const uint8_t *c) noexcept {
		uint64_t h0 = detail::Mix64(salt ^ 0x517CC1B727220A95ull ^ (static_cast<uint64_t>(sizeof(T)) << 32));
		uint64_t h1 = detail::Mix64(salt ^ 0xD6E8FEB86659FD93ull);
		for (size_t i = 0; i < sizeof(T); ++i) {
			const uint64_t lane = static_cast<uint64_t>(a[i])
				| (static_cast<uint64_t>(b[i]) << 8)
				| (static_cast<uint64_t>(c[i]) << 16)
				| (static_cast<uint64_t>(i) << 24);
			h0 = detail::Mix64(h0 ^ lane ^ h1);
			h1 = detail::Mix64((h1 + lane + 0x9E3779B97F4A7C15ull) ^ (h0 >> 17));
		}
		return detail::Mix64(h0 ^ (h1 << 7) ^ (h1 >> 57));
	}

	void init_from(T v, uint64_t new_salt) noexcept {
		alignas(T) uint8_t raw[sizeof(T)]{};
		std::memcpy(raw, std::addressof(v), sizeof(T));
		salt_ = new_salt ? new_salt : 0x243F6A8885A308D3ull;
		bias_ = 0u;
		for (size_t i = 0; i < sizeof(T); ++i) {
			const uint64_t k0w = detail::Mix64(salt_ ^ (static_cast<uint64_t>(i) * 0x9E3779B185EBCA87ull) ^ 0x13u);
			const uint64_t k1w = detail::Mix64(salt_ ^ (static_cast<uint64_t>(i) * 0xC2B2AE3D27D4EB4Full) ^ 0x57u);
			const uint64_t k2w = detail::Mix64(salt_ ^ (static_cast<uint64_t>(i) * 0x94D049BB133111EBull) ^ 0x9Du);

			const uint8_t a0 = static_cast<uint8_t>(k0w & 0xFFu);
			const uint8_t a1 = static_cast<uint8_t>(((k0w >> 8) & 0xFFu) | 1u);
			const uint8_t a2 = static_cast<uint8_t>((k0w >> 16) & 0xFEu);
			const uint8_t a3 = static_cast<uint8_t>((k0w >> 24) & 0xFEu);
			s0_[i] = detail::PermPolyEval<uint8_t>(raw[i], a0, a1, a2, a3);

			const uint8_t k1 = static_cast<uint8_t>(k1w & 0xFFu);
			const uint8_t m1 = static_cast<uint8_t>(((k1w >> 8) & 0xFFu) | 1u);
			const uint8_t b1 = static_cast<uint8_t>((k1w >> 16) & 0xFFu);
			const unsigned r1 = static_cast<unsigned>(((k1w >> 24) % 7u) + 1u);
			const uint8_t t1 = detail::Rotl8(static_cast<uint8_t>(raw[i] ^ k1), r1);
			s1_[i] = static_cast<uint8_t>(detail::MulMod<uint8_t>(m1, t1) + b1);

			const uint8_t k2a = static_cast<uint8_t>(k2w & 0xFFu);
			const uint8_t k2b = static_cast<uint8_t>((k2w >> 8) & 0xFFu);
			const unsigned r2 = static_cast<unsigned>(((k2w >> 16) % 7u) + 1u);
			const uint8_t mix2 = static_cast<uint8_t>(s0_[i] ^ detail::Rotl8(s1_[i], 3u));
			s2_[i] = static_cast<uint8_t>(
				detail::Rotl8(static_cast<uint8_t>(static_cast<uint8_t>(raw[i] + k2a) ^ mix2), r2) ^ k2b);
		}
		canary_ = compute_canary(salt_, s0_, s1_, s2_);
		detail::SecureZero(raw, sizeof(raw));
	}

	void scrub() noexcept {
		detail::SecureZero(s0_, sizeof(s0_));
		detail::SecureZero(s1_, sizeof(s1_));
		detail::SecureZero(s2_, sizeof(s2_));
		salt_ = 0;
		canary_ = 0;
		bias_ = 0;
	}

	alignas(T) uint8_t s0_[sizeof(T)]{};
	alignas(T) uint8_t s1_[sizeof(T)]{};
	alignas(T) uint8_t s2_[sizeof(T)]{};
	uint64_t salt_{};
	uint64_t canary_{};
	uint8_t bias_{};
};

} // namespace vn

#define VN_PP_CAT_IMPL(a, b) a##b
#define VN_PP_CAT(a, b) VN_PP_CAT_IMPL(a, b)

#define VN_PROTECTED_FN(mode, ret_sig) VN_NOINLINE ret_sig

#define VN_EMIT_RECORD(rec_name, rec_kind, rec_mode, rec_flags, rec_id, rec_pair, rec_anchor, rec_aux, rec_line) \
	VN_ALLOC_MID static constexpr ::vn::MetaRecord rec_name = { \
		::vn::detail::kBuildMagic, \
		::vn::kMetaVersion, \
		static_cast<uint8_t>(rec_kind), \
		static_cast<uint8_t>(rec_mode), \
		static_cast<uint8_t>((rec_flags) | ::vn::kFlagProtectedBuild), \
		(rec_id), \
		(rec_pair), \
		VN_ANCHOR_SLOT(rec_anchor), \
		static_cast<uint64_t>(rec_aux), \
		static_cast<uint32_t>(rec_line), \
		0u, 0u, 0u, 0u, 0u, 0u, \
		::vn::detail::ComputeRecordCrc32( \
			::vn::detail::kBuildMagic, \
			::vn::kMetaVersion, \
			static_cast<uint8_t>(rec_kind), \
			static_cast<uint8_t>(rec_mode), \
			static_cast<uint8_t>((rec_flags) | ::vn::kFlagProtectedBuild), \
			(rec_id), \
			(rec_pair), \
			static_cast<uint32_t>(rec_line)) \
	}; \
	::vn::detail::KeepMetaRecord(&(rec_name), &::vn::detail::kHeadSentinel, &::vn::detail::kTailSentinel)

#define VN_SCOPE_ENTER(tag, mode) \
	constexpr uint32_t _vn_scope_id_##tag = (__COUNTER__ + 1u); \
	constexpr uint32_t _vn_scope_salt_##tag = \
		::vn::detail::TuSalt(__FILE__, static_cast<uint32_t>(__LINE__), _vn_scope_id_##tag, #tag); \
	constexpr uint32_t _vn_scope_pair_##tag = \
		(::vn::detail::Mix32(_vn_scope_salt_##tag ^ (_vn_scope_id_##tag * 0x27D4EB2Du))) | 1u; \
	static_assert(_vn_scope_id_##tag > 0u && _vn_scope_pair_##tag > 0u, ""); \
	VN_EMIT_RECORD( \
		VN_PP_CAT(_vn_rec_enter_, tag), \
		::vn::RecordKind::RegionBegin, \
		(mode), \
		::vn::kFlagHasScopePair, \
		_vn_scope_id_##tag, \
		_vn_scope_pair_##tag, \
		(&::vn::detail::MarkerAnchor<_vn_scope_id_##tag, _vn_scope_salt_##tag>), \
		0ull, \
		__LINE__); \
	::vn::detail::MarkerAnchor<_vn_scope_id_##tag, _vn_scope_salt_##tag>()

#define VN_SCOPE_EXIT(tag) \
	constexpr uint32_t _vn_scope_exit_id_##tag = (__COUNTER__ + 1u); \
	constexpr uint32_t _vn_scope_exit_salt_##tag = \
		::vn::detail::TuSalt(__FILE__, static_cast<uint32_t>(__LINE__), _vn_scope_exit_id_##tag, #tag); \
	static_assert(_vn_scope_id_##tag > 0u && _vn_scope_exit_id_##tag > _vn_scope_id_##tag, ""); \
	VN_EMIT_RECORD( \
		VN_PP_CAT(_vn_rec_exit_, tag), \
		::vn::RecordKind::RegionEnd, \
		::vn::Mode::None, \
		::vn::kFlagHasScopePair, \
		_vn_scope_exit_id_##tag, \
		_vn_scope_pair_##tag, \
		(&::vn::detail::MarkerAnchor<_vn_scope_exit_id_##tag, _vn_scope_exit_salt_##tag>), \
		0ull, \
		__LINE__); \
	::vn::detail::MarkerAnchor<_vn_scope_exit_id_##tag, _vn_scope_exit_salt_##tag>()

#define VN_VM_ENTER(tag) VN_SCOPE_ENTER(tag, ::vn::Mode::Virtualize)
#define VN_VM_EXIT(tag) VN_SCOPE_EXIT(tag)
#define VN_SHIELD_ENTER(tag) VN_SCOPE_ENTER(tag, ::vn::Mode::Shield)
#define VN_SHIELD_EXIT(tag) VN_SCOPE_EXIT(tag)

#define VN_POINT(tag) VN_POINT_IMPL(tag, __COUNTER__)
#define VN_POINT_IMPL(tag, uid) \
	do { \
		constexpr uint32_t _vn_pt_id = ((uid) + 1u); \
		constexpr uint32_t _vn_pt_salt = \
			::vn::detail::TuSalt(__FILE__, static_cast<uint32_t>(__LINE__), _vn_pt_id, #tag); \
		VN_EMIT_RECORD( \
			VN_PP_CAT(_vn_rec_pt_, uid), \
			::vn::RecordKind::Point, \
			::vn::Mode::None, \
			::vn::kFlagNone, \
			_vn_pt_id, \
			0u, \
			(&::vn::detail::MarkerAnchor<_vn_pt_id, _vn_pt_salt>), \
			0ull, \
			__LINE__); \
		::vn::detail::MarkerAnchor<_vn_pt_id, _vn_pt_salt>(); \
	} while (0)

#define VN_DECLARE_FUNCTION_RECORD(fn, mode, uid) \
	constexpr uint32_t VN_PP_CAT(_vn_public_fn_id_, uid) = static_cast<uint32_t>((uid) + 1u); \
	constexpr uint32_t VN_PP_CAT(_vn_public_fn_crc_, uid) = ::vn::detail::ComputeRecordCrc32( \
		::vn::detail::kBuildMagic, ::vn::kMetaVersion, \
		static_cast<uint8_t>(::vn::RecordKind::Function), static_cast<uint8_t>(mode), \
		::vn::kFlagProtectedBuild | ::vn::kFlagDirectTarget, VN_PP_CAT(_vn_public_fn_id_, uid), \
		0u, static_cast<uint32_t>(__LINE__)); \
	VN_ALLOC_MID static const ::vn::MetaRecord VN_PP_CAT(_vn_public_fn_rec_, uid) = { \
		::vn::detail::kBuildMagic, ::vn::kMetaVersion, \
		static_cast<uint8_t>(::vn::RecordKind::Function), static_cast<uint8_t>(mode), \
		::vn::kFlagProtectedBuild | ::vn::kFlagDirectTarget, VN_PP_CAT(_vn_public_fn_id_, uid), 0u, \
		VN_ANCHOR_SLOT(reinterpret_cast<void (*)()>(&(fn))), 0ull, static_cast<uint32_t>(__LINE__), \
		0u, 0u, 0u, 0u, 0u, 0u, VN_PP_CAT(_vn_public_fn_crc_, uid) \
	}
#define VN_PROTECT_FUNC(fn, mode) VN_PROTECT_FUNC_IMPL(fn, mode, __COUNTER__)
#define VN_PROTECT_FUNC_IMPL(fn, mode, uid) \
	do { \
		VN_DECLARE_FUNCTION_RECORD(fn, mode, uid); \
		::vn::detail::KeepMetaRecord(&VN_PP_CAT(_vn_public_fn_rec_, uid), \
			&::vn::detail::kHeadSentinel, &::vn::detail::kTailSentinel); \
	} while (0)

// Root each TU-private record and both sentinels through a per-TU .CRT$XCU
// initializer (volatile address sink) plus a non-selectany local pointer table
// so multi-TU records never collide on ODR and survive /Gw /GL /LTCG /OPT:REF /OPT:ICF.
#if defined(_MSC_VER) && !defined(__clang__)
#pragma section(".rdata$vn", read)
#define VN_KEEP_RECORD_TABLE __declspec(allocate(".rdata$vn"))
#else
#define VN_KEEP_RECORD_TABLE __attribute__((used, section(".rdata")))
#endif
#define VN_RETAIN_FUNCTION_RECORD(uid) \
	VN_KEEP_RECORD_TABLE static const ::vn::MetaRecord *const VN_PP_CAT(_vn_public_fn_keep_tbl_, uid)[] = { \
		&VN_PP_CAT(_vn_public_fn_rec_, uid), &::vn::detail::kHeadSentinel, &::vn::detail::kTailSentinel }; \
	static const int VN_PP_CAT(_vn_public_fn_keep_, uid) = ::vn::detail::KeepMetaRecordValue( \
		&VN_PP_CAT(_vn_public_fn_rec_, uid), \
		&::vn::detail::kHeadSentinel, \
		&::vn::detail::kTailSentinel)
#define VN_FUNCTION_RECORD_IMPL(fn, mode, uid) \
	namespace { \
		VN_DECLARE_FUNCTION_RECORD(fn, mode, uid); \
		VN_RETAIN_FUNCTION_RECORD(uid); \
	}
#define VN_FUNCTION_RECORD(fn, mode, uid) VN_FUNCTION_RECORD_IMPL(fn, mode, uid)
#define VN_MUTATE(fn) VN_FUNCTION_RECORD(fn, ::vn::Mode::Mutate, __COUNTER__)
#define VN_VM(fn) VN_FUNCTION_RECORD(fn, ::vn::Mode::Virtualize, __COUNTER__)
#define VN_SHIELD(fn) VN_FUNCTION_RECORD(fn, ::vn::Mode::Shield, __COUNTER__)

// The temporary owns c_str() through the full-expression, including an inline call.
// Keep a VN_STR_SCOPED owner when the pointer is used across statements.
#define VN_STR(literal) \
	([&]() noexcept { \
		constexpr uint32_t _vn_seed = ::vn::detail::Fnv1a32(__FILE__, \
			::vn::detail::Fnv1a32(__TIME__, static_cast<uint32_t>(__LINE__) ^ ((__COUNTER__ + 1u) * 0x9E3779B1u))); \
		static constexpr auto _vn_enc_str = ::vn::detail::MakeConstString<sizeof(literal), _vn_seed>(literal); \
		return _vn_enc_str.reveal(); \
	}().c_str())
#define VN_STR_SCOPED(literal) \
	([&]() noexcept { \
		constexpr uint32_t _vn_seed = ::vn::detail::Fnv1a32(__FILE__, \
			::vn::detail::Fnv1a32(__TIME__, static_cast<uint32_t>(__LINE__) ^ ((__COUNTER__ + 1u) * 0x9E3779B1u))); \
		static constexpr auto _vn_enc_str = ::vn::detail::MakeConstString<sizeof(literal), _vn_seed>(literal); \
		return _vn_enc_str.reveal(); \
	}())

namespace vn {
namespace detail {
inline uint64_t OpaqueRuntimeEntropy(uint64_t seed) noexcept {
	volatile uint64_t stack_probe = reinterpret_cast<uintptr_t>(&seed) ^ seed ^ 0x9E3779B97F4A7C15ull;
	return Mix64(stack_probe);
}
} // namespace detail

inline bool opaque_true(uint64_t seed = 0x517CC1B727220A95ull) noexcept {
	const uint64_t x = detail::OpaqueRuntimeEntropy(seed);
	const uint64_t a0 = detail::Mix64(seed ^ 0x243F6A8885A308D3ull);
	const uint64_t a1 = detail::Mix64(seed ^ 0x13198A2E03707344ull) | 1ull;
	const uint64_t a2 = detail::Mix64(seed ^ 0xA4093822299F31D0ull) & ~1ull;
	const uint64_t a3 = detail::Mix64(seed ^ 0x082EFA98EC4E6C89ull) & ~1ull;
	volatile uint64_t poly_img = detail::PermPolyEval<uint64_t>(x, a0, a1, a2, a3);
	const uint64_t recovered = detail::PermPolyInv<uint64_t>(poly_img, a0, a1, a2, a3);
	const uint64_t u = x | 1ull;
	const uint64_t u2 = u * u;
	const uint64_t u4 = u2 * u2;
	const uint64_t inv_u = detail::ModInvOdd<uint64_t>(u);
	return (recovered == x) && (((u4 - 1ull) & 0xFull) == 0ull) && ((u * inv_u) == 1ull);
}

inline bool opaque_false(uint64_t seed = 0x9E3779B97F4A7C15ull) noexcept {
	const uint64_t x = detail::OpaqueRuntimeEntropy(seed ^ 0xD6E8FEB86659FD93ull);
	const uint64_t a0 = detail::Mix64(seed ^ 0x452821E638D01377ull);
	const uint64_t a1 = detail::Mix64(seed ^ 0xBE5466CF34E90C6Cull) | 1ull;
	const uint64_t a2 = detail::Mix64(seed ^ 0xC0AC29B7C97C50DDull) & ~1ull;
	const uint64_t a3 = detail::Mix64(seed ^ 0x3F84D5B5B5470917ull) & ~1ull;
	volatile uint64_t poly_img = detail::PermPolyEval<uint64_t>(x, a0, a1, a2, a3);
	const uint64_t recovered = detail::PermPolyInv<uint64_t>(poly_img, a0, a1, a2, a3);
	const uint64_t poly5 = (x - 2ull) * (x - 1ull) * x * (x + 1ull) * (x + 2ull);
	const uint64_t u = x | 1ull;
	const uint64_t u4 = (u * u) * (u * u);
	return ((recovered ^ x) != 0ull) || ((poly5 & 7ull) != 0ull) || (((u4 - 1ull) & 0xFull) != 0ull);
}

namespace mba {
template <typename T>
inline T add(T a, T b) noexcept {
	static_assert(std::is_integral<T>::value && !std::is_same<T, bool>::value,
		"MBA requires non-bool integral type");
	using U = typename std::make_unsigned<T>::type;
	volatile U va = static_cast<U>(a);
	volatile U vb = static_cast<U>(b);
	const uint64_t e0 = detail::OpaqueRuntimeEntropy(static_cast<uint64_t>(va) ^ (static_cast<uint64_t>(vb) << 1));
	const uint64_t e1 = detail::Mix64(e0 ^ 0x6A09E667F3BCC908ull);
	const uint64_t e2 = detail::Mix64(e1 ^ 0xBB67AE8584CAA73Bull);
	const U a0 = static_cast<U>(e0);
	const U a1 = static_cast<U>(static_cast<U>(e0 >> 17) | static_cast<U>(1u));
	const U a2 = static_cast<U>(static_cast<U>(e1) & static_cast<U>(~static_cast<U>(1u)));
	const U a3 = static_cast<U>(static_cast<U>(e1 >> 23) & static_cast<U>(~static_cast<U>(1u)));
	volatile U pa = detail::PermPolyEval<U>(va, a0, a1, a2, a3);
	volatile U pb = detail::PermPolyEval<U>(vb, a0, a1, a2, a3);
	const U x = detail::PermPolyInv<U>(pa, a0, a1, a2, a3);
	const U y = detail::PermPolyInv<U>(pb, a0, a1, a2, a3);

	const U mask = static_cast<U>(e2);
	const U nmask = static_cast<U>(~mask);
	const U x0 = static_cast<U>(x & mask);
	const U x1 = static_cast<U>(x & nmask);
	const U y0 = static_cast<U>(y & nmask);
	const U y1 = static_cast<U>(y & mask);
	const U s0 = static_cast<U>(detail::MulMod<U>(static_cast<U>(2u), static_cast<U>(x0 | y0)) - static_cast<U>(x0 ^ y0));
	const U s1 = static_cast<U>(static_cast<U>(x1 ^ y1) + static_cast<U>(static_cast<U>(x1 & y1) << 1u));

	const U mul = static_cast<U>(static_cast<U>(e2 >> 19) | static_cast<U>(1u));
	const U inv_mul = detail::ModInvOdd<U>(mul);
	const U bias = static_cast<U>(e0 >> 31);
	const U as0 = static_cast<U>(detail::MulMod<U>(mul, s0) + bias);
	const U as1 = static_cast<U>(detail::MulMod<U>(mul, s1) + bias);
	const U comb = static_cast<U>(static_cast<U>(static_cast<U>(as0 | as1) + static_cast<U>(as0 & as1)) - bias);
	const U res = detail::MulMod<U>(inv_mul, static_cast<U>(comb - bias));
	return static_cast<T>(res);
}

template <typename T>
inline T sub(T a, T b) noexcept {
	static_assert(std::is_integral<T>::value && !std::is_same<T, bool>::value,
		"MBA requires non-bool integral type");
	using U = typename std::make_unsigned<T>::type;
	volatile U va = static_cast<U>(a);
	volatile U vb = static_cast<U>(b);
	const uint64_t e0 = detail::OpaqueRuntimeEntropy(static_cast<uint64_t>(va) ^ (static_cast<uint64_t>(vb) << 3) ^ 0x3C6EF372FE94F82Bull);
	const uint64_t e1 = detail::Mix64(e0 ^ 0xA54FF53A5F1D36F1ull);
	const uint64_t e2 = detail::Mix64(e1 ^ 0x510E527FADE682D1ull);
	const U a0 = static_cast<U>(e0);
	const U a1 = static_cast<U>(static_cast<U>(e0 >> 13) | static_cast<U>(1u));
	const U a2 = static_cast<U>(static_cast<U>(e1) & static_cast<U>(~static_cast<U>(1u)));
	const U a3 = static_cast<U>(static_cast<U>(e1 >> 29) & static_cast<U>(~static_cast<U>(1u)));
	volatile U pa = detail::PermPolyEval<U>(va, a0, a1, a2, a3);
	volatile U pb = detail::PermPolyEval<U>(vb, a0, a1, a2, a3);
	const U x = detail::PermPolyInv<U>(pa, a0, a1, a2, a3);
	const U y = detail::PermPolyInv<U>(pb, a0, a1, a2, a3);

	const U mask = static_cast<U>(e2);
	const U nmask = static_cast<U>(~mask);
	const U d = static_cast<U>(x & static_cast<U>(~y));
	const U e = static_cast<U>(static_cast<U>(~x) & y);
	const U d0 = static_cast<U>(d & mask);
	const U d1 = static_cast<U>(d & nmask);
	const U e0_share = static_cast<U>(e & mask);
	const U e1_share = static_cast<U>(e & nmask);

	const U mul = static_cast<U>(static_cast<U>(e2 >> 17) | static_cast<U>(1u));
	const U inv_mul = detail::ModInvOdd<U>(mul);
	const U bias = static_cast<U>(e0 >> 27);
	const U w0 = static_cast<U>(detail::MulMod<U>(mul, static_cast<U>(d0 - e0_share)) + bias);
	const U w1 = static_cast<U>(detail::MulMod<U>(mul, static_cast<U>(d1 - e1_share)) + bias);
	const U wsum = static_cast<U>(static_cast<U>(static_cast<U>(w0 | w1) + static_cast<U>(w0 & w1))
		- static_cast<U>(bias << 1u));
	const U res = detail::MulMod<U>(inv_mul, wsum);
	return static_cast<T>(res);
}

template <typename T>
inline T xor_op(T a, T b) noexcept {
	static_assert(std::is_integral<T>::value && !std::is_same<T, bool>::value,
		"MBA requires non-bool integral type");
	using U = typename std::make_unsigned<T>::type;
	volatile U va = static_cast<U>(a);
	volatile U vb = static_cast<U>(b);
	const uint64_t e0 = detail::OpaqueRuntimeEntropy(static_cast<uint64_t>(va) ^ (static_cast<uint64_t>(vb) << 5) ^ 0x9B05688C2B3E6C1Full);
	const uint64_t e1 = detail::Mix64(e0 ^ 0x1F83D9ABFB41BD6Bull);
	const uint64_t e2 = detail::Mix64(e1 ^ 0x5BE0CD19137E2179ull);
	const U a0 = static_cast<U>(e0);
	const U a1 = static_cast<U>(static_cast<U>(e0 >> 11) | static_cast<U>(1u));
	const U a2 = static_cast<U>(static_cast<U>(e1) & static_cast<U>(~static_cast<U>(1u)));
	const U a3 = static_cast<U>(static_cast<U>(e1 >> 21) & static_cast<U>(~static_cast<U>(1u)));
	volatile U pa = detail::PermPolyEval<U>(va, a0, a1, a2, a3);
	volatile U pb = detail::PermPolyEval<U>(vb, a0, a1, a2, a3);
	const U x = detail::PermPolyInv<U>(pa, a0, a1, a2, a3);
	const U y = detail::PermPolyInv<U>(pb, a0, a1, a2, a3);

	const U mask = static_cast<U>(e2);
	const U nmask = static_cast<U>(~mask);
	const U u0 = static_cast<U>(x & mask);
	const U v0 = static_cast<U>(y & mask);
	const U u1 = static_cast<U>(x & nmask);
	const U v1 = static_cast<U>(y & nmask);

	volatile U q0 = detail::PermPolyEval<U>(static_cast<U>(u0 | v0), a0, a1, a2, a3);
	volatile U q1 = detail::PermPolyEval<U>(static_cast<U>(u0 & v0), a0, a1, a2, a3);
	const U t0 = static_cast<U>(detail::PermPolyInv<U>(q0, a0, a1, a2, a3)
		- detail::PermPolyInv<U>(q1, a0, a1, a2, a3));
	const U t1 = static_cast<U>(static_cast<U>(u1 + v1) - static_cast<U>(static_cast<U>(u1 & v1) << 1u));

	const U mul = static_cast<U>(static_cast<U>(e2 >> 15) | static_cast<U>(1u));
	const U inv_mul = detail::ModInvOdd<U>(mul);
	const U bias = static_cast<U>(e0 >> 25);
	const U wx = static_cast<U>(static_cast<U>(detail::MulMod<U>(mul, t0) + bias)
		+ static_cast<U>(detail::MulMod<U>(mul, t1) - bias));
	const U res = detail::MulMod<U>(inv_mul, wx);
	return static_cast<T>(res);
}
} // namespace mba
} // namespace vn

#define VN_FLATTEN_BEGIN(state_var, initial_state) \
	const uint64_t _vn_cff_ent = ::vn::detail::OpaqueRuntimeEntropy(__LINE__); \
	volatile uint32_t _vn_cff_mask = static_cast<uint32_t>(_vn_cff_ent | 1ull); \
	volatile uint32_t _vn_cff_mul = static_cast<uint32_t>((_vn_cff_ent >> 32) | 1ull); \
	volatile uint32_t _vn_cff_bias = static_cast<uint32_t>(::vn::detail::Mix64(_vn_cff_ent ^ 0x517CC1B727220A95ull)); \
	const uint32_t _vn_cff_inv = ::vn::detail::ModInvOdd<uint32_t>(_vn_cff_mul); \
	uint32_t state_var = static_cast<uint32_t>((static_cast<uint32_t>(initial_state) * _vn_cff_mul) + _vn_cff_bias) ^ _vn_cff_mask; \
	for (bool _vn_cff_run = true; _vn_cff_run;) { \
		if (::vn::opaque_false(state_var)) { state_var ^= _vn_cff_bias; continue; } \
		switch (static_cast<uint32_t>(static_cast<uint32_t>((state_var ^ _vn_cff_mask) - _vn_cff_bias) * _vn_cff_inv)) {
#define VN_FLATTEN_CASE(state_id) \
		case static_cast<uint32_t>(state_id):
#define VN_FLATTEN_NEXT(state_var, next_state) \
		do { (state_var) = static_cast<uint32_t>((static_cast<uint32_t>(next_state) * _vn_cff_mul) + _vn_cff_bias) ^ _vn_cff_mask; } while (0); break
#define VN_FLATTEN_EXIT() \
		do { _vn_cff_run = false; } while (0); break
#define VN_FLATTEN_END() \
		default: _vn_cff_run = false; break; \
		} \
	}

#endif // VN_PLAIN

#define VN_SCOPED_STR(literal) VN_STR_SCOPED(literal)
