// review_ff1.h — 리뷰 대응 요인 비교([1])용 NIST FF1 변형 구현 (2026-09-28)
//
// 요인 1: 사전연산 (없음 / P-블록 세션 사전연산)
// 요인 2: 산술 (임의 정밀도 Big / uint64 고속 경로)
//
//   A  NIST FF1, 사전연산 없음, Big         → fair::Ff1EncryptDigits (bench/fair_v2/fair_crypto.h)
//   B  NIST FF1, 사전연산 없음, uint64      → rv::NistU64NoPre            (이 파일)
//   C  NIST FF1 + P-블록 사전연산, Big      → rv::NistBigPre              (이 파일)
//   D  NIST FF1 + P-블록 사전연산, uint64   → rv::NistU64Pre              (이 파일)
//   E  Proposed FF1 (3계층 사전연산 + 고속 경로) → ff1proposed::FF1Proposed, m_fast=true
//
// B·C·D는 NIST SP 800-38G Algorithm 7(FF1.Encrypt)을 그대로 계산하므로 출력이 NIST FF1과 바이트 단위로 같아야 한다
// (같음을 확인했다).
//
// "P-블록 사전연산"의 범위: 입력 X와 무관한 세션 값 {radix^u, radix^v, b, d, P, state_P = CIPH_K(P)}를 세션 생성 시 1회 계산.
//   라운드마다 PRF = CBC-MAC(state_P, Q) 로 Q 블록만 처리 (NIST 결과와 동일: CBC-MAC(P‖Q)의 첫 블록을 미리 계산한 것).
//   n=27, radix=2, 빈 트윅이면 |Q| = 16 B 이므로 라운드당 AES 1회 → 패킷당 10회 (사전연산 없음은 20회).
//
// uint64 고속 경로 구현은 E(ff1-engine-proposed.h encrypt_fast, :527-551)와 같은 형태를 따름:
//   A/B 반쪽은 std::vector, NUMradix_u64 / STRm_u64 사용, 블록 버퍼는 스택 배열.
//   차이: y 는 NIST 규격대로 S의 앞 d 바이트(n=27에서 d=8)에서 계산하며, 스트리밍 mod는 바이트마다 줄여 uint64만 사용.
#pragma once
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>
#include <memory>

#include "fair_crypto.h"   // fair::Ff1EncryptDigits (A), AES alias, ns3::ff1nist, ff1proposed

namespace rv {

using namespace ff1proposed;   // Big, pow_radix, sub_big, bitlen_big, NUMradix(_u64), STRm_radix, STRm_u64, StreamMod ...

static const uint64_t U64_LIMIT = (1ull << 56);   // 모듈러 상한 M ≤ 2^56: acc < M 이면 256·acc + 255 < 2^64, A + y < 2^57

// radix^e ≤ lim 이면 true (out = radix^e).
// 2026-09-28 수정: 이전에는 radix^e ≤ lim − 1 (M < 2^56) 로 M = 2^56 을 제외했음 → 경계 포함으로 변경.
//   n=27, radix=2 (M = 2^14) 의 동작은 바뀌지 않음.
static inline bool pow_u64_below(uint32_t radix, uint32_t e, uint64_t lim, uint64_t& out) {
    uint64_t p = 1;
    for (uint32_t i = 0; i < e; ++i) { if (p > lim / radix) return false; p *= radix; }
    out = p;
    return true;
}
static inline uint32_t bitlen_u64(uint64_t x) { uint32_t n = 0; while (x) { ++n; x >>= 1; } return n; }
static inline void put_be(uint8_t* o, uint64_t v, uint32_t nbytes) {
    for (int k = (int)nbytes - 1; k >= 0; --k) { o[k] = (uint8_t)(v & 0xFF); v >>= 8; }
}
static inline void make_P(uint8_t P[16], uint32_t radix, uint32_t u, uint32_t n, uint32_t t) {
    P[0] = 0x01; P[1] = 0x02; P[2] = 0x01;
    P[3] = (radix >> 16) & 0xff; P[4] = (radix >> 8) & 0xff; P[5] = radix & 0xff;
    P[6] = 0x0A; P[7] = u & 0xff;
    ns3::ff1nist::PutU32BE(&P[8], n);
    ns3::ff1nist::PutU32BE(&P[12], t);
}
static inline uint32_t q_len(uint32_t t, uint32_t b) {
    uint32_t pad = (16 - ((t + b + 1) % 16)) % 16;
    return t + pad + 1 + b;
}
static inline void check_domain(uint32_t radix, uint32_t n) {
    if (n < 2) throw std::runtime_error("FF1 requires n>=2");
    uint64_t p = 1; uint32_t k = 0;
    while (k < n && p < 1000000ull) { p *= radix; ++k; }
    if (p < 1000000ull) throw std::runtime_error("radix^n >= 1,000,000 not met");
}

// S = R ‖ CIPH(R⊕[1]) ‖ … 의 앞 d 바이트를 NUM 으로 읽어 mod M (NIST Alg.7 step 6.iv–vi)
static inline uint64_t sample_u64(const AES& aes, const uint8_t R[16], uint32_t d, uint64_t M) {
    uint64_t acc = 0;
    uint8_t blk[16];
    for (uint32_t idx = 0; idx < d; ++idx) {
        uint32_t j = idx / 16, k = idx % 16;
        uint8_t byte;
        if (j == 0) {
            byte = R[k];
        } else {
            if (k == 0) {
                uint8_t inp[16];
                memcpy(inp, R, 16);
                uint32_t jv = j;
                for (int q = 15; q >= 0 && jv > 0; q--) { inp[q] ^= (jv & 0xff); jv >>= 8; }
                aes.enc_block(inp, blk);
            }
            byte = blk[k];
        }
        acc = (acc * 256 + byte) % M;
    }
    return acc;
}

// ───────── B: 사전연산 없음 + uint64 ─────────
static std::vector<uint32_t> NistU64NoPre(uint32_t radix, const AES& aes,
                                          const std::vector<uint8_t>& tweak, const std::vector<uint32_t>& X) {
    const uint32_t n = (uint32_t)X.size();
    check_domain(radix, n);
    const uint32_t u = n / 2, v = n - u;
    uint64_t Mu, Mv;
    if (!pow_u64_below(radix, u, U64_LIMIT, Mu) || !pow_u64_below(radix, v, U64_LIMIT, Mv))
        throw std::runtime_error("uint64 fast path not applicable");
    const uint32_t b = (bitlen_u64(Mv - 1) + 7) / 8;
    const uint32_t d = 4 * ((b + 3) / 4) + 4;
    const uint32_t t = (uint32_t)tweak.size();
    const uint32_t ql = q_len(t, b);
    if (ql > 64) throw std::runtime_error("tweak too long for fixed Q buffer");
    uint8_t P[16];
    make_P(P, radix, u, n, t);

    std::vector<uint32_t> A(X.begin(), X.begin() + u);
    std::vector<uint32_t> B(X.begin() + u, X.end());
    for (uint32_t i = 0; i < 10; ++i) {
        const uint64_t Mval = (i % 2 == 0) ? Mu : Mv;
        const uint32_t m    = (i % 2 == 0) ? u : v;
        const uint64_t numB = NUMradix_u64(B, radix);
        uint8_t Q[64] = {0};
        if (t) memcpy(Q, tweak.data(), t);
        Q[ql - b - 1] = (uint8_t)i;
        put_be(Q + ql - b, numB, b);
        uint8_t st[16], blk[16];
        aes.enc_block(P, st);                                   // CBC-MAC: P 블록 (IV = 0)
        for (uint32_t off = 0; off < ql; off += 16) {           // Q 블록들
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
            aes.enc_block(blk, st);
        }
        const uint64_t y    = sample_u64(aes, st, d, Mval);
        const uint64_t numA = NUMradix_u64(A, radix);
        const uint64_t c    = (numA + y) % Mval;
        auto C = STRm_u64(c, radix, m);
        A.swap(B);
        B.swap(C);
    }
    std::vector<uint32_t> Y(A);
    Y.insert(Y.end(), B.begin(), B.end());
    return Y;
}

// ───────── C: P-블록 사전연산 + Big ─────────
struct NistBigPre {
    const AES& aes;
    uint32_t radix, n, u, v, b, d;
    Big Mu, Mv;
    std::vector<uint8_t> tweak;
    uint8_t stateP[16];

    NistBigPre(const AES& a, uint32_t radix_, uint32_t n_, const std::vector<uint8_t>& tweak_)
        : aes(a), radix(radix_), n(n_), tweak(tweak_) {
        if (n < 2) throw std::runtime_error("FF1 requires n>=2");
        Big rn = pow_radix(radix, n);
        if (cmp_big(rn, Big(1000000ull)) < 0) throw std::runtime_error("radix^n >= 1,000,000 not met");
        u = n / 2; v = n - u;
        Mu = pow_radix(radix, u);
        Mv = pow_radix(radix, v);
        { Big mv1 = sub_big(Mv, Big(1)); b = (uint32_t)((bitlen_big(mv1) + 7) / 8); }
        d = 4 * ns3::ff1nist::CeilDiv(b, 4) + 4;
        uint8_t P[16];
        make_P(P, radix, u, n, (uint32_t)tweak.size());
        aes.enc_block(P, stateP);                               // state_P = CIPH_K(P)
    }

    // fair::Ff1EncryptDigits 와 같은 라운드 본체. 차이: PRF를 state_P 에서 시작해 Q 블록만 처리.
    std::vector<uint32_t> encrypt(const std::vector<uint32_t>& X) const {
        if ((uint32_t)X.size() != n) throw std::runtime_error("input length must equal session n");
        std::vector<uint32_t> A(X.begin(), X.begin() + u);
        std::vector<uint32_t> B(X.begin() + u, X.end());
        for (uint32_t i = 0; i < 10; ++i) {
            uint32_t m = (i % 2 == 0) ? u : v;
            const Big& mod = (i % 2 == 0) ? Mu : Mv;
            Big numB = NUMradix(B, radix);
            std::vector<uint8_t> numBbytes = big_to_bytes_be(numB, b);
            std::vector<uint8_t> Q = tweak;
            { int pad = (int)((-(int)tweak.size() - (int)b - 1) % 16); if (pad < 0) pad += 16; Q.insert(Q.end(), pad, 0x00); }
            Q.push_back((uint8_t)i);
            Q.insert(Q.end(), numBbytes.begin(), numBbytes.end());
            if (Q.size() % 16) Q.insert(Q.end(), 16 - (Q.size() % 16), 0x00);
            uint8_t R[16], blk[16];
            memcpy(R, stateP, 16);
            for (size_t off = 0; off < Q.size(); off += 16) {
                for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ R[k];
                aes.enc_block(blk, R);
            }
            std::vector<uint8_t> S = ns3::ff1nist::Expand(aes, R, d);
            StreamMod sm;
            sm.init(mod);
            for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
            Big y_mod = sm.finish();
            Big numA = NUMradix(A, radix);
            Big suma = add_big(numA, y_mod);
            if (cmp_big(suma, mod) >= 0) suma = sub_big(suma, mod);
            std::vector<uint32_t> C = STRm_radix(suma, radix, m);
            A.swap(B);
            B.swap(C);
        }
        std::vector<uint32_t> out;
        out.reserve(n);
        out.insert(out.end(), A.begin(), A.end());
        out.insert(out.end(), B.begin(), B.end());
        return out;
    }
};

// ───────── D: P-블록 사전연산 + uint64 ─────────
struct NistU64Pre {
    const AES& aes;
    uint32_t radix, n, u, v, b, d, t, ql;
    uint64_t Mu, Mv;
    std::vector<uint8_t> tweak;
    uint8_t stateP[16];

    NistU64Pre(const AES& a, uint32_t radix_, uint32_t n_, const std::vector<uint8_t>& tweak_)
        : aes(a), radix(radix_), n(n_), tweak(tweak_) {
        check_domain(radix, n);
        u = n / 2; v = n - u;
        if (!pow_u64_below(radix, u, U64_LIMIT, Mu) || !pow_u64_below(radix, v, U64_LIMIT, Mv))
            throw std::runtime_error("uint64 fast path not applicable");
        b = (bitlen_u64(Mv - 1) + 7) / 8;
        d = 4 * ((b + 3) / 4) + 4;
        t = (uint32_t)tweak.size();
        ql = q_len(t, b);
        if (ql > 64) throw std::runtime_error("tweak too long for fixed Q buffer");
        uint8_t P[16];
        make_P(P, radix, u, n, t);
        aes.enc_block(P, stateP);                               // state_P = CIPH_K(P)
    }

    std::vector<uint32_t> encrypt(const std::vector<uint32_t>& X) const {
        if ((uint32_t)X.size() != n) throw std::runtime_error("input length must equal session n");
        std::vector<uint32_t> A(X.begin(), X.begin() + u);
        std::vector<uint32_t> B(X.begin() + u, X.end());
        for (uint32_t i = 0; i < 10; ++i) {
            const uint64_t Mval = (i % 2 == 0) ? Mu : Mv;
            const uint32_t m    = (i % 2 == 0) ? u : v;
            const uint64_t numB = NUMradix_u64(B, radix);
            uint8_t Q[64] = {0};
            if (t) memcpy(Q, tweak.data(), t);
            Q[ql - b - 1] = (uint8_t)i;
            put_be(Q + ql - b, numB, b);
            uint8_t st[16], blk[16];
            memcpy(st, stateP, 16);                             // CBC-MAC 을 state_P 에서 이어서
            for (uint32_t off = 0; off < ql; off += 16) {
                for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
                aes.enc_block(blk, st);
            }
            const uint64_t y    = sample_u64(aes, st, d, Mval);
            const uint64_t numA = NUMradix_u64(A, radix);
            const uint64_t c    = (numA + y) % Mval;
            auto C = STRm_u64(c, radix, m);
            A.swap(B);
            B.swap(C);
        }
        std::vector<uint32_t> Y(A);
        Y.insert(Y.end(), B.begin(), B.end());
        return Y;
    }
};

// ───────── Accelerated FF1: 경로 자동 선택 (2026-09-28 추가) ─────────
// max(radix^u, radix^v) ≤ 2^56 이면 uint64 고속 경로(NistU64Pre), 아니면 임의 정밀도(NistBigPre)로 폴백.
// 두 경로 모두 NIST FF1 과 같은 출력. n=27, radix=2 에서는 항상 NistU64Pre 를 그대로 호출한다.
struct AccelFF1 {
    std::unique_ptr<NistU64Pre> u64;
    std::unique_ptr<NistBigPre> big;
    AccelFF1(const AES& a, uint32_t radix, uint32_t n, const std::vector<uint8_t>& tweak) {
        uint64_t mu, mv;
        const uint32_t u = n / 2, v = n - u;
        if (n >= 2 && pow_u64_below(radix, u, U64_LIMIT, mu) && pow_u64_below(radix, v, U64_LIMIT, mv))
            u64.reset(new NistU64Pre(a, radix, n, tweak));
        else
            big.reset(new NistBigPre(a, radix, n, tweak));
    }
    bool fast() const { return (bool)u64; }
    std::vector<uint32_t> encrypt(const std::vector<uint32_t>& X) const { return u64 ? u64->encrypt(X) : big->encrypt(X); }
};

} // namespace rv
