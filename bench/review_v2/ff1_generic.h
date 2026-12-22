// ff1_generic.h — AES-256 측정용: 블록 암호를 템플릿 인자로 받는 FF1 구현 A–D (2026-09-28)
//
//   aesx::AES256       FIPS-197 AES-256 (Nk=8, Nr=14, 240 B 라운드 키). S-box·라운드 함수는 엔진의
//                      ff1proposed::aes128 (바이트 단위 소프트웨어 S-box) 것을 그대로 사용 → AES-128 과 같은 구현 방식
//   gen::A<Cipher>     NIST FF1, 사전연산 없음, Big      (= fair::Ff1EncryptDigits 의 템플릿판)
//   gen::B<Cipher>     NIST FF1, 사전연산 없음, uint64   (= rv::NistU64NoPre)
//   gen::C<Cipher>     NIST FF1 + P-블록 사전연산, Big   (= rv::NistBigPre)
//   gen::D<Cipher>     NIST FF1 + P-블록 사전연산, uint64 = Accelerated FF1 (= rv::NistU64Pre)
// 본문은 원본과 같고 AES 타입만 템플릿 인자. uint64 경로 조건은 수정 후 기준 max(M_u, M_v) ≤ 2^56.
// AES-128 인스턴스가 원본과 같은 출력인지, AES-256 인스턴스가 NIST SP 800-38G 샘플 #7–#9 와 같은지 확인했다.
#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

#include "review_ff1.h"   // rv::(pow_u64_below, U64_LIMIT, make_P, q_len, check_domain, put_be, bitlen_u64), ff1proposed::*

namespace aesx {

using AES128 = ff1proposed::aes128::AES;

struct AES256 {
    uint8_t rk[240];
    explicit AES256(const std::array<uint8_t, 32>& key) { expand(key.data()); }
    void expand(const uint8_t* key) {
        using namespace ff1proposed::aes128;
        memcpy(rk, key, 32);
        uint8_t t[4];
        for (int i = 8, r = 1; i < 60; ++i) {
            memcpy(t, rk + 4 * (i - 1), 4);
            if (i % 8 == 0) {
                uint8_t x = t[0]; t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = x;
                t[0] = sbox[t[0]]; t[1] = sbox[t[1]]; t[2] = sbox[t[2]]; t[3] = sbox[t[3]];
                t[0] ^= Rcon[r++];
            } else if (i % 8 == 4) {
                t[0] = sbox[t[0]]; t[1] = sbox[t[1]]; t[2] = sbox[t[2]]; t[3] = sbox[t[3]];
            }
            for (int j = 0; j < 4; ++j) rk[4 * i + j] = rk[4 * (i - 8) + j] ^ t[j];
        }
    }
    void enc_block(const uint8_t in[16], uint8_t out[16]) const {
        using namespace ff1proposed::aes128;
        memcpy(out, in, 16);
        AddRoundKey(out, rk);
        for (int r = 1; r <= 13; ++r) { SubBytes(out); ShiftRows(out); MixColumns(out); AddRoundKey(out, rk + 16 * r); }
        SubBytes(out); ShiftRows(out); AddRoundKey(out, rk + 224);
    }
};

} // namespace aesx

namespace gen {

using namespace ff1proposed;
using std::vector;

template <class Cipher>
static vector<uint8_t> prf_mac(const Cipher& aes, const vector<uint8_t>& data) {        // = ns3::ff1nist::PRF_mac
    if (data.empty() || data.size() % 16 != 0) throw std::runtime_error("PRF: input must be multiple of 16 bytes");
    uint8_t state[16] = {}, out[16];
    for (size_t off = 0; off < data.size(); off += 16) {
        uint8_t blk[16];
        memcpy(blk, data.data() + off, 16);
        for (int i = 0; i < 16; ++i) blk[i] ^= state[i];
        aes.enc_block(blk, out);
        memcpy(state, out, 16);
    }
    return vector<uint8_t>(state, state + 16);
}
template <class Cipher>
static vector<uint8_t> expand(const Cipher& aes, const uint8_t R[16], uint32_t d) {    // = ns3::ff1nist::Expand
    vector<uint8_t> S;
    S.reserve(d);
    size_t need = std::min((size_t)16, (size_t)d);
    S.insert(S.end(), R, R + need);
    for (uint32_t j = 1; j < ns3::ff1nist::CeilDiv(d, 16); ++j) {
        uint8_t inp[16];
        memcpy(inp, R, 16);
        uint32_t jv = j;
        for (int k = 15; k >= 0 && jv > 0; k--) { inp[k] ^= (jv & 0xff); jv >>= 8; }
        uint8_t blk[16];
        aes.enc_block(inp, blk);
        need = std::min((size_t)16, (size_t)d - S.size());
        S.insert(S.end(), blk, blk + need);
    }
    return S;
}
template <class Cipher>
static inline uint64_t sample_u64(const Cipher& aes, const uint8_t R[16], uint32_t d, uint64_t M) {   // = rv::sample_u64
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

// ───── A: 사전연산 없음, Big (fair::Ff1EncryptDigits 와 같은 본문) ─────
template <class Cipher>
static vector<uint32_t> A(uint32_t radix, const Cipher& aes, const vector<uint8_t>& tweak, const vector<uint32_t>& X) {
    using ns3::ff1nist::PutU32BE; using ns3::ff1nist::CeilDiv;
    const uint32_t n = (uint32_t)X.size();
    if (n < 2) throw std::runtime_error("FF1 requires n>=2");
    Big rn = pow_radix(radix, n);
    if (cmp_big(rn, Big(1000000ull)) < 0) throw std::runtime_error("radix^n >= 1,000,000 not met");
    uint32_t u = n / 2, v = n - u;
    vector<uint32_t> Av(X.begin(), X.begin() + u);
    vector<uint32_t> Bv(X.begin() + u, X.end());
    Big Mu = pow_radix(radix, u);
    Big Mv = pow_radix(radix, v);
    uint32_t b;
    { Big mv1 = sub_big(Mv, Big(1)); b = (uint32_t)((bitlen_big(mv1) + 7) / 8); }
    vector<uint8_t> P(16, 0);
    P[0] = 0x01; P[1] = 0x02; P[2] = 0x01;
    P[3] = (radix >> 16) & 0xff; P[4] = (radix >> 8) & 0xff; P[5] = radix & 0xff;
    P[6] = 0x0A; P[7] = u & 0xff;
    PutU32BE(&P[8], n);
    PutU32BE(&P[12], (uint32_t)tweak.size());
    for (uint32_t i = 0; i < 10; ++i) {
        uint32_t m = (i % 2 == 0) ? u : v;
        const Big& mod = (i % 2 == 0) ? Mu : Mv;
        Big numB = NUMradix(Bv, radix);
        vector<uint8_t> numBbytes = big_to_bytes_be(numB, b);
        vector<uint8_t> Q = tweak;
        { int pad = (int)((-(int)tweak.size() - (int)b - 1) % 16); if (pad < 0) pad += 16; Q.insert(Q.end(), pad, 0x00); }
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numBbytes.begin(), numBbytes.end());
        if (Q.size() % 16) Q.insert(Q.end(), 16 - (Q.size() % 16), 0x00);
        vector<uint8_t> PQ;
        PQ.reserve(P.size() + Q.size());
        PQ.insert(PQ.end(), P.begin(), P.end());
        PQ.insert(PQ.end(), Q.begin(), Q.end());
        auto R_vec = prf_mac(aes, PQ);
        uint8_t R[16];
        memcpy(R, R_vec.data(), 16);
        uint32_t d = 4 * CeilDiv(b, 4) + 4;
        vector<uint8_t> S = expand(aes, R, d);
        StreamMod sm;
        sm.init(mod);
        for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
        Big y_mod = sm.finish();
        Big numA = NUMradix(Av, radix);
        Big suma = add_big(numA, y_mod);
        if (cmp_big(suma, mod) >= 0) suma = sub_big(suma, mod);
        vector<uint32_t> Cv = STRm_radix(suma, radix, m);
        Av.swap(Bv);
        Bv.swap(Cv);
    }
    vector<uint32_t> out;
    out.reserve(n);
    out.insert(out.end(), Av.begin(), Av.end());
    out.insert(out.end(), Bv.begin(), Bv.end());
    return out;
}

// ───── B: 사전연산 없음, uint64 (rv::NistU64NoPre 와 같은 본문) ─────
template <class Cipher>
static vector<uint32_t> B(uint32_t radix, const Cipher& aes, const vector<uint8_t>& tweak, const vector<uint32_t>& X) {
    const uint32_t n = (uint32_t)X.size();
    rv::check_domain(radix, n);
    const uint32_t u = n / 2, v = n - u;
    uint64_t Mu, Mv;
    if (!rv::pow_u64_below(radix, u, rv::U64_LIMIT, Mu) || !rv::pow_u64_below(radix, v, rv::U64_LIMIT, Mv))
        throw std::runtime_error("uint64 fast path not applicable");
    const uint32_t b = (rv::bitlen_u64(Mv - 1) + 7) / 8;
    const uint32_t d = 4 * ((b + 3) / 4) + 4;
    const uint32_t t = (uint32_t)tweak.size();
    const uint32_t ql = rv::q_len(t, b);
    if (ql > 64) throw std::runtime_error("tweak too long for fixed Q buffer");
    uint8_t P[16];
    rv::make_P(P, radix, u, n, t);
    vector<uint32_t> Av(X.begin(), X.begin() + u);
    vector<uint32_t> Bv(X.begin() + u, X.end());
    for (uint32_t i = 0; i < 10; ++i) {
        const uint64_t Mval = (i % 2 == 0) ? Mu : Mv;
        const uint32_t m = (i % 2 == 0) ? u : v;
        const uint64_t numB = NUMradix_u64(Bv, radix);
        uint8_t Q[64] = {0};
        if (t) memcpy(Q, tweak.data(), t);
        Q[ql - b - 1] = (uint8_t)i;
        rv::put_be(Q + ql - b, numB, b);
        uint8_t st[16], blk[16];
        aes.enc_block(P, st);
        for (uint32_t off = 0; off < ql; off += 16) {
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
            aes.enc_block(blk, st);
        }
        const uint64_t y = sample_u64(aes, st, d, Mval);
        const uint64_t numA = NUMradix_u64(Av, radix);
        const uint64_t c = (numA + y) % Mval;
        auto Cv = STRm_u64(c, radix, m);
        Av.swap(Bv);
        Bv.swap(Cv);
    }
    vector<uint32_t> Y(Av);
    Y.insert(Y.end(), Bv.begin(), Bv.end());
    return Y;
}

// ───── C: P-블록 사전연산, Big (rv::NistBigPre 와 같은 본문) ─────
template <class Cipher>
struct C {
    const Cipher& aes;
    uint32_t radix, n, u, v, b, d;
    Big Mu, Mv;
    vector<uint8_t> tweak;
    uint8_t stateP[16];
    C(const Cipher& a, uint32_t radix_, uint32_t n_, const vector<uint8_t>& tweak_) : aes(a), radix(radix_), n(n_), tweak(tweak_) {
        if (n < 2) throw std::runtime_error("FF1 requires n>=2");
        Big rn = pow_radix(radix, n);
        if (cmp_big(rn, Big(1000000ull)) < 0) throw std::runtime_error("radix^n >= 1,000,000 not met");
        u = n / 2; v = n - u;
        Mu = pow_radix(radix, u);
        Mv = pow_radix(radix, v);
        { Big mv1 = sub_big(Mv, Big(1)); b = (uint32_t)((bitlen_big(mv1) + 7) / 8); }
        d = 4 * ns3::ff1nist::CeilDiv(b, 4) + 4;
        uint8_t P[16];
        rv::make_P(P, radix, u, n, (uint32_t)tweak.size());
        aes.enc_block(P, stateP);
    }
    vector<uint32_t> encrypt(const vector<uint32_t>& X) const {
        if ((uint32_t)X.size() != n) throw std::runtime_error("input length must equal session n");
        vector<uint32_t> Av(X.begin(), X.begin() + u);
        vector<uint32_t> Bv(X.begin() + u, X.end());
        for (uint32_t i = 0; i < 10; ++i) {
            uint32_t m = (i % 2 == 0) ? u : v;
            const Big& mod = (i % 2 == 0) ? Mu : Mv;
            Big numB = NUMradix(Bv, radix);
            vector<uint8_t> numBbytes = big_to_bytes_be(numB, b);
            vector<uint8_t> Q = tweak;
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
            vector<uint8_t> S = expand(aes, R, d);
            StreamMod sm;
            sm.init(mod);
            for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
            Big y_mod = sm.finish();
            Big numA = NUMradix(Av, radix);
            Big suma = add_big(numA, y_mod);
            if (cmp_big(suma, mod) >= 0) suma = sub_big(suma, mod);
            vector<uint32_t> Cv = STRm_radix(suma, radix, m);
            Av.swap(Bv);
            Bv.swap(Cv);
        }
        vector<uint32_t> out;
        out.reserve(n);
        out.insert(out.end(), Av.begin(), Av.end());
        out.insert(out.end(), Bv.begin(), Bv.end());
        return out;
    }
};

// ───── D: P-블록 사전연산, uint64 = Accelerated FF1 (rv::NistU64Pre 와 같은 본문) ─────
template <class Cipher>
struct D {
    const Cipher& aes;
    uint32_t radix, n, u, v, b, d, t, ql;
    uint64_t Mu, Mv;
    vector<uint8_t> tweak;
    uint8_t stateP[16];
    D(const Cipher& a, uint32_t radix_, uint32_t n_, const vector<uint8_t>& tweak_) : aes(a), radix(radix_), n(n_), tweak(tweak_) {
        rv::check_domain(radix, n);
        u = n / 2; v = n - u;
        if (!rv::pow_u64_below(radix, u, rv::U64_LIMIT, Mu) || !rv::pow_u64_below(radix, v, rv::U64_LIMIT, Mv))
            throw std::runtime_error("uint64 fast path not applicable");
        b = (rv::bitlen_u64(Mv - 1) + 7) / 8;
        d = 4 * ((b + 3) / 4) + 4;
        t = (uint32_t)tweak.size();
        ql = rv::q_len(t, b);
        if (ql > 64) throw std::runtime_error("tweak too long for fixed Q buffer");
        uint8_t P[16];
        rv::make_P(P, radix, u, n, t);
        aes.enc_block(P, stateP);
    }
    vector<uint32_t> encrypt(const vector<uint32_t>& X) const {
        if ((uint32_t)X.size() != n) throw std::runtime_error("input length must equal session n");
        vector<uint32_t> Av(X.begin(), X.begin() + u);
        vector<uint32_t> Bv(X.begin() + u, X.end());
        for (uint32_t i = 0; i < 10; ++i) {
            const uint64_t Mval = (i % 2 == 0) ? Mu : Mv;
            const uint32_t m = (i % 2 == 0) ? u : v;
            const uint64_t numB = NUMradix_u64(Bv, radix);
            uint8_t Q[64] = {0};
            if (t) memcpy(Q, tweak.data(), t);
            Q[ql - b - 1] = (uint8_t)i;
            rv::put_be(Q + ql - b, numB, b);
            uint8_t st[16], blk[16];
            memcpy(st, stateP, 16);
            for (uint32_t off = 0; off < ql; off += 16) {
                for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
                aes.enc_block(blk, st);
            }
            const uint64_t y = sample_u64(aes, st, d, Mval);
            const uint64_t numA = NUMradix_u64(Av, radix);
            const uint64_t c = (numA + y) % Mval;
            auto Cv = STRm_u64(c, radix, m);
            Av.swap(Bv);
            Bv.swap(Cv);
        }
        vector<uint32_t> Y(Av);
        Y.insert(Y.end(), Bv.begin(), Bv.end());
        return Y;
    }
};

} // namespace gen
