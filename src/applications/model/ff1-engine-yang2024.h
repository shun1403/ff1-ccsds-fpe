// src/applications/model/ff1-engine-yang2024.h
// Yang, X.-W.; Wang, L.; Xing, M.-L.; Li, Q.
// "Improved Execution Efficiency of FPE Scheme Algorithm Based on Structural Optimization."
// Electronics 2024, 13, 4007.  https://doi.org/10.3390/electronics13204007
//
// 논문에 기술된 3가지 최적화를 명세대로 재구현 (저자 원본 코드는 미공개):
//   4.1 Preprocessing       : 불변 P 블록의 CBC-MAC 중간값(state_P)을 세션당 1회 사전 계산
//   4.2 Structure Opt.      : Feistel 라운드 내내 문자열↔big integer 변환을 제거,
//                             좌/우 반(half)을 big integer로 유지 (경계에서만 변환)
//   4.3 Format Conv. Opt.   : NUMradix/STRradix 를 ⌊32/log2(radix)⌋ 자리씩 32비트 청크로 처리
//
// 정확성: 이 최적화들은 순수 성능 최적화이므로 출력은 표준 NIST FF1 과 반드시 동일.
//         → NIST SP800-38G 샘플 벡터 및 검증된 ff1nist 엔진과 교차 검증으로 보장.
//
// 주의: 저자 원본 구현 재현이 아니라 "논문 명세대로 재구현 + NIST 벡터 검증"이다.
//             본 프로젝트의 Proposed FF1 과의 차이:
//               - Yang2024 는 state_P 만 사전계산(라운드별 T_block[i] 사전계산 없음)
//               - Yang2024 는 big integer(32비트 배열)+청크 변환 유지 (uint64 fast path 없음)
#ifndef NS3_FF1_ENGINE_YANG2024_H
#define NS3_FF1_ENGINE_YANG2024_H

#include "ff1-engine-proposed.h"   // Big, aes128::AES, NUMradix/STRm_radix, StreamMod, pow_radix ...

#include <cstdint>
#include <cstring>
#include <vector>
#include <array>
#include <stdexcept>
#include <algorithm>

namespace ns3 {
namespace ff1yang {

using ff1proposed::Big;
using ff1proposed::cmp_big;
using ff1proposed::add_big;
using ff1proposed::sub_big;
using ff1proposed::mul_small;
using ff1proposed::add_small;
using ff1proposed::divmod_small;
using ff1proposed::pow_radix;
using ff1proposed::bitlen_big;
using ff1proposed::big_to_bytes_be;
using ff1proposed::StreamMod;

static inline uint32_t CeilDiv(uint32_t a, uint32_t b) { return (a + b - 1) / b; }
static inline void PutU32BE(uint8_t* o, uint32_t v) {
    o[0]=(v>>24)&0xff; o[1]=(v>>16)&0xff; o[2]=(v>>8)&0xff; o[3]=v&0xff;
}

// ── 4.3 청크 단위 자릿수 변환 ────────────────────────────────────────────────
// radix^c < 2^32 를 만족하는 최대 c 를 구해, c 자리씩 32비트 레지스터에 모은 뒤
// big integer 곱/나눗셈을 1회로 묶는다 (논문 식 (4)-(7)).
static inline uint32_t chunk_c(uint32_t radix, uint32_t& mult_full) {
    uint64_t cap = 1; uint32_t c = 0;
    while (cap * radix <= 0xFFFFFFFFull) { cap *= radix; ++c; }
    if (c == 0) { c = 1; cap = radix; }   // radix ≤ 65536 이므로 항상 c ≥ 1
    mult_full = (uint32_t)cap;             // = radix^c  (≤ 2^32-1)
    return c;
}

// digits(big-endian, 각 원소 0..radix-1) → Big
static inline Big chunked_num_radix(const std::vector<uint32_t>& X, uint32_t radix) {
    uint32_t mult_full; uint32_t c = chunk_c(radix, mult_full);
    Big acc(0);
    size_t i = 0, n = X.size();
    while (i < n) {
        size_t take = std::min((size_t)c, n - i);
        uint32_t chunk = 0, mult = 1;
        for (size_t k = 0; k < take; ++k) { chunk = chunk * radix + X[i+k]; mult *= radix; }
        acc = mul_small(acc, mult);
        acc = add_small(acc, chunk);
        i += take;
    }
    acc.normalize();
    return acc;
}

// Big → m 자리 digits(big-endian)
static inline std::vector<uint32_t> chunked_str_radix(Big x, uint32_t radix, size_t m) {
    uint32_t mult_full; uint32_t c = chunk_c(radix, mult_full);
    std::vector<uint32_t> out(m, 0);
    size_t pos = m;
    while (pos > 0) {
        size_t take = std::min((size_t)c, pos);
        uint32_t mult = 1;
        for (size_t k = 0; k < take; ++k) mult *= radix;
        uint32_t rem = 0;
        x = divmod_small(x, mult, rem);
        for (size_t k = 0; k < take; ++k) { out[pos-1-k] = rem % radix; rem /= radix; }
        pos -= take;
    }
    return out;
}

// ── Expand (NIST FF1 과 동일): R, CIPH(R⊕[1]), ... 로 d 바이트 ────────────────
static inline void Expand(const ff1proposed::aes128::AES& aes,
                          const uint8_t R[16], uint32_t d, std::vector<uint8_t>& S) {
    S.clear(); S.reserve(d);
    size_t need = std::min((size_t)16, (size_t)d);
    S.insert(S.end(), R, R+need);
    for (uint32_t j = 1; j < CeilDiv(d,16); ++j) {
        uint8_t inp[16]; memcpy(inp, R, 16);
        uint32_t jv = j;
        for (int k=15; k>=0 && jv>0; --k) { inp[k] ^= (jv & 0xff); jv >>= 8; }
        uint8_t blk[16]; aes.enc_block(inp, blk);
        need = std::min((size_t)16, (size_t)d - S.size());
        S.insert(S.end(), blk, blk+need);
    }
}

// ── Yang2024 세션 엔진 ───────────────────────────────────────────────────────
struct Ff1Yang2024 {
    uint32_t radix, n, u, v, b, d;
    std::vector<uint8_t> tweak;
    Big Mu, Mv;
    ff1proposed::aes128::AES aes;
    std::array<uint8_t,16> state_P;   // 4.1: AES_K(P) 사전 계산

    Ff1Yang2024(const std::array<uint8_t,16>& key, uint32_t radix_, uint32_t n_,
                const std::vector<uint8_t>& tweak_)
        : radix(radix_), n(n_), tweak(tweak_), aes(key)
    {
        if (!(2 <= radix && radix <= 65536)) throw std::runtime_error("radix out of range");
        if (n < 2) throw std::runtime_error("n must be >= 2");
        u = n/2; v = n - u;
        Mu = pow_radix(radix, u);
        Mv = pow_radix(radix, v);
        Big mv1 = sub_big(Mv, Big(1));
        b = (uint32_t)((bitlen_big(mv1) + 7) / 8);
        if (b == 0) b = 1;
        d = 4*CeilDiv(b,4) + 4;
        Big rn = pow_radix(radix, n);
        if (cmp_big(rn, Big(1000000ull)) < 0)
            throw std::runtime_error("radix^n >= 1,000,000 not met");

        // P 블록 (NIST SP800-38G) → state_P = AES_K(P)  [세션당 1회, 4.1]
        std::array<uint8_t,16> P{};
        P[0]=0x01; P[1]=0x02; P[2]=0x01;
        P[3]=(radix>>16)&0xff; P[4]=(radix>>8)&0xff; P[5]=radix&0xff;
        P[6]=0x0A; P[7]=u&0xff;
        PutU32BE(&P[8], n);
        PutU32BE(&P[12], (uint32_t)tweak.size());
        aes.enc_block(P.data(), state_P.data());
    }

    // Q = tweak || 0^pad || [i]_1 || [numX]_b, 16 배수 패딩 후
    // state_P 에서 이어 CBC-MAC → R  (4.1: P 블록 암호화 1회 절감)
    void prf_from_stateP(uint32_t i, const Big& numX, uint8_t R[16]) const {
        std::vector<uint8_t> numBytes = big_to_bytes_be(numX, b);
        std::vector<uint8_t> Q = tweak;
        int pad = (int)((-(int)tweak.size() - (int)b - 1) % 16);
        if (pad < 0) pad += 16;
        Q.insert(Q.end(), pad, 0x00);
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numBytes.begin(), numBytes.end());
        if (Q.size() % 16) Q.insert(Q.end(), 16 - (Q.size()%16), 0x00);

        uint8_t state[16]; memcpy(state, state_P.data(), 16);   // ← 사전계산 상태에서 시작
        uint8_t out[16];
        for (size_t off = 0; off < Q.size(); off += 16) {
            uint8_t blk[16]; memcpy(blk, Q.data()+off, 16);
            for (int k=0;k<16;++k) blk[k] ^= state[k];
            aes.enc_block(blk, out);
            memcpy(state, out, 16);
        }
        memcpy(R, state, 16);
    }

    // ── 4.2: 좌/우 반을 Big 정수로 유지하는 Feistel (경계에서만 문자열 변환) ──
    std::vector<uint32_t> encrypt(const std::vector<uint32_t>& X) const {
        if ((uint32_t)X.size() != n) throw std::runtime_error("input length != n");
        // 경계 변환(4.3 청크): X → 정수 a, bb
        std::vector<uint32_t> Adig(X.begin(), X.begin()+u);
        std::vector<uint32_t> Bdig(X.begin()+u, X.end());
        Big a  = chunked_num_radix(Adig, radix);
        Big bb = chunked_num_radix(Bdig, radix);

        std::vector<uint8_t> S;
        for (uint32_t i = 0; i < 10; ++i) {
            const Big& mod = (i%2==0) ? Mu : Mv;
            uint8_t R[16];
            prf_from_stateP(i, bb, R);          // numB = bb (이미 정수, 변환 불필요)
            Expand(aes, R, d, S);
            StreamMod sm; sm.init(mod);
            for (uint8_t byte : S) sm.push_byte(byte);
            Big y = sm.finish();
            Big c = add_big(a, y);
            if (cmp_big(c, mod) >= 0) c = sub_big(c, mod);
            a = bb; bb = c;                     // 정수 스왑 (문자열 변환 없음)
        }
        // 경계 변환(4.3 청크): 정수 → digits.  10라운드 후 |A|=u, |B|=v
        std::vector<uint32_t> out = chunked_str_radix(a, radix, u);
        std::vector<uint32_t> Bo  = chunked_str_radix(bb, radix, v);
        out.insert(out.end(), Bo.begin(), Bo.end());
        return out;
    }

    std::vector<uint32_t> decrypt(const std::vector<uint32_t>& X) const {
        if ((uint32_t)X.size() != n) throw std::runtime_error("input length != n");
        std::vector<uint32_t> Adig(X.begin(), X.begin()+u);
        std::vector<uint32_t> Bdig(X.begin()+u, X.end());
        Big a  = chunked_num_radix(Adig, radix);
        Big bb = chunked_num_radix(Bdig, radix);

        std::vector<uint8_t> S;
        for (int32_t i = 9; i >= 0; --i) {
            const Big& mod = ((uint32_t)i%2==0) ? Mu : Mv;
            uint8_t R[16];
            prf_from_stateP((uint32_t)i, a, R);   // decrypt: numA 사용
            Expand(aes, R, d, S);
            StreamMod sm; sm.init(mod);
            for (uint8_t byte : S) sm.push_byte(byte);
            Big y = sm.finish();
            Big c;                                 // c = (bb - y) mod
            if (cmp_big(bb, y) >= 0) c = sub_big(bb, y);
            else                    c = sub_big(add_big(bb, mod), y);
            bb = a; a = c;                         // 역방향 스왑
        }
        std::vector<uint32_t> out = chunked_str_radix(a, radix, u);
        std::vector<uint32_t> Bo  = chunked_str_radix(bb, radix, v);
        out.insert(out.end(), Bo.begin(), Bo.end());
        return out;
    }
};

}} // namespace ns3::ff1yang
#endif
