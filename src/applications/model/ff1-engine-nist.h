// src/applications/model/ff1-engine-nist.h
// NIST FF1 (NIST SP 800-38G Algorithm 10) — 제안 FF1과 동일한 구현 기반 사용
//   - AES:         ff1proposed::aes128::AES  (동일)
//   - Big 정수:    ff1proposed::Big           (동일)
//   - y 계산:      StreamMod (결정론적, Reject 없음)  ← 알고리즘 차이만 유지
//   - Mu/Mv:       encrypt() 입장 시 1회만 계산       (동일)
#ifndef NS3_FF1_ENGINE_NIST_H
#define NS3_FF1_ENGINE_NIST_H

#include "ff1-engine-proposed.h"   // Big, NUMradix, STRm_radix, StreamMod, aes128::AES

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <stdexcept>
#include <algorithm>

namespace ns3 {
namespace ff1nist {

// ── 유틸 ─────────────────────────────────────────────────────────────────────
static inline uint32_t CeilDiv(uint32_t a, uint32_t b) { return (a + b - 1) / b; }
static inline void PutU32BE(uint8_t* o, uint32_t v) {
    o[0]=(v>>24)&0xff; o[1]=(v>>16)&0xff; o[2]=(v>>8)&0xff; o[3]=v&0xff;
}

static inline std::vector<uint8_t> ParseHex(const std::string& hex) {
    std::string s = hex;
    if (s.size()>=2 && s[0]=='0' && (s[1]=='x'||s[1]=='X')) s = s.substr(2);
    if (s.size()%2 != 0) throw std::runtime_error("hex length must be even");
    std::vector<uint8_t> out;
    out.reserve(s.size()/2);
    for (size_t i = 0; i < s.size(); i += 2) {
        auto H = [](char c) -> int {
            if ('0'<=c&&c<='9') return c-'0';
            if ('a'<=c&&c<='f') return 10+(c-'a');
            if ('A'<=c&&c<='F') return 10+(c-'A');
            return -1;
        };
        int hi=H(s[i]), lo=H(s[i+1]);
        if (hi<0||lo<0) throw std::runtime_error("invalid hex char");
        out.push_back((uint8_t)((hi<<4)|lo));
    }
    return out;
}

// ── AES CBC-MAC (PRF) — 제안과 동일한 aes128::AES 사용 ─────────────────────
static inline std::vector<uint8_t> PRF_mac(const ff1proposed::aes128::AES& aes,
                                            const std::vector<uint8_t>& data) {
    if (data.empty() || data.size()%16 != 0)
        throw std::runtime_error("PRF: input must be multiple of 16 bytes");
    uint8_t state[16] = {}, out[16];
    for (size_t off = 0; off < data.size(); off += 16) {
        uint8_t blk[16];
        memcpy(blk, data.data()+off, 16);
        for (int i=0; i<16; ++i) blk[i] ^= state[i];
        aes.enc_block(blk, out);
        memcpy(state, out, 16);
    }
    return std::vector<uint8_t>(state, state+16);
}

// ── NIST FF1 Expand: R, CIPH_K(R⊕[1]), CIPH_K(R⊕[2]), ... ─────────────────
static inline std::vector<uint8_t> Expand(const ff1proposed::aes128::AES& aes,
                                           const uint8_t R[16], uint32_t d) {
    std::vector<uint8_t> S;
    S.reserve(d);
    size_t need = std::min((size_t)16, (size_t)d);
    S.insert(S.end(), R, R+need);
    for (uint32_t j = 1; j < CeilDiv(d,16); ++j) {
        uint8_t inp[16];
        memcpy(inp, R, 16);
        uint32_t jv = j;
        for (int k=15; k>=0 && jv>0; k--) { inp[k] ^= (jv&0xff); jv>>=8; }
        uint8_t blk[16];
        aes.enc_block(inp, blk);
        need = std::min((size_t)16, (size_t)d - S.size());
        S.insert(S.end(), blk, blk+need);
    }
    return S;
}

// ── 입출력 변환 ───────────────────────────────────────────────────────────────
static inline std::vector<uint32_t> AsciiDigitsToDigits(const std::vector<uint8_t>& in,
                                                         uint32_t radix) {
    std::vector<uint32_t> X;
    X.reserve(in.size());
    for (uint8_t c : in) {
        if (c<'0'||c>'9') throw std::runtime_error("non-digit byte");
        uint32_t d = (uint32_t)(c-'0');
        if (d >= radix) throw std::runtime_error("digit >= radix");
        X.push_back(d);
    }
    return X;
}
static inline std::vector<uint8_t> DigitsToAsciiDigits(const std::vector<uint32_t>& in) {
    std::vector<uint8_t> out;
    out.reserve(in.size());
    for (uint32_t d : in) out.push_back((uint8_t)('0'+d));
    return out;
}

// ── NIST FF1 Encrypt (알고리즘 핵심) ─────────────────────────────────────────
static inline std::vector<uint32_t> Ff1EncryptDigits(
    uint32_t radix,
    const std::vector<uint8_t>& key16,
    const std::vector<uint8_t>& tweak,
    const std::vector<uint32_t>& X)
{
    using namespace ff1proposed;   // Big, NUMradix, STRm_radix, StreamMod, pow_radix 등

    const uint32_t n = (uint32_t)X.size();
    if (n < 2) throw std::runtime_error("FF1 requires n>=2");

    // ── 보안 요건 확인 (제안과 동일한 Big 사용) ────────────────────────────
    Big rn = pow_radix(radix, n);
    if (cmp_big(rn, Big(1000000ull)) < 0)
        throw std::runtime_error("radix^n >= 1,000,000 not met");

    // ── AES 키 설정 (제안과 동일한 aes128::AES) ────────────────────────────
    std::array<uint8_t,16> keyArr;
    memcpy(keyArr.data(), key16.data(), 16);
    aes128::AES aes(keyArr);

    uint32_t u = n/2, v = n-u;
    std::vector<uint32_t> A(X.begin(), X.begin()+u);
    std::vector<uint32_t> B(X.begin()+u, X.end());

    // ── Mu, Mv 1회 계산 (제안과 동일) ──────────────────────────────────────
    Big Mu = pow_radix(radix, u);
    Big Mv = pow_radix(radix, v);

    // b = ceil(bitlen(Mv - 1) / 8)  (제안과 동일한 공식)
    uint32_t b;
    {
        Big mv1 = sub_big(Mv, Big(1));
        b = (uint32_t)((bitlen_big(mv1) + 7) / 8);
    }

    // ── P 블록 (고정 헤더) ──────────────────────────────────────────────────
    std::vector<uint8_t> P(16, 0);
    P[0]=0x01; P[1]=0x02; P[2]=0x01;
    P[3]=(radix>>16)&0xff; P[4]=(radix>>8)&0xff; P[5]=radix&0xff;
    P[6]=0x0A; P[7]=u&0xff;
    PutU32BE(&P[8], n);
    PutU32BE(&P[12], (uint32_t)tweak.size());

    // ── Feistel 10라운드 ────────────────────────────────────────────────────
    for (uint32_t i = 0; i < 10; ++i) {
        uint32_t m = (i%2==0) ? u : v;
        const Big& mod = (i%2==0) ? Mu : Mv;

        // Q = tweak ∥ 0^pad ∥ [i]_1 ∥ [NUMradix(B)]_b
        //   (제안과 동일한 구성 방식)
        Big numB = NUMradix(B, radix);
        std::vector<uint8_t> numBbytes = big_to_bytes_be(numB, b);

        std::vector<uint8_t> Q = tweak;
        {
            int pad = (int)((-(int)tweak.size()-(int)b-1) % 16);
            if (pad < 0) pad += 16;
            Q.insert(Q.end(), pad, 0x00);
        }
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numBbytes.begin(), numBbytes.end());
        if (Q.size()%16) Q.insert(Q.end(), 16-(Q.size()%16), 0x00);

        // PQ = P ∥ Q
        std::vector<uint8_t> PQ;
        PQ.reserve(P.size() + Q.size());
        PQ.insert(PQ.end(), P.begin(), P.end());
        PQ.insert(PQ.end(), Q.begin(), Q.end());

        // PRF → R (제안과 동일한 CBC-MAC)
        auto R_vec = PRF_mac(aes, PQ);
        uint8_t R[16];
        memcpy(R, R_vec.data(), 16);

        // Expand → S (d bytes, NIST FF1 알고리즘)
        uint32_t d = 4*CeilDiv(b, 4) + 4;
        std::vector<uint8_t> S = Expand(aes, R, d);

        // y = NUM(S[0..d-1]) mod M  ← StreamMod 사용 (제안과 동일 라이브러리)
        //   NIST는 결정론적: Reject 없이 바로 mod 적용
        StreamMod sm;
        sm.init(mod);
        for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
        Big y_mod = sm.finish();

        // c = (NUMradix(A) + y_mod) mod M  (둘 다 < M 이므로 최대 1회 뺄셈)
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

// ── NIST FF1 Decrypt (SP 800-38G Algorithm 11) ───────────────────────────────
static inline std::vector<uint32_t> Ff1DecryptDigits(
    uint32_t radix,
    const std::vector<uint8_t>& key16,
    const std::vector<uint8_t>& tweak,
    const std::vector<uint32_t>& X)
{
    using namespace ff1proposed;

    const uint32_t n = (uint32_t)X.size();
    if (n < 2) throw std::runtime_error("FF1 requires n>=2");

    Big rn = pow_radix(radix, n);
    if (cmp_big(rn, Big(1000000ull)) < 0)
        throw std::runtime_error("radix^n >= 1,000,000 not met");

    std::array<uint8_t,16> keyArr;
    memcpy(keyArr.data(), key16.data(), 16);
    aes128::AES aes(keyArr);

    uint32_t u = n/2, v = n-u;
    // 입력은 암호문: A=CT[0..u-1], B=CT[u..n-1]
    std::vector<uint32_t> A(X.begin(), X.begin()+u);
    std::vector<uint32_t> B(X.begin()+u, X.end());

    Big Mu = pow_radix(radix, u);
    Big Mv = pow_radix(radix, v);

    uint32_t b;
    {
        Big mv1 = sub_big(Mv, Big(1));
        b = (uint32_t)((bitlen_big(mv1) + 7) / 8);
    }

    // P 블록 (암호화와 동일)
    std::vector<uint8_t> P(16, 0);
    P[0]=0x01; P[1]=0x02; P[2]=0x01;
    P[3]=(radix>>16)&0xff; P[4]=(radix>>8)&0xff; P[5]=radix&0xff;
    P[6]=0x0A; P[7]=u&0xff;
    PutU32BE(&P[8], n);
    PutU32BE(&P[12], (uint32_t)tweak.size());

    // ── Feistel 역순 10라운드 (i = 9 → 0) ──────────────────────────────────
    for (int32_t i = 9; i >= 0; --i) {
        uint32_t m  = ((uint32_t)i%2==0) ? u : v;
        const Big& mod = ((uint32_t)i%2==0) ? Mu : Mv;

        // Q = tweak ∥ 0^pad ∥ [i]_1 ∥ [NUMradix(A)]_b  ← A 사용 (decrypt 차이점)
        Big numA = NUMradix(A, radix);
        std::vector<uint8_t> numAbytes = big_to_bytes_be(numA, b);

        std::vector<uint8_t> Q = tweak;
        {
            int pad = (int)((-(int)tweak.size()-(int)b-1) % 16);
            if (pad < 0) pad += 16;
            Q.insert(Q.end(), pad, 0x00);
        }
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numAbytes.begin(), numAbytes.end());
        if (Q.size()%16) Q.insert(Q.end(), 16-(Q.size()%16), 0x00);

        std::vector<uint8_t> PQ;
        PQ.reserve(P.size() + Q.size());
        PQ.insert(PQ.end(), P.begin(), P.end());
        PQ.insert(PQ.end(), Q.begin(), Q.end());

        auto R_vec = PRF_mac(aes, PQ);
        uint8_t R[16];
        memcpy(R, R_vec.data(), 16);

        uint32_t d = 4*CeilDiv(b, 4) + 4;
        std::vector<uint8_t> S = Expand(aes, R, d);

        StreamMod sm;
        sm.init(mod);
        for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
        Big y_mod = sm.finish();

        // c = (NUMradix(B) - y) mod M  ← 뺄셈 (decrypt 차이점)
        Big numB = NUMradix(B, radix);
        Big diff;
        if (cmp_big(numB, y_mod) >= 0)
            diff = sub_big(numB, y_mod);
        else
            diff = sub_big(add_big(numB, mod), y_mod);

        std::vector<uint32_t> C = STRm_radix(diff, radix, m);
        // B = A; A = C  ← 역방향 스왑 (decrypt 차이점)
        B.swap(A);
        A.swap(C);
    }

    std::vector<uint32_t> out;
    out.reserve(n);
    out.insert(out.end(), A.begin(), A.end());
    out.insert(out.end(), B.begin(), B.end());
    return out;
}

// ── 자가 테스트 ───────────────────────────────────────────────────────────────
static inline bool RunFf1SelfTest(uint32_t radix, uint32_t minlen,
                                   const std::string& tweakUtf8,
                                   const std::string& keyHex, std::ostream& os) {
    (void)minlen;
    if (radix != 10)      { os << "[FF1-SELFTEST] SKIP (radix!=10)\n"; return true; }
    if (!tweakUtf8.empty()){ os << "[FF1-SELFTEST] SKIP (tweak non-empty)\n"; return true; }
    std::vector<uint8_t> key = ParseHex(keyHex);
    if (key.size() != 16) { os << "[FF1-SELFTEST] FAIL (key not 16 bytes)\n"; return false; }
    const std::vector<uint8_t> nistKey = ParseHex("2B7E151628AED2A6ABF7158809CF4F3C");
    if (key != nistKey)   { os << "[FF1-SELFTEST] SKIP (key not NIST sample key)\n"; return true; }

    const std::string PT="0123456789", CT="2433477484";
    std::vector<uint8_t> ptBytes(PT.begin(), PT.end());
    std::vector<uint32_t> Xv = AsciiDigitsToDigits(ptBytes, radix);

    // 암호화 검증
    std::vector<uint32_t> Yv = Ff1EncryptDigits(radix, key, {}, Xv);
    std::vector<uint8_t> ctBytes = DigitsToAsciiDigits(Yv);
    std::string got_ct(ctBytes.begin(), ctBytes.end());
    if (got_ct != CT) {
        os << "[FF1-SELFTEST] FAIL (encrypt)\n  expected=" << CT << "\n  got=" << got_ct << "\n";
        return false;
    }
    os << "[FF1-SELFTEST] PASS encrypt (NIST Sample #1)\n";

    // 복호화 검증: CT → PT
    std::vector<uint32_t> Dv = Ff1DecryptDigits(radix, key, {}, Yv);
    std::vector<uint8_t> ptRecov = DigitsToAsciiDigits(Dv);
    std::string got_pt(ptRecov.begin(), ptRecov.end());
    if (got_pt != PT) {
        os << "[FF1-SELFTEST] FAIL (decrypt)\n  expected=" << PT << "\n  got=" << got_pt << "\n";
        return false;
    }
    os << "[FF1-SELFTEST] PASS decrypt (round-trip verified)\n";
    return true;
}

// ── 공개 API ──────────────────────────────────────────────────────────────────
static inline void EncryptAsciiDigitBytesInPlace(
    std::vector<uint8_t>& asciiDigits,
    uint32_t radix,
    const std::string& keyHex,
    const std::vector<uint8_t>& tweakBytes)
{
    std::vector<uint8_t> key = ParseHex(keyHex);
    if (key.size() != 16) throw std::runtime_error("keyHex must decode to 16 bytes");
    std::vector<uint32_t> Xv = AsciiDigitsToDigits(asciiDigits, radix);
    std::vector<uint32_t> Yv = Ff1EncryptDigits(radix, key, tweakBytes, Xv);
    asciiDigits = DigitsToAsciiDigits(Yv);
}

static inline void DecryptAsciiDigitBytesInPlace(
    std::vector<uint8_t>& asciiDigits,
    uint32_t radix,
    const std::string& keyHex,
    const std::vector<uint8_t>& tweakBytes)
{
    std::vector<uint8_t> key = ParseHex(keyHex);
    if (key.size() != 16) throw std::runtime_error("keyHex must decode to 16 bytes");
    std::vector<uint32_t> Xv = AsciiDigitsToDigits(asciiDigits, radix);
    std::vector<uint32_t> Yv = Ff1DecryptDigits(radix, key, tweakBytes, Xv);
    asciiDigits = DigitsToAsciiDigits(Yv);
}

}} // namespace ns3::ff1nist
#endif
