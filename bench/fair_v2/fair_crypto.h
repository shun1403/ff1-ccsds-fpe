// fair_crypto.h — 키 파싱·AES 키 확장을 호출 밖으로 뺀 공정 변형 함수 모음.
// 공정 조건 벤치마크의 `namespace fair { … }` 블록을 글자 그대로 옮긴 것이다.
// 원본 API와 출력이 바이트 단위로 같음을 확인했다.
#pragma once
#include <cstdint>
#include <cstring>
#include <vector>
#include "ff1-engine-nist.h"
#include "ff1-engine-aesgcm.h"

using std::vector;
using AES = ff1proposed::aes128::AES;

namespace fair {

// aesctr::CryptCtr (ff1-engine-aesgcm.h:300-328)와 동일. 차이: 블록마다 AES(key) 생성 → 사전 확장 aes 사용.
static vector<uint8_t> CryptCtr(const AES& aes, const vector<uint8_t>& input, uint32_t seq) {
    uint8_t CTR[16];
    aesctr::make_ctr0(seq, CTR);
    vector<uint8_t> output(input.size());
    size_t offset = 0;
    while (offset < input.size()) {
        uint8_t keystream[16];
        aes.enc_block(CTR, keystream);
        size_t block = (input.size() - offset >= 16) ? 16u : (input.size() - offset);
        for (size_t i = 0; i < block; i++) output[offset + i] = input[offset + i] ^ keystream[i];
        offset += block;
        if (offset < input.size()) aesctr::inc128(CTR);
    }
    return output;
}

// aesgcm::gctr (:93-112)와 동일. 차이: aes_enc(key,…)가 매 블록 AES(key) 생성 → 사전 확장 aes 사용.
static void gctr(const AES& aes, const uint8_t ICB[16], const uint8_t* X, size_t xlen, uint8_t* Y) {
    if (xlen == 0) return;
    uint8_t CB[16];
    memcpy(CB, ICB, 16);
    size_t offset = 0;
    while (offset < xlen) {
        uint8_t E[16];
        aes.enc_block(CB, E);
        size_t block = (xlen - offset >= 16) ? 16u : (xlen - offset);
        for (size_t i = 0; i < block; i++) Y[offset + i] = X[offset + i] ^ E[i];
        offset += block;
        if (offset < xlen) aesgcm::inc32(CB);
    }
}

// aesgcm::EncryptGcm (:132-192)와 동일. 키 파싱·키 확장만 밖으로 뺌. H=E_K(0)는 원본처럼 호출마다 계산.
static vector<uint8_t> EncryptGcm(const AES& aes, const vector<uint8_t>& plaintext, uint32_t seq) {
    uint8_t iv[12];
    aesgcm::make_iv(seq, iv);
    uint8_t H[16] = {};
    { uint8_t zero[16] = {}; aes.enc_block(zero, H); }
    uint8_t J0[16] = {};
    memcpy(J0, iv, 12);
    J0[15] = 0x01u;
    uint8_t ICB[16];
    memcpy(ICB, J0, 16);
    aesgcm::inc32(ICB);
    vector<uint8_t> ciphertext(plaintext.size());
    gctr(aes, ICB, plaintext.data(), plaintext.size(), ciphertext.data());
    uint8_t S[16] = {};
    aesgcm::ghash_update(H, ciphertext.data(), ciphertext.size(), S);
    uint8_t len_block[16] = {};
    uint64_t ct_bits = (uint64_t)ciphertext.size() * 8;
    for (int i = 15; i >= 8; i--) { len_block[i] = (uint8_t)(ct_bits & 0xFFu); ct_bits >>= 8; }
    for (int j = 0; j < 16; j++) S[j] ^= len_block[j];
    { uint8_t tmp[16]; aesgcm::gf128_mul(S, H, tmp); memcpy(S, tmp, 16); }
    uint8_t tag[16];
    gctr(aes, J0, S, 16, tag);
    vector<uint8_t> out;
    out.reserve(ciphertext.size() + 16);
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag, tag + 16);
    return out;
}

// ns3::ff1nist::Ff1EncryptDigits (ff1-engine-nist.h:105-206)와 동일.
// 차이: 함수 안의 `aes128::AES aes(keyArr)`(:122-124) → 사전 확장 aes 인자.
// pow_radix/b/P 계산 등 나머지 호출당 작업은 원본 그대로 유지.
static vector<uint32_t> Ff1EncryptDigits(uint32_t radix, const AES& aes,
                                         const vector<uint8_t>& tweak, const vector<uint32_t>& X) {
    using namespace ff1proposed;
    using ns3::ff1nist::PutU32BE; using ns3::ff1nist::CeilDiv;
    const uint32_t n = (uint32_t)X.size();
    if (n < 2) throw std::runtime_error("FF1 requires n>=2");
    Big rn = pow_radix(radix, n);
    if (cmp_big(rn, Big(1000000ull)) < 0) throw std::runtime_error("radix^n >= 1,000,000 not met");
    uint32_t u = n/2, v = n-u;
    vector<uint32_t> A(X.begin(), X.begin()+u);
    vector<uint32_t> B(X.begin()+u, X.end());
    Big Mu = pow_radix(radix, u);
    Big Mv = pow_radix(radix, v);
    uint32_t b;
    { Big mv1 = sub_big(Mv, Big(1)); b = (uint32_t)((bitlen_big(mv1) + 7) / 8); }
    vector<uint8_t> P(16, 0);
    P[0]=0x01; P[1]=0x02; P[2]=0x01;
    P[3]=(radix>>16)&0xff; P[4]=(radix>>8)&0xff; P[5]=radix&0xff;
    P[6]=0x0A; P[7]=u&0xff;
    PutU32BE(&P[8], n);
    PutU32BE(&P[12], (uint32_t)tweak.size());
    for (uint32_t i = 0; i < 10; ++i) {
        uint32_t m = (i%2==0) ? u : v;
        const Big& mod = (i%2==0) ? Mu : Mv;
        Big numB = NUMradix(B, radix);
        vector<uint8_t> numBbytes = big_to_bytes_be(numB, b);
        vector<uint8_t> Q = tweak;
        { int pad = (int)((-(int)tweak.size()-(int)b-1) % 16); if (pad < 0) pad += 16; Q.insert(Q.end(), pad, 0x00); }
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numBbytes.begin(), numBbytes.end());
        if (Q.size()%16) Q.insert(Q.end(), 16-(Q.size()%16), 0x00);
        vector<uint8_t> PQ;
        PQ.reserve(P.size() + Q.size());
        PQ.insert(PQ.end(), P.begin(), P.end());
        PQ.insert(PQ.end(), Q.begin(), Q.end());
        auto R_vec = ns3::ff1nist::PRF_mac(aes, PQ);
        uint8_t R[16];
        memcpy(R, R_vec.data(), 16);
        uint32_t d = 4*CeilDiv(b, 4) + 4;
        vector<uint8_t> S = ns3::ff1nist::Expand(aes, R, d);
        StreamMod sm;
        sm.init(mod);
        for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
        Big y_mod = sm.finish();
        Big numA = NUMradix(A, radix);
        Big suma = add_big(numA, y_mod);
        if (cmp_big(suma, mod) >= 0) suma = sub_big(suma, mod);
        vector<uint32_t> C = STRm_radix(suma, radix, m);
        A.swap(B);
        B.swap(C);
    }
    vector<uint32_t> out;
    out.reserve(n);
    out.insert(out.end(), A.begin(), A.end());
    out.insert(out.end(), B.begin(), B.end());
    return out;
}

// ns3::ff1nist::EncryptAsciiDigitBytesInPlace (:346-357)와 동일. 차이: ParseHex + 키 확장 제거.
static void EncryptAsciiDigitBytesInPlace(vector<uint8_t>& asciiDigits, uint32_t radix,
                                          const AES& aes, const vector<uint8_t>& tweakBytes) {
    vector<uint32_t> Xv = ns3::ff1nist::AsciiDigitsToDigits(asciiDigits, radix);
    vector<uint32_t> Yv = Ff1EncryptDigits(radix, aes, tweakBytes, Xv);
    asciiDigits = ns3::ff1nist::DigitsToAsciiDigits(Yv);
}

} // namespace fair
