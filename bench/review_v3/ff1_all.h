// ff1_all.h — 0할당 Accelerated FF1 + 모든 방식의 복호 구현 (2026-09-28)
//
//   v3::AccelZ<Cipher>   Accelerated FF1 (NIST FF1 + P-블록 사전연산 + uint64 고속 경로), 패킷당 힙 할당 0.
//                        digit 버퍼를 고정 크기 스택 배열(NMAX = 128)로 바꾸고 포인터 3개를 돌려 쓴다.
//                        encrypt/decrypt(const uint32_t* X, uint32_t* Y) — 제자리(X == Y) 호출 가능.
//                        encrypt_cw/decrypt_cw: APID(상위 11 digit, radix 2) ∈ {0, 2047} 이면 반복 (cycle-walking).
//   v3::A_dec / B_dec    NIST FF1 복호 (사전연산 없음; Big / uint64) — gen::A / gen::B 의 역
//   v3::C_dec            NIST FF1 복호 (P-블록 사전연산, Big) — gen::C 의 역
//   v3::DecryptGcm       AES-GCM 복호(태그 검증 포함), 사전 확장 키 — aesgcm::DecryptGcm 과 같은 결과
// 암호화 A/B/C 는 bench/review_v2/ff1_generic.h (gen::) 를 그대로 사용.
#pragma once
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

#include "ff1_generic.h"   // aesx::AES128/AES256, gen::A/B/C/D, rv::*, fair::*

namespace v3 {

using namespace ff1proposed;
using std::vector;

// ───────────── 0할당 Accelerated FF1 ─────────────
template <class Cipher>
struct AccelZ {
    static constexpr uint32_t NMAX = 128;
    const Cipher& aes;
    uint32_t radix, n, u, v, b, d, t, ql;
    uint64_t Mu, Mv;
    uint8_t tw[64];
    uint8_t stateP[16];

    AccelZ(const Cipher& a, uint32_t radix_, uint32_t n_, const vector<uint8_t>& tweak) : aes(a), radix(radix_), n(n_) {
        rv::check_domain(radix, n);
        if (n > NMAX) throw std::runtime_error("n > NMAX");
        u = n / 2; v = n - u;
        if (!rv::pow_u64_below(radix, u, rv::U64_LIMIT, Mu) || !rv::pow_u64_below(radix, v, rv::U64_LIMIT, Mv))
            throw std::runtime_error("uint64 fast path not applicable");
        b = (rv::bitlen_u64(Mv - 1) + 7) / 8;
        d = 4 * ((b + 3) / 4) + 4;
        t = (uint32_t)tweak.size();
        ql = rv::q_len(t, b);
        if (ql > 64 || t > 64) throw std::runtime_error("tweak too long for fixed Q buffer");
        memcpy(tw, tweak.data(), t);
        uint8_t P[16];
        rv::make_P(P, radix, u, n, t);
        aes.enc_block(P, stateP);
    }

    uint64_t num(const uint32_t* X, uint32_t len) const { uint64_t a = 0; for (uint32_t i = 0; i < len; ++i) a = a * radix + X[i]; return a; }
    void str(uint64_t x, uint32_t m, uint32_t* out) const { for (uint32_t i = 0; i < m; ++i) { out[m - 1 - i] = (uint32_t)(x % radix); x /= radix; } }

    // y = NUM(S[0..d-1]) mod M, S = PRF(state_P ‖ Q) 를 이어 확장 (NIST Alg.7 step 6.i–vi)
    uint64_t round_y(uint32_t i, uint64_t numX, uint64_t M) const {
        uint8_t Q[64] = {0};
        if (t) memcpy(Q, tw, t);
        Q[ql - b - 1] = (uint8_t)i;
        rv::put_be(Q + ql - b, numX, b);
        uint8_t st[16], blk[16];
        memcpy(st, stateP, 16);
        for (uint32_t off = 0; off < ql; off += 16) {
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
            aes.enc_block(blk, st);
        }
        return gen::sample_u64(aes, st, d, M);
    }

    void encrypt(const uint32_t* X, uint32_t* Y) const {
        uint32_t b0[NMAX], b1[NMAX], b2[NMAX];
        uint32_t *A = b0, *B = b1, *C = b2;
        uint32_t la = u, lb = v;
        memcpy(A, X, u * sizeof(uint32_t));
        memcpy(B, X + u, v * sizeof(uint32_t));
        for (uint32_t i = 0; i < 10; ++i) {
            const uint64_t M = (i % 2 == 0) ? Mu : Mv;
            const uint32_t m = (i % 2 == 0) ? u : v;
            const uint64_t y = round_y(i, num(B, lb), M);
            str((num(A, la) + y) % M, m, C);
            uint32_t* tmp = A; A = B; B = C; C = tmp;       // A ← B, B ← C
            la = lb; lb = m;
        }
        memcpy(Y, A, la * sizeof(uint32_t));
        memcpy(Y + la, B, lb * sizeof(uint32_t));
    }
    void decrypt(const uint32_t* X, uint32_t* Y) const {
        uint32_t b0[NMAX], b1[NMAX], b2[NMAX];
        uint32_t *A = b0, *B = b1, *C = b2;
        uint32_t la = u, lb = v;
        memcpy(A, X, u * sizeof(uint32_t));
        memcpy(B, X + u, v * sizeof(uint32_t));
        for (int32_t i = 9; i >= 0; --i) {
            const uint64_t M = ((uint32_t)i % 2 == 0) ? Mu : Mv;
            const uint32_t m = ((uint32_t)i % 2 == 0) ? u : v;
            const uint64_t y = round_y((uint32_t)i, num(A, la), M);
            const uint64_t nb = num(B, lb);
            str((nb + M - y) % M, m, C);
            uint32_t* tmp = B; B = A; A = C; C = tmp;       // B ← A, A ← C
            lb = la; la = m;
        }
        memcpy(Y, A, la * sizeof(uint32_t));
        memcpy(Y + la, B, lb * sizeof(uint32_t));
    }
    static uint32_t apid_of(const uint32_t* Y) { uint32_t a = 0; for (int i = 0; i < 11; ++i) a = (a << 1) | Y[i]; return a; }
    static bool apid_bad(const uint32_t* Y) { uint32_t a = apid_of(Y); return a == 0u || a == 2047u; }
    // cycle-walking (radix 2, n = 27 의 CCSDS 식별자 전용): 반환값 = 호출 횟수
    uint32_t encrypt_cw(const uint32_t* X, uint32_t* Y) const { uint32_t c = 1; encrypt(X, Y); while (apid_bad(Y)) { encrypt(Y, Y); ++c; } return c; }
    uint32_t decrypt_cw(const uint32_t* X, uint32_t* Y) const { uint32_t c = 1; decrypt(X, Y); while (apid_bad(Y)) { decrypt(Y, Y); ++c; } return c; }
    // 검증용 벡터 API (할당 있음 — 측정에는 쓰지 않음)
    vector<uint32_t> enc(const vector<uint32_t>& X) const { vector<uint32_t> Y(n); encrypt(X.data(), Y.data()); return Y; }
    vector<uint32_t> dec(const vector<uint32_t>& X) const { vector<uint32_t> Y(n); decrypt(X.data(), Y.data()); return Y; }
};

// ───────────── NIST FF1 복호 A (사전연산 없음, Big) — ns3::ff1nist::Ff1DecryptDigits 본문, 키 확장만 밖으로 ─────────────
template <class Cipher>
static vector<uint32_t> A_dec(uint32_t radix, const Cipher& aes, const vector<uint8_t>& tweak, const vector<uint32_t>& X) {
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
    for (int32_t i = 9; i >= 0; --i) {
        uint32_t m = ((uint32_t)i % 2 == 0) ? u : v;
        const Big& mod = ((uint32_t)i % 2 == 0) ? Mu : Mv;
        Big numA = NUMradix(Av, radix);
        vector<uint8_t> numAbytes = big_to_bytes_be(numA, b);
        vector<uint8_t> Q = tweak;
        { int pad = (int)((-(int)tweak.size() - (int)b - 1) % 16); if (pad < 0) pad += 16; Q.insert(Q.end(), pad, 0x00); }
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numAbytes.begin(), numAbytes.end());
        if (Q.size() % 16) Q.insert(Q.end(), 16 - (Q.size() % 16), 0x00);
        vector<uint8_t> PQ;
        PQ.reserve(P.size() + Q.size());
        PQ.insert(PQ.end(), P.begin(), P.end());
        PQ.insert(PQ.end(), Q.begin(), Q.end());
        auto R_vec = gen::prf_mac(aes, PQ);
        uint8_t R[16];
        memcpy(R, R_vec.data(), 16);
        uint32_t d = 4 * CeilDiv(b, 4) + 4;
        vector<uint8_t> S = gen::expand(aes, R, d);
        StreamMod sm;
        sm.init(mod);
        for (uint32_t k = 0; k < d; ++k) sm.push_byte(S[k]);
        Big y_mod = sm.finish();
        Big numB = NUMradix(Bv, radix);
        Big diff = (cmp_big(numB, y_mod) >= 0) ? sub_big(numB, y_mod) : sub_big(add_big(numB, mod), y_mod);
        vector<uint32_t> Cv = STRm_radix(diff, radix, m);
        Bv.swap(Av);
        Av.swap(Cv);
    }
    vector<uint32_t> out;
    out.reserve(n);
    out.insert(out.end(), Av.begin(), Av.end());
    out.insert(out.end(), Bv.begin(), Bv.end());
    return out;
}

// ───────────── B 복호 (사전연산 없음, uint64) — gen::B 의 역 ─────────────
template <class Cipher>
static vector<uint32_t> B_dec(uint32_t radix, const Cipher& aes, const vector<uint8_t>& tweak, const vector<uint32_t>& X) {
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
    for (int32_t i = 9; i >= 0; --i) {
        const uint64_t Mval = ((uint32_t)i % 2 == 0) ? Mu : Mv;
        const uint32_t m = ((uint32_t)i % 2 == 0) ? u : v;
        const uint64_t numA = NUMradix_u64(Av, radix);
        uint8_t Q[64] = {0};
        if (t) memcpy(Q, tweak.data(), t);
        Q[ql - b - 1] = (uint8_t)i;
        rv::put_be(Q + ql - b, numA, b);
        uint8_t st[16], blk[16];
        aes.enc_block(P, st);
        for (uint32_t off = 0; off < ql; off += 16) {
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
            aes.enc_block(blk, st);
        }
        const uint64_t y = gen::sample_u64(aes, st, d, Mval);
        const uint64_t numB = NUMradix_u64(Bv, radix);
        auto Cv = STRm_u64((numB + Mval - y) % Mval, radix, m);
        Bv.swap(Av);
        Av.swap(Cv);
    }
    vector<uint32_t> Y(Av);
    Y.insert(Y.end(), Bv.begin(), Bv.end());
    return Y;
}

// ───────────── C 복호 (P-블록 사전연산, Big) — gen::C 세션을 그대로 쓰는 역방향 ─────────────
template <class Cipher>
static vector<uint32_t> C_dec(const gen::C<Cipher>& s, const vector<uint32_t>& X) {
    if ((uint32_t)X.size() != s.n) throw std::runtime_error("input length must equal session n");
    vector<uint32_t> Av(X.begin(), X.begin() + s.u);
    vector<uint32_t> Bv(X.begin() + s.u, X.end());
    for (int32_t i = 9; i >= 0; --i) {
        uint32_t m = ((uint32_t)i % 2 == 0) ? s.u : s.v;
        const Big& mod = ((uint32_t)i % 2 == 0) ? s.Mu : s.Mv;
        Big numA = NUMradix(Av, s.radix);
        vector<uint8_t> numAbytes = big_to_bytes_be(numA, s.b);
        vector<uint8_t> Q = s.tweak;
        { int pad = (int)((-(int)s.tweak.size() - (int)s.b - 1) % 16); if (pad < 0) pad += 16; Q.insert(Q.end(), pad, 0x00); }
        Q.push_back((uint8_t)i);
        Q.insert(Q.end(), numAbytes.begin(), numAbytes.end());
        if (Q.size() % 16) Q.insert(Q.end(), 16 - (Q.size() % 16), 0x00);
        uint8_t R[16], blk[16];
        memcpy(R, s.stateP, 16);
        for (size_t off = 0; off < Q.size(); off += 16) {
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ R[k];
            s.aes.enc_block(blk, R);
        }
        vector<uint8_t> S = gen::expand(s.aes, R, s.d);
        StreamMod sm;
        sm.init(mod);
        for (uint32_t k = 0; k < s.d; ++k) sm.push_byte(S[k]);
        Big y_mod = sm.finish();
        Big numB = NUMradix(Bv, s.radix);
        Big diff = (cmp_big(numB, y_mod) >= 0) ? sub_big(numB, y_mod) : sub_big(add_big(numB, mod), y_mod);
        vector<uint32_t> Cv = STRm_radix(diff, s.radix, m);
        Bv.swap(Av);
        Av.swap(Cv);
    }
    vector<uint32_t> out;
    out.reserve(s.n);
    out.insert(out.end(), Av.begin(), Av.end());
    out.insert(out.end(), Bv.begin(), Bv.end());
    return out;
}

// ───────────── AES-GCM 복호 (사전 확장 키) — aesgcm::DecryptGcm (ff1-engine-aesgcm.h:197-258) 과 같은 본문 ─────────────
static vector<uint8_t> DecryptGcm(const AES& aes, const vector<uint8_t>& ct_with_tag, uint32_t seq) {
    if (ct_with_tag.size() < 16) return {};
    uint8_t iv[12];
    aesgcm::make_iv(seq, iv);
    size_t ct_len = ct_with_tag.size() - 16;
    const uint8_t* ct = ct_with_tag.data();
    const uint8_t* tag_in = ct_with_tag.data() + ct_len;
    uint8_t H[16] = {};
    { uint8_t zero[16] = {}; aes.enc_block(zero, H); }
    uint8_t J0[16] = {};
    memcpy(J0, iv, 12);
    J0[15] = 0x01u;
    uint8_t ICB[16];
    memcpy(ICB, J0, 16);
    aesgcm::inc32(ICB);
    vector<uint8_t> plaintext(ct_len);
    fair::gctr(aes, ICB, ct, ct_len, plaintext.data());
    uint8_t S[16] = {};
    aesgcm::ghash_update(H, ct, ct_len, S);
    uint8_t len_block[16] = {};
    uint64_t ct_bits = (uint64_t)ct_len * 8;
    for (int i = 15; i >= 8; i--) { len_block[i] = (uint8_t)(ct_bits & 0xFFu); ct_bits >>= 8; }
    for (int j = 0; j < 16; j++) S[j] ^= len_block[j];
    { uint8_t tmp[16]; aesgcm::gf128_mul(S, H, tmp); memcpy(S, tmp, 16); }
    uint8_t tag_expected[16];
    fair::gctr(aes, J0, S, 16, tag_expected);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (tag_expected[i] ^ tag_in[i]);
    if (diff != 0) return {};
    return plaintext;
}

} // namespace v3
