// xcheck.cc — C 이식판(bench/ff1c)을 C++ 참조와 대조한다 (x86, 정확성 전용, 타이밍 아님).
//   xcheck kat        AES-128 FIPS-197, FF1 NIST SP 800-38G 예제 #1–#3, CTR·GCM 대조
//   xcheck random N   radix 2 n=27 무작위 입력 N 개 × (빈 트윅, 패킷별 8 B 트윅): B·D·D32·Dbit == ns3::ff1nist::Ff1EncryptDigits
//   xcheck full T     2^27 전 입력(빈 트윅, 8 B 고정 트윅): D·D32·Dbit == v3::AccelZ, 스레드 T 개. 출력 해시(FNV-1a 64)도 출력
//   xcheck fullmp T   2^27 전 입력(빈 트윅): GMP 구성 A·C·Y == v3::AccelZ
//   xcheck vectors    보드 게이트용 벡터 헤더(ff1c_vectors.h)를 표준출력으로
//   xcheck kat256     AES-256 FIPS-197 C.3, FF1-AES256 예제 #7–#9, GCM 시험 사례 1·2·13·14, CTR-256 대조 (2026-11-20)
//   (2026-12-05) kat 에 AES-CMAC RFC 4493 예제 1–4, kat256 에 SP 800-38B D.3 예제, 두 곳 모두 OpenSSL EVP_MAC CMAC 과 무작위 대조. -lcrypto 로 링크
//   xcheck random256 N radix 2 n=27, AES-256: 7개 구성 == gen::A<aesx::AES256> (bench/review_v2, Big 기반 NIST FF1)
//   xcheck grid N [파일] radix·n 격자(host/sweep_grid.txt)의 점마다 무작위 N 개 × (빈 트윅, 8 B): A·B·C·D·D32·Dbit·Y == Ff1EncryptDigits,
//                     조건 (9)/2^24/Dbit 범위 밖에서는 D·B·D32·Dbit 가 거절하는지, GMP 할당 0 인지 (R2-C1c)
//   (2026-12-06) xcheck dbit64 N     Dbit64(radix 2 비트 묶음, 20 ≤ n ≤ 64): n = 20..64 × 트윅 0·4·8 B × 키 2개마다 무작위 N 개 + 경계값 8개가
//                     Ff1EncryptDigits · GMP A · D 와 같은지, n ≤ 32 에서는 Dbit 와도 같은지, n = 19·65 를 거절하는지 (카운터 은닉 41·57비트)
//   (2026-12-06) xcheck fulldbit64 T 2^27 전 입력(빈 트윅, 8 B 고정 트윅): Dbit64 == Dbit (n = 27)
//   (2026-12-06) xcheck vectorswide  보드 WIDE 명령용 요약값 헤더(fw_bench/ff1c_vectors_wide.h)를 표준출력으로.
//   (2026-12-15) xcheck vectorsgrid [격자 파일]  보드 GRID 명령(radix·n 스윕)용 점 표와 요약값 헤더(fw_bench/ff1c_vectors_grid.h)를 표준출력으로.
//                     n = 27·41·57 × 트윅 4·8 B, k < 16·10,000·100,000, 요약 = Σ splitmix64(splitmix64(k) ^ y). Dbit64 로 계산하고 D(전부)·NIST(앞 2,000)와 대조
//   (2026-12-06) xcheck dbit64dump N 키 000102…0f 로 "n 트윅16진 x16진 y16진" 줄을 낸다 (test/dbit64_pycmp.py 가 Python FF1 과 대조)
// kat·random 에는 GMP 구성 A·C·Y 와 패킷 경로 할당 0 확인도 들어 있다.
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "ff1-engine-aesgcm.h"
#include "ff1-engine-nist.h"
#include "ff1_all.h"   // v3::AccelZ (bench/review_v3)

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <gmp.h>   // gmp.h 는 자체 extern "C" 를 가지므로 블록 밖에서 먼저 포함
extern "C" {
#include "../ff1c.h"
#include "../ff1c_mp.h"
}

using std::vector;
static const char *KEYHEX = "2B7E151628AED2A6ABF7158809CF4F3C";
static const uint8_t TWFIX[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

static vector<uint8_t> hexv(const std::string &h) { return ns3::ff1nist::ParseHex(h); }
static int fails = 0;

// 독립 참조: OpenSSL 3 의 EVP_MAC "CMAC" (AES-128/256-CBC)
static bool ossl_cmac(const uint8_t *key, size_t kl, const uint8_t *m, size_t ml, uint8_t out[16])
{
    EVP_MAC *mac = EVP_MAC_fetch(nullptr, "CMAC", nullptr);
    if (!mac) return false;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    char cipher[16];
    strcpy(cipher, kl == 32 ? "AES-256-CBC" : "AES-128-CBC");
    OSSL_PARAM params[2] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0), OSSL_PARAM_construct_end()};
    size_t ol = 0;
    static const uint8_t dummy = 0;
    bool ok = ctx && EVP_MAC_init(ctx, key, kl, params) && EVP_MAC_update(ctx, ml ? m : &dummy, ml) &&
              EVP_MAC_final(ctx, out, &ol, 16) && ol == 16;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ok;
}
// RFC 4493 / SP 800-38B 예제 메시지(64 B, 앞에서부터 0·16·40·64 B 를 쓴다)
static const char *CMAC_MSG = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
static const size_t CMAC_LENS[4] = {0, 16, 40, 64};
static uint64_t fnv1a64(const uint8_t *b, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; } return h; }
static void check(bool ok, const char *what)
{
    printf("%-58s %s\n", what, ok ? "PASS" : "FAIL");
    if (!ok) ++fails;
}

static vector<uint32_t> digits_of(const std::string &s, uint32_t radix)
{
    vector<uint32_t> X;
    for (char c : s) X.push_back((uint32_t)(c >= '0' && c <= '9' ? c - '0' : c - 'a' + 10));
    (void)radix;
    return X;
}
static std::string str_of(const vector<uint32_t> &X)
{
    std::string s;
    for (auto d : X) s.push_back((char)(d < 10 ? '0' + d : 'a' + d - 10));
    return s;
}

static bool hex_eq(const uint8_t *p, const char *hex);
static int run_kat()
{
    // AES-128 FIPS-197 부록 C.1
    {
        auto k = hexv("000102030405060708090a0b0c0d0e0f"), p = hexv("00112233445566778899aabbccddeeff"),
             c = hexv("69c4e0d86a7b0430d8cdb78070b4c55a");
        aes128_sw a; aes128_sw_init(&a, k.data());
        uint8_t o[16]; aes128_sw_enc(&a, p.data(), o);
        check(memcmp(o, c.data(), 16) == 0, "AES-128 FIPS-197 C.1");
    }
    auto key = hexv(KEYHEX);
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    struct S { uint32_t radix; const char *tw, *pt, *ct; } samples[] = {
        {10, "", "0123456789", "2433477484"},
        {10, "39383736353433323130", "0123456789", "6124200773"},
        {36, "3737373770717273373737", "0123456789abcdefghi", "a9tv40mll9kdu509eum"},
    };
    int no = 1;
    for (auto &s : samples) {
        auto tw = hexv(s.tw);
        auto X = digits_of(s.pt, s.radix);
        uint32_t n = (uint32_t)X.size(), t = (uint32_t)tw.size();
        vector<uint32_t> Y(n);
        char what[96];
        int e = ff1_B_encrypt_sw(s.radix, &aes, tw.data(), t, X.data(), n, Y.data());
        snprintf(what, sizeof what, "FF1 sample #%d (radix %u, t=%u) B", no, s.radix, t);
        check(e == 0 && str_of(Y) == s.ct, what);
        ff1_D D; e = ff1_D_init_sw(&D, &aes, s.radix, n, t);
        if (!e) ff1_D_encrypt_sw(&D, tw.data(), X.data(), Y.data());
        snprintf(what, sizeof what, "FF1 sample #%d (radix %u, t=%u) D", no, s.radix, t);
        check(e == 0 && str_of(Y) == s.ct, what);
        ff1_D32 D32; e = ff1_D32_init_sw(&D32, &aes, s.radix, n, t);
        if (s.radix == 36) {
            snprintf(what, sizeof what, "FF1 sample #%d D32 refuses M = 36^10 > 2^24", no);
            check(e == FF1C_E_FAST, what);
        } else {
            if (!e) ff1_D32_encrypt_sw(&D32, tw.data(), X.data(), Y.data());
            snprintf(what, sizeof what, "FF1 sample #%d (radix %u, t=%u) D32", no, s.radix, t);
            check(e == 0 && str_of(Y) == s.ct, what);
        }
        {
            ff1_mpws w; ff1_mpws_init(&w, s.radix, n);
            e = ff1_A_encrypt_sw(&w, s.radix, &aes, tw.data(), t, X.data(), n, Y.data());
            snprintf(what, sizeof what, "FF1 sample #%d (radix %u, t=%u) A (GMP)", no, s.radix, t);
            check(e == 0 && str_of(Y) == s.ct, what);
            ff1_mpsess C; e = ff1_C_init_sw(&C, &w, &aes, s.radix, n, t);
            if (!e) ff1_C_encrypt_sw(&C, tw.data(), X.data(), Y.data());
            snprintf(what, sizeof what, "FF1 sample #%d (radix %u, t=%u) C (GMP)", no, s.radix, t);
            check(e == 0 && str_of(Y) == s.ct, what);
            ff1_mpsess Ys; e = ff1_Y_init_sw(&Ys, &w, &aes, s.radix, n, t);
            if (!e) ff1_Y_encrypt_sw(&Ys, tw.data(), X.data(), Y.data());
            snprintf(what, sizeof what, "FF1 sample #%d (radix %u, t=%u) Y (GMP)", no, s.radix, t);
            check(e == 0 && str_of(Y) == s.ct, what);
            ff1_mpws_clear(&w);
        }
        ++no;
    }
    // CTR·GCM: 엔진의 vector API(aesctr::CryptCtr, aesgcm::EncryptGcm) 와 같은지 (P = 1..1024 일부, seq 여러 개)
    bool okc = true, okg = true;
    for (size_t P : {1u, 15u, 16u, 17u, 64u, 128u, 255u, 1024u})
        for (uint32_t seq : {0u, 1u, 77u, 0xFFFFFFFFu}) {
            vector<uint8_t> pl(P); ff1c_payload(seq, P, pl.data());
            vector<uint8_t> o(P + 16);
            aes_ctr_sw(&aes, pl.data(), P, seq, o.data());
            auto rc = aesctr::CryptCtr(pl, seq, KEYHEX);
            okc &= std::equal(rc.begin(), rc.end(), o.begin());
            aes_gcm_enc_sw(&aes, pl.data(), P, seq, o.data());
            auto rg = aesgcm::EncryptGcm(pl, seq, KEYHEX);
            okg &= rg.size() == P + 16 && std::equal(rg.begin(), rg.end(), o.begin());
        }
    check(okc, "AES-128-CTR == aesctr::CryptCtr (P 1..1024, 4 seq)");
    check(okg, "AES-128-GCM == aesgcm::EncryptGcm (P 1..1024, 4 seq)");
    // AES-CMAC (2026-12-05): RFC 4493 예제 1–4 (키 = KEYHEX), 서브키 포함
    {
        ff1c_cmac_sub sub; aes_cmac_init_sw(&sub, &aes);
        check(hex_eq(sub.K1, "fbeed618357133667c85e08f7236a8de") && hex_eq(sub.K2, "f7ddac306ae266ccf90bc11ee46d513b"), "AES-CMAC RFC 4493 subkeys K1 K2");
        static const char *tags[4] = {"bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
                                      "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"};
        auto M = hexv(CMAC_MSG);
        for (int i = 0; i < 4; ++i) {
            uint8_t t[16]; aes_cmac_sw(&aes, &sub, M.data(), CMAC_LENS[i], t);
            char what[80]; snprintf(what, sizeof what, "AES-CMAC RFC 4493 example %d (len %zu)", i + 1, CMAC_LENS[i]);
            check(hex_eq(t, tags[i]), what);
        }
        // OpenSSL 과 무작위 대조: 길이 0..300 B × 무작위 키 (각 길이 4 개)
        std::mt19937_64 rng(4493);
        bool ok = true;
        for (size_t L = 0; L <= 300; ++L)
            for (int r = 0; r < 4; ++r) {
                uint8_t k[16]; for (auto &x : k) x = (uint8_t)rng();
                vector<uint8_t> m(L + 1); for (auto &x : m) x = (uint8_t)rng();
                aes128_sw a; aes128_sw_init(&a, k);
                ff1c_cmac_sub sb; aes_cmac_init_sw(&sb, &a);
                uint8_t t1[16], t2[16];
                aes_cmac_sw(&a, &sb, m.data(), L, t1);
                ok &= ossl_cmac(k, 16, m.data(), L, t2) && memcmp(t1, t2, 16) == 0;
            }
        check(ok, "AES-CMAC-128 == OpenSSL EVP_MAC (len 0..300, 4 keys each)");
        // 보드 측정 입력: 128 B / 120 B 페이로드 k = 0..999 를 OpenSSL 과
        auto key = hexv(KEYHEX);
        bool okp = true;
        for (uint32_t k = 0; k < 1000; ++k) {
            uint8_t pl[128], t1[16], t2[16]; ff1c_payload(k, 128, pl);
            for (size_t L : {128u, 120u}) {
                aes_cmac_sw(&aes, &sub, pl, L, t1);
                okp &= ossl_cmac(key.data(), 16, pl, L, t2) && memcmp(t1, t2, 16) == 0;
            }
        }
        check(okp, "AES-CMAC-128 payload(k,128) 128 B·120 B == OpenSSL (k<1000)");
    }
    return fails ? 1 : 0;
}

static int run_random(size_t N)
{
    auto key = hexv(KEYHEX);
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    std::mt19937_64 rng(20261110);
    for (int mode = 0; mode < 2; ++mode) {
        const uint32_t t = mode ? 8 : 0;
        ff1_D D; ff1_D32 D32; ff1_Dbit Db;
        if (ff1_D_init_sw(&D, &aes, 2, 27, t) || ff1_D32_init_sw(&D32, &aes, 2, 27, t) || ff1_Dbit_init_sw(&Db, &aes, 27, t)) {
            printf("init failed\n");
            return 1;
        }
        ff1_mpws w; ff1_mpws_init(&w, 2, 27);
        ff1_mpsess C, Ys; ff1_C_init_sw(&C, &w, &aes, 2, 27, t); ff1_Y_init_sw(&Ys, &w, &aes, 2, 27, t);
        size_t okB = 0, okD = 0, okD32 = 0, okDb = 0, okA = 0, okC = 0, okY = 0;
        uint32_t alloc0 = 0;
        for (size_t c = 0; c < N; ++c) {
            if (c == 0) alloc0 = ff1c_alloc_count;    // 첫 호출부터 패킷 경로 할당을 센다
            uint32_t x = (uint32_t)(rng() & ((1u << 27) - 1));
            uint8_t tw[8]; ff1c_tweak8(rng(), tw);
            uint32_t X[27], Y[27];
            ff1c_bits_to_digits(x, 27, X);
            vector<uint8_t> twv(tw, tw + t);
            auto ref = ns3::ff1nist::Ff1EncryptDigits(2, key, twv, vector<uint32_t>(X, X + 27));
            uint32_t refx = ff1c_digits_to_bits(ref.data(), 27);
            okB += ff1_B_encrypt_sw(2, &aes, tw, t, X, 27, Y) == 0 && std::equal(Y, Y + 27, ref.begin());
            ff1_D_encrypt_sw(&D, tw, X, Y); okD += std::equal(Y, Y + 27, ref.begin());
            ff1_D32_encrypt_sw(&D32, tw, X, Y); okD32 += std::equal(Y, Y + 27, ref.begin());
            okDb += ff1_Dbit_encrypt_sw(&Db, tw, x) == refx;
            okA += ff1_A_encrypt_sw(&w, 2, &aes, tw, t, X, 27, Y) == 0 && std::equal(Y, Y + 27, ref.begin());
            ff1_C_encrypt_sw(&C, tw, X, Y); okC += std::equal(Y, Y + 27, ref.begin());
            ff1_Y_encrypt_sw(&Ys, tw, X, Y); okY += std::equal(Y, Y + 27, ref.begin());
        }
        const uint32_t allocs = ff1c_alloc_count - alloc0;
        ff1_mpws_clear(&w);
        char what2[128];
        snprintf(what2, sizeof what2, "random %zu, tweak %s: A %zu C %zu Y %zu (GMP), allocs in packet path %u",
                 N, t ? "8 B" : "empty", okA, okC, okY, allocs);
        check(okA == N && okC == N && okY == N && allocs == 0, what2);
        char what[96];
        snprintf(what, sizeof what, "random %zu, tweak %s: B %zu D %zu D32 %zu Dbit %zu", N, t ? "8 B" : "empty", okB, okD, okD32, okDb);
        check(okB == N && okD == N && okD32 == N && okDb == N, what);
    }
    return fails ? 1 : 0;
}

static int run_full(unsigned T)
{
    auto key16 = ff1proposed::parse_key_hex(KEYHEX);
    aesx::AES128 caes{key16};
    aes128_sw aes; aes128_sw_init(&aes, key16.data());
    for (int mode = 0; mode < 2; ++mode) {
        const uint32_t t = mode ? 8 : 0;
        vector<uint8_t> twv(TWFIX, TWFIX + t);
        v3::AccelZ<aesx::AES128> ref{caes, 2, 27, twv};
        ff1_D D; ff1_D32 D32; ff1_Dbit Db;
        ff1_D_init_sw(&D, &aes, 2, 27, t); ff1_D32_init_sw(&D32, &aes, 2, 27, t); ff1_Dbit_init_sw(&Db, &aes, 27, t);
        const uint32_t TOT = 1u << 27;
        std::atomic<uint64_t> bad{0}, digest{0};
        vector<std::thread> th;
        for (unsigned w = 0; w < T; ++w)
            th.emplace_back([&, w] {
                // 순서와 무관한 순열 요약값: Σ splitmix64((x << 27) | E(x)) mod 2^64 (보드에서도 같은 식으로 계산)
                uint64_t h = 0, nb = 0;
                uint32_t lo = (uint32_t)((uint64_t)TOT * w / T), hi = (uint32_t)((uint64_t)TOT * (w + 1) / T);
                for (uint32_t x = lo; x < hi; ++x) {
                    uint32_t X[27], Yr[27], Y[27];
                    ff1c_bits_to_digits(x, 27, X);
                    ref.encrypt(X, Yr);
                    uint32_t yr = ff1c_digits_to_bits(Yr, 27);
                    ff1_D_encrypt_sw(&D, TWFIX, X, Y); nb += ff1c_digits_to_bits(Y, 27) != yr;
                    ff1_D32_encrypt_sw(&D32, TWFIX, X, Y); nb += ff1c_digits_to_bits(Y, 27) != yr;
                    nb += ff1_Dbit_encrypt_sw(&Db, TWFIX, x) != yr;
                    h += ff1c_splitmix64(((uint64_t)x << 27) | yr);
                }
                digest += h; bad += nb;
            });
        for (auto &x : th) x.join();
        char what[128];
        snprintf(what, sizeof what, "full 2^27, tweak %s: D/D32/Dbit mismatches %llu (digest %016llx)",
                 t ? "01..EF" : "empty", (unsigned long long)bad.load(), (unsigned long long)digest.load());
        check(bad.load() == 0, what);
    }
    return fails ? 1 : 0;
}

static int run_fullmp(unsigned T)
{
    auto key16 = ff1proposed::parse_key_hex(KEYHEX);
    aesx::AES128 caes{key16};
    aes128_sw aes; aes128_sw_init(&aes, key16.data());
    vector<uint8_t> twv;
    v3::AccelZ<aesx::AES128> ref{caes, 2, 27, twv};
    const uint32_t TOT = 1u << 27;
    std::atomic<uint64_t> bad{0}, digest{0};
    vector<std::thread> th;
    for (unsigned wk = 0; wk < T; ++wk)
        th.emplace_back([&, wk] {
            ff1_mpws w; ff1_mpws_init(&w, 2, 27);   // 스레드마다 작업 공간
            ff1_mpsess C, Ys; ff1_C_init_sw(&C, &w, &aes, 2, 27, 0); ff1_Y_init_sw(&Ys, &w, &aes, 2, 27, 0);
            uint64_t h = 0, nb = 0;
            uint32_t lo = (uint32_t)((uint64_t)TOT * wk / T), hi = (uint32_t)((uint64_t)TOT * (wk + 1) / T);
            for (uint32_t x = lo; x < hi; ++x) {
                uint32_t X[27], Yr[27], Y[27];
                ff1c_bits_to_digits(x, 27, X);
                ref.encrypt(X, Yr);
                uint32_t yr = ff1c_digits_to_bits(Yr, 27);
                ff1_A_encrypt_sw(&w, 2, &aes, nullptr, 0, X, 27, Y); nb += ff1c_digits_to_bits(Y, 27) != yr;
                ff1_C_encrypt_sw(&C, nullptr, X, Y); nb += ff1c_digits_to_bits(Y, 27) != yr;
                ff1_Y_encrypt_sw(&Ys, nullptr, X, Y); nb += ff1c_digits_to_bits(Y, 27) != yr;
                h += ff1c_splitmix64(((uint64_t)x << 27) | yr);
            }
            ff1_mpws_clear(&w);
            digest += h; bad += nb;
        });
    for (auto &x : th) x.join();
    char what[128];
    snprintf(what, sizeof what, "full 2^27, tweak empty: A/C/Y (GMP) mismatches %llu (digest %016llx)",
             (unsigned long long)bad.load(), (unsigned long long)digest.load());
    check(bad.load() == 0, what);
    return fails ? 1 : 0;
}

// ───── AES-256 (2026-11-20 추가) ─────
static const char *KEYHEX256 = "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94";   // SP 800-38G FF1-AES256 예제 키
static std::array<uint8_t, 32> key256_arr()
{
    auto v = hexv(KEYHEX256); std::array<uint8_t, 32> a; std::copy(v.begin(), v.end(), a.begin()); return a;
}
static bool hex_eq(const uint8_t *p, const char *hex)
{
    auto v = hexv(hex);
    return memcmp(p, v.data(), v.size()) == 0;
}

static int run_kat256()
{
    // AES-256 FIPS-197 부록 C.3
    {
        auto k = hexv("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), p = hexv("00112233445566778899aabbccddeeff");
        aes256_sw a; aes256_sw_init(&a, k.data());
        uint8_t o[16]; aes256_sw_enc(&a, p.data(), o);
        check(hex_eq(o, "8ea2b7ca516745bfeafc49904b496089"), "AES-256 FIPS-197 C.3");
    }
    // 무작위 블록 1,000 개: aes256_sw == aesx::AES256 (bench/review_v2, 독립 C++ 구현)
    {
        std::mt19937_64 rng(256);
        bool ok = true;
        for (int i = 0; i < 1000; ++i) {
            std::array<uint8_t, 32> k; for (auto &x : k) x = (uint8_t)rng();
            uint8_t in[16], o1[16], o2[16]; for (auto &x : in) x = (uint8_t)rng();
            aes256_sw a; aes256_sw_init(&a, k.data()); aes256_sw_enc(&a, in, o1);
            aesx::AES256 c{k}; c.enc_block(in, o2);
            ok &= memcmp(o1, o2, 16) == 0;
        }
        check(ok, "AES-256 random 1000 blocks == aesx::AES256");
    }
    auto k256 = hexv(KEYHEX256);
    aes256_sw aes; aes256_sw_init(&aes, k256.data());
    struct S { uint32_t radix; const char *tw, *pt, *ct; } samples[] = {     // NIST SP 800-38G FF1-AES256 #7–#9
        {10, "", "0123456789", "6657667009"},
        {10, "39383736353433323130", "0123456789", "1001623463"},
        {36, "3737373770717273373737", "0123456789abcdefghi", "xs8a0azh2avyalyzuwd"},
    };
    int no = 7;
    for (auto &s : samples) {
        auto tw = hexv(s.tw);
        auto X = digits_of(s.pt, s.radix);
        uint32_t n = (uint32_t)X.size(), t = (uint32_t)tw.size();
        vector<uint32_t> Y(n);
        char what[96];
        int e = ff1_B_encrypt_sw256(s.radix, &aes, tw.data(), t, X.data(), n, Y.data());
        snprintf(what, sizeof what, "FF1-AES256 sample #%d B", no); check(e == 0 && str_of(Y) == s.ct, what);
        ff1_D D; e = ff1_D_init_sw256(&D, &aes, s.radix, n, t);
        if (!e) ff1_D_encrypt_sw256(&D, tw.data(), X.data(), Y.data());
        snprintf(what, sizeof what, "FF1-AES256 sample #%d D", no); check(e == 0 && str_of(Y) == s.ct, what);
        ff1_D32 D32; e = ff1_D32_init_sw256(&D32, &aes, s.radix, n, t);
        if (s.radix == 36) {
            snprintf(what, sizeof what, "FF1-AES256 sample #%d D32 refuses M = 36^10 > 2^24", no); check(e == FF1C_E_FAST, what);
        } else {
            if (!e) ff1_D32_encrypt_sw256(&D32, tw.data(), X.data(), Y.data());
            snprintf(what, sizeof what, "FF1-AES256 sample #%d D32", no); check(e == 0 && str_of(Y) == s.ct, what);
        }
        ff1_mpws w; ff1_mpws_init(&w, s.radix, n);
        e = ff1_A_encrypt_sw256(&w, s.radix, &aes, tw.data(), t, X.data(), n, Y.data());
        snprintf(what, sizeof what, "FF1-AES256 sample #%d A (GMP)", no); check(e == 0 && str_of(Y) == s.ct, what);
        ff1_mpsess C; e = ff1_C_init_sw256(&C, &w, &aes, s.radix, n, t);
        if (!e) ff1_C_encrypt_sw256(&C, tw.data(), X.data(), Y.data());
        snprintf(what, sizeof what, "FF1-AES256 sample #%d C (GMP)", no); check(e == 0 && str_of(Y) == s.ct, what);
        ff1_mpsess Ys; e = ff1_Y_init_sw256(&Ys, &w, &aes, s.radix, n, t);
        if (!e) ff1_Y_encrypt_sw256(&Ys, tw.data(), X.data(), Y.data());
        snprintf(what, sizeof what, "FF1-AES256 sample #%d Y (GMP)", no); check(e == 0 && str_of(Y) == s.ct, what);
        ff1_mpws_clear(&w);
        ++no;
    }
    // GCM: McGrew–Viega GCM 명세의 시험 사례(IV = 0^96 = 우리 IV 구성의 seq 0, AAD 없음)
    {
        uint8_t z[32] = {0}, o[32];
        aes128_sw a1; aes128_sw_init(&a1, z);
        aes256_sw a2; aes256_sw_init(&a2, z);
        aes_gcm_enc_sw(&a1, z, 0, 0, o);   check(hex_eq(o, "58e2fccefa7e3061367f1d57a4e7455a"), "GCM test case 1 (AES-128, P empty)");
        aes_gcm_enc_sw(&a1, z, 16, 0, o);  check(hex_eq(o, "0388dace60b6a392f328c2b971b2fe78") && hex_eq(o + 16, "ab6e47d42cec13bdf53a67b21257bddf"), "GCM test case 2 (AES-128, P = 0^128)");
        aes_gcm_enc_sw256(&a2, z, 0, 0, o); check(hex_eq(o, "530f8afbc74536b9a963b4f1c4cb738b"), "GCM test case 13 (AES-256, P empty)");
        aes_gcm_enc_sw256(&a2, z, 16, 0, o); check(hex_eq(o, "cea7403d4d606b6e074ec5d3baf39d18") && hex_eq(o + 16, "d0d1c8a799996bf0265b98b5d48ab919"), "GCM test case 14 (AES-256, P = 0^128)");
    }
    // CTR-256: 같은 카운터 구성(0^96 ‖ seq, 128비트 증가)을 aesx::AES256 으로 따로 계산해 대조
    {
        aesx::AES256 c{key256_arr()};
        bool ok = true;
        for (size_t P : {1u, 15u, 16u, 17u, 64u, 128u, 255u, 1024u})
            for (uint32_t seq : {0u, 1u, 77u, 0xFFFFFFFFu}) {
                vector<uint8_t> pl(P), o(P), r(P); ff1c_payload(seq, P, pl.data());
                aes_ctr_sw256(&aes, pl.data(), P, seq, o.data());
                uint8_t ctr[16] = {0}; ctr[12] = (uint8_t)(seq >> 24); ctr[13] = (uint8_t)(seq >> 16); ctr[14] = (uint8_t)(seq >> 8); ctr[15] = (uint8_t)seq;
                for (size_t off = 0; off < P; off += 16) {
                    uint8_t ks[16]; c.enc_block(ctr, ks);
                    for (size_t i = 0; i < 16 && off + i < P; ++i) r[off + i] = pl[off + i] ^ ks[i];
                    for (int i = 15; i >= 0; i--) if (++ctr[i] != 0) break;
                }
                ok &= o == r;
            }
        check(ok, "AES-256-CTR == aesx::AES256 counter mode (P 1..1024, 4 seq)");
    }
    // AES-CMAC-256 (2026-12-05): SP 800-38B 부록 D.3 예제(키 603deb10…), 서브키 포함
    {
        auto kc = hexv("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        aes256_sw a; aes256_sw_init(&a, kc.data());
        ff1c_cmac_sub sub; aes_cmac_init_sw256(&sub, &a);
        check(hex_eq(sub.K1, "cad1ed03299eedac2e9a99808621502f") && hex_eq(sub.K2, "95a3da06533ddb585d3533010c42a0d9"), "AES-CMAC-256 SP 800-38B subkeys K1 K2");
        static const char *tags[4] = {"028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c",
                                      "aaf3d8f1de5640c232f5b169b9c911e6", "e1992190549f6ed5696a2c056c315410"};
        auto M = hexv(CMAC_MSG);
        for (int i = 0; i < 4; ++i) {
            uint8_t t[16]; aes_cmac_sw256(&a, &sub, M.data(), CMAC_LENS[i], t);
            char what[80]; snprintf(what, sizeof what, "AES-CMAC-256 SP 800-38B D.3 (len %zu)", CMAC_LENS[i]);
            check(hex_eq(t, tags[i]), what);
        }
        std::mt19937_64 rng(38256);
        bool ok = true;
        for (size_t L = 0; L <= 300; ++L)
            for (int r = 0; r < 4; ++r) {
                uint8_t k[32]; for (auto &x : k) x = (uint8_t)rng();
                vector<uint8_t> m(L + 1); for (auto &x : m) x = (uint8_t)rng();
                aes256_sw a2; aes256_sw_init(&a2, k);
                ff1c_cmac_sub sb; aes_cmac_init_sw256(&sb, &a2);
                uint8_t t1[16], t2[16];
                aes_cmac_sw256(&a2, &sb, m.data(), L, t1);
                ok &= ossl_cmac(k, 32, m.data(), L, t2) && memcmp(t1, t2, 16) == 0;
            }
        check(ok, "AES-CMAC-256 == OpenSSL EVP_MAC (len 0..300, 4 keys each)");
    }
    return fails ? 1 : 0;
}

static int run_random256(size_t N)
{
    auto k256 = hexv(KEYHEX256);
    aes256_sw aes; aes256_sw_init(&aes, k256.data());
    aesx::AES256 caes{key256_arr()};
    std::mt19937_64 rng(20261120);
    for (int mode = 0; mode < 2; ++mode) {
        const uint32_t t = mode ? 8 : 0;
        ff1_D D; ff1_D32 D32; ff1_Dbit Db;
        if (ff1_D_init_sw256(&D, &aes, 2, 27, t) || ff1_D32_init_sw256(&D32, &aes, 2, 27, t) || ff1_Dbit_init_sw256(&Db, &aes, 27, t)) {
            printf("init failed\n");
            return 1;
        }
        ff1_mpws w; ff1_mpws_init(&w, 2, 27);
        ff1_mpsess C, Ys; ff1_C_init_sw256(&C, &w, &aes, 2, 27, t); ff1_Y_init_sw256(&Ys, &w, &aes, 2, 27, t);
        size_t okB = 0, okD = 0, okD32 = 0, okDb = 0, okA = 0, okC = 0, okY = 0;
        const uint32_t alloc0 = ff1c_alloc_count;
        for (size_t c = 0; c < N; ++c) {
            uint32_t x = (uint32_t)(rng() & ((1u << 27) - 1));
            uint8_t tw[8]; ff1c_tweak8(rng(), tw);
            uint32_t X[27], Y[27];
            ff1c_bits_to_digits(x, 27, X);
            auto ref = gen::A(2, caes, vector<uint8_t>(tw, tw + t), vector<uint32_t>(X, X + 27));   // 참조: Big 기반 NIST FF1, AES-256
            uint32_t refx = ff1c_digits_to_bits(ref.data(), 27);
            okB += ff1_B_encrypt_sw256(2, &aes, tw, t, X, 27, Y) == 0 && std::equal(Y, Y + 27, ref.begin());
            ff1_D_encrypt_sw256(&D, tw, X, Y); okD += std::equal(Y, Y + 27, ref.begin());
            ff1_D32_encrypt_sw256(&D32, tw, X, Y); okD32 += std::equal(Y, Y + 27, ref.begin());
            okDb += ff1_Dbit_encrypt_sw256(&Db, tw, x) == refx;
            okA += ff1_A_encrypt_sw256(&w, 2, &aes, tw, t, X, 27, Y) == 0 && std::equal(Y, Y + 27, ref.begin());
            ff1_C_encrypt_sw256(&C, tw, X, Y); okC += std::equal(Y, Y + 27, ref.begin());
            ff1_Y_encrypt_sw256(&Ys, tw, X, Y); okY += std::equal(Y, Y + 27, ref.begin());
        }
        const uint32_t allocs = ff1c_alloc_count - alloc0;
        ff1_mpws_clear(&w);
        char what[160];
        snprintf(what, sizeof what, "random256 %zu, tweak %s: B %zu D %zu D32 %zu Dbit %zu A %zu C %zu Y %zu, GMP allocs %u",
                 N, t ? "8 B" : "empty", okB, okD, okD32, okDb, okA, okC, okY, allocs);
        check(okB == N && okD == N && okD32 == N && okDb == N && okA == N && okC == N && okY == N && allocs == 0, what);
    }
    return fails ? 1 : 0;
}

// ───── radix·n 격자 (R2-C1c, 2026-11-20 추가) ─────
static bool pow_le(uint32_t radix, uint32_t e, uint64_t limit)   // radix^e ≤ limit ?
{
    uint64_t cur = 1;
    for (uint32_t i = 0; i < e; ++i) {
        if (cur > limit / radix) return false;
        cur *= radix;
    }
    return true;
}
static vector<std::pair<uint32_t, uint32_t>> read_grid(const char *path)
{
    vector<std::pair<uint32_t, uint32_t>> g;
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); exit(2); }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        char *p = strchr(line, ':');
        if (!p) continue;
        *p = 0;
        uint32_t r = (uint32_t)strtoul(line, nullptr, 10);
        for (char *q = strtok(p + 1, " \t\n"); q; q = strtok(nullptr, " \t\n")) g.push_back({r, (uint32_t)strtoul(q, nullptr, 10)});
    }
    fclose(f);
    return g;
}
static int run_grid(size_t N, const char *path)
{
    auto key = hexv(KEYHEX);
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    std::mt19937_64 rng(20261121);
    for (auto [r, n] : read_grid(path)) {
        const bool expD = pow_le(r, n - n / 2, 1ull << 56), expD32 = pow_le(r, n - n / 2, 1ull << 24);
        const bool expDb = r == 2 && n >= 20 && n <= 32;
        for (uint32_t t : {0u, 8u}) {
            ff1_D D; ff1_D32 D32; ff1_Dbit Db;
            const int eD = ff1_D_init_sw(&D, &aes, r, n, t), eD32 = ff1_D32_init_sw(&D32, &aes, r, n, t);
            const int eDb = r == 2 ? ff1_Dbit_init_sw(&Db, &aes, n, t) : FF1C_E_RADIX;
            ff1_mpws w;
            ff1_mpsess C, Ys;
            const int eW = ff1_mpws_init(&w, r, n);
            const int eC = eW ? eW : ff1_C_init_sw(&C, &w, &aes, r, n, t), eY = eW ? eW : ff1_Y_init_sw(&Ys, &w, &aes, r, n, t);
            bool appl = ((eD == 0) == expD) && ((eD32 == 0) == expD32) && ((eDb == 0) == expDb) && eC == 0 && eY == 0;
            size_t okA = 0, okB = 0, okC = 0, okD = 0, okD32 = 0, okDb = 0, okY = 0, refusedB = 0;
            const uint32_t alloc0 = ff1c_alloc_count;
            vector<uint32_t> X(n), Y(n);
            for (size_t c = 0; c < N; ++c) {
                uint32_t x = 0;
                if (expDb) { x = (uint32_t)(rng() & (n == 32 ? 0xFFFFFFFFull : ((1ull << n) - 1))); ff1c_bits_to_digits(x, n, X.data()); }
                else for (auto &d : X) d = (uint32_t)(rng() % r);
                uint8_t tw[8]; ff1c_tweak8(rng(), tw);
                auto ref = ns3::ff1nist::Ff1EncryptDigits(r, key, vector<uint8_t>(tw, tw + t), X);
                okA += ff1_A_encrypt_sw(&w, r, &aes, tw, t, X.data(), n, Y.data()) == 0 && Y == ref;
                ff1_C_encrypt_sw(&C, tw, X.data(), Y.data()); okC += Y == ref;
                ff1_Y_encrypt_sw(&Ys, tw, X.data(), Y.data()); okY += Y == ref;
                const int eB = ff1_B_encrypt_sw(r, &aes, tw, t, X.data(), n, Y.data());
                if (expD) okB += eB == 0 && Y == ref; else refusedB += eB == FF1C_E_FAST;
                if (expD) { ff1_D_encrypt_sw(&D, tw, X.data(), Y.data()); okD += Y == ref; }
                if (expD32) { ff1_D32_encrypt_sw(&D32, tw, X.data(), Y.data()); okD32 += Y == ref; }
                if (expDb) okDb += ff1_Dbit_encrypt_sw(&Db, tw, x) == ff1c_digits_to_bits(ref.data(), n);
            }
            const uint32_t allocs = ff1c_alloc_count - alloc0;
            if (!eW) ff1_mpws_clear(&w);
            const bool ok = appl && okA == N && okC == N && okY == N && allocs == 0 && (expD ? okB == N && okD == N : refusedB == N) &&
                            (!expD32 || okD32 == N) && (!expDb || okDb == N);
            char what[200];
            snprintf(what, sizeof what, "grid r=%u n=%u tw=%u: A/C/Y %zu/%zu/%zu  B %s  D %s  D32 %s  Dbit %s  allocs %u",
                     r, n, t, okA, okC, okY, expD ? "ok" : "refused", expD ? (okD == N ? "ok" : "BAD") : "refused",
                     expD32 ? (okD32 == N ? "ok" : "BAD") : "-", expDb ? (okDb == N ? "ok" : "BAD") : "-", allocs);
            check(ok, what);
        }
    }
    return fails ? 1 : 0;
}

// 보드 게이트용 벡터: 입력 = block_bits(k) (k = 0..23) 와 무작위 8개, 트윅 = 빈 것 / tweak8(k)
static int run_vectors()
{
    auto key = hexv(KEYHEX);
    std::mt19937_64 rng(20261110);
    vector<uint32_t> xs;
    for (uint32_t k = 0; k < 24; ++k) xs.push_back(ff1c_block_bits(k));
    for (int i = 0; i < 8; ++i) xs.push_back((uint32_t)(rng() & ((1u << 27) - 1)));
    printf("/* ff1c_vectors.h — xcheck vectors 가 ns3::ff1nist::Ff1EncryptDigits(radix 2, n 27, key %s) 로 만든 참조값. 고치지 말 것 */\n", KEYHEX);
    printf("#define FF1C_NVEC %zu\n", xs.size());
    for (int mode = 0; mode < 2; ++mode) {
        printf("static const uint32_t ff1c_vec_%s[FF1C_NVEC][3] = {   /* {k, x, E(x)} */\n", mode ? "tw8" : "empty");
        for (size_t i = 0; i < xs.size(); ++i) {
            uint32_t X[27]; ff1c_bits_to_digits(xs[i], 27, X);
            uint8_t tw[8]; ff1c_tweak8(i, tw);
            vector<uint8_t> twv(tw, tw + (mode ? 8 : 0));
            auto ref = ns3::ff1nist::Ff1EncryptDigits(2, key, twv, vector<uint32_t>(X, X + 27));
            printf("    {%zu, 0x%07x, 0x%07x},\n", i, xs[i], ff1c_digits_to_bits(ref.data(), 27));
        }
        printf("};\n");
    }
    // 측정 루프 출력 요약값: Σ_{k<N} splitmix64((k << 27) | E_k(block_bits(k))), tweak = 빈 것 / tweak8(k)
    {
        auto key16 = ff1proposed::parse_key_hex(KEYHEX);
        aes128_sw aes; aes128_sw_init(&aes, key16.data());
        for (int mode = 0; mode < 2; ++mode) {
            const uint32_t t = mode ? 8 : 0;
            ff1_Dbit Db; ff1_Dbit_init_sw(&Db, &aes, 27, t);
            uint64_t h = 0, h10 = 0;
            for (uint32_t k = 0; k < 100000; ++k) {
                uint8_t tw[8]; ff1c_tweak8(k, tw);
                // 참조는 NIST 구현으로 1,000 개마다 대조
                uint32_t x = ff1c_block_bits(k), y = ff1_Dbit_encrypt_sw(&Db, tw, x);
                if (k % 1000 == 0) {
                    uint32_t X[27]; ff1c_bits_to_digits(x, 27, X);
                    auto ref = ns3::ff1nist::Ff1EncryptDigits(2, key, vector<uint8_t>(tw, tw + t), vector<uint32_t>(X, X + 27));
                    if (ff1c_digits_to_bits(ref.data(), 27) != y) { fprintf(stderr, "ref mismatch k=%u\n", k); return 1; }
                }
                h += ff1c_splitmix64(((uint64_t)k << 27) | y);
                if (k + 1 == 10000) h10 = h;
            }
            printf("#define FF1C_CHK_%s_100K 0x%016llxull\n#define FF1C_CHK_%s_10K  0x%016llxull\n",
                   mode ? "TW8" : "TW0", (unsigned long long)h, mode ? "TW8" : "TW0", (unsigned long long)h10);
        }
        // CTR·GCM (P = 128, seq = k, k = 0..15): Σ splitmix64(fnv1a64(출력) ^ k)
        uint64_t hc = 0, hg = 0;
        for (uint32_t k = 0; k < 16; ++k) {
            uint8_t pl[128], o[144];
            ff1c_payload(k, 128, pl);
            auto fnv = [](const uint8_t *b, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; } return h; };
            auto rc = aesctr::CryptCtr(vector<uint8_t>(pl, pl + 128), k, KEYHEX);
            auto rg = aesgcm::EncryptGcm(vector<uint8_t>(pl, pl + 128), k, KEYHEX);
            aes_ctr_sw(&aes, pl, 128, k, o); if (!std::equal(rc.begin(), rc.end(), o)) return 1;
            hc += ff1c_splitmix64(fnv(o, 128) ^ k);
            aes_gcm_enc_sw(&aes, pl, 128, k, o); if (!std::equal(rg.begin(), rg.end(), o)) return 1;
            hg += ff1c_splitmix64(fnv(o, 144) ^ k);
        }
        printf("#define FF1C_CHK_CTR128 0x%016llxull\n#define FF1C_CHK_GCM128 0x%016llxull\n", (unsigned long long)hc, (unsigned long long)hg);
        printf("#define FF1C_FULL_TW0 0xa580db4e087e4665ull   /* xcheck full: 2^27, 빈 트윅 */\n");
        printf("#define FF1C_FULL_TWFIX 0xf4848a5a974489e1ull /* xcheck full: 2^27, 트윅 0123456789ABCDEF */\n");
        // AES-CMAC (2026-12-05): Σ splitmix64(fnv1a64(태그 16 B) ^ k), 입력 = payload(k, 128) 의 앞 L 바이트 (L = 128, 120).
        // 참조는 OpenSSL EVP_MAC 이고, C 판과 패킷마다 대조한다. 게이트용(k < 16), 측정 루프용(k < 100,000 과 10,000)
        {
            auto key = hexv(KEYHEX);
            ff1c_cmac_sub sub; aes_cmac_init_sw(&sub, &aes);
            for (size_t L : {128u, 120u}) {
                uint64_t h = 0, h16 = 0, h10 = 0;
                for (uint32_t k = 0; k < 100000; ++k) {
                    uint8_t pl[128], t[16], r[16]; ff1c_payload(k, 128, pl);
                    aes_cmac_sw(&aes, &sub, pl, L, t);
                    if (!ossl_cmac(key.data(), 16, pl, L, r) || memcmp(t, r, 16) != 0) { fprintf(stderr, "cmac ref mismatch k=%u\n", k); return 1; }
                    h += ff1c_splitmix64(fnv1a64(t, 16) ^ k);
                    if (k + 1 == 16) h16 = h;
                    if (k + 1 == 10000) h10 = h;
                }
                const char *nm = L == 128 ? "CMAC128" : "CMAC120_128";
                printf("#define FF1C_CHK_%s 0x%016llxull       /* k < 16 (게이트) */\n", nm, (unsigned long long)h16);
                printf("#define FF1C_CHK_%s_100K 0x%016llxull\n#define FF1C_CHK_%s_10K  0x%016llxull\n", nm, (unsigned long long)h, nm, (unsigned long long)h10);
            }
        }
    }
    // ── AES-256 (2026-11-20 추가, EXT 명령용). 참조는 gen::A<aesx::AES256> (Big 기반 NIST FF1) ──
    {
        aesx::AES256 caes{key256_arr()};
        auto k256 = hexv(KEYHEX256);
        aes256_sw a2; aes256_sw_init(&a2, k256.data());
        printf("/* AES-256 키 %s */\n", KEYHEX256);
        printf("static const uint32_t ff1c_vec256_tw8[FF1C_NVEC][3] = {   /* {k, x, E(x)}, 트윅 tweak8(k) */\n");
        for (size_t i = 0; i < xs.size(); ++i) {
            uint32_t X[27]; ff1c_bits_to_digits(xs[i], 27, X);
            uint8_t tw[8]; ff1c_tweak8(i, tw);
            auto ref = gen::A(2, caes, vector<uint8_t>(tw, tw + 8), vector<uint32_t>(X, X + 27));
            printf("    {%zu, 0x%07x, 0x%07x},\n", i, xs[i], ff1c_digits_to_bits(ref.data(), 27));
        }
        printf("};\n");
        for (int mode = 0; mode < 2; ++mode) {
            const uint32_t t = mode ? 8 : 0;
            ff1_Dbit Db; ff1_Dbit_init_sw256(&Db, &a2, 27, t);
            uint64_t h = 0, h10 = 0;
            for (uint32_t k = 0; k < 100000; ++k) {
                uint8_t tw[8]; ff1c_tweak8(k, tw);
                uint32_t x = ff1c_block_bits(k), y = ff1_Dbit_encrypt_sw256(&Db, tw, x);
                if (k % 1000 == 0) {
                    uint32_t X[27]; ff1c_bits_to_digits(x, 27, X);
                    auto ref = gen::A(2, caes, vector<uint8_t>(tw, tw + t), vector<uint32_t>(X, X + 27));
                    if (ff1c_digits_to_bits(ref.data(), 27) != y) { fprintf(stderr, "ref256 mismatch k=%u\n", k); return 1; }
                }
                h += ff1c_splitmix64(((uint64_t)k << 27) | y);
                if (k + 1 == 10000) h10 = h;
            }
            printf("#define FF1C_CHK256_%s_100K 0x%016llxull\n#define FF1C_CHK256_%s_10K  0x%016llxull\n",
                   mode ? "TW8" : "TW0", (unsigned long long)h, mode ? "TW8" : "TW0", (unsigned long long)h10);
        }
        uint64_t hc = 0, hg = 0;
        auto fnv = [](const uint8_t *b, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; } return h; };
        for (uint32_t k = 0; k < 16; ++k) {
            uint8_t pl[128], o[144];
            ff1c_payload(k, 128, pl);
            aes_ctr_sw256(&a2, pl, 128, k, o); hc += ff1c_splitmix64(fnv(o, 128) ^ k);
            aes_gcm_enc_sw256(&a2, pl, 128, k, o); hg += ff1c_splitmix64(fnv(o, 144) ^ k);
        }
        printf("#define FF1C_CHK_CTR256 0x%016llxull\n#define FF1C_CHK_GCM256 0x%016llxull\n", (unsigned long long)hc, (unsigned long long)hg);
        // AES-CMAC-256 (2026-12-05), 입력 payload(k, 128) 128 B
        {
            ff1c_cmac_sub sub; aes_cmac_init_sw256(&sub, &a2);
            uint64_t h = 0, h16 = 0, h10 = 0;
            for (uint32_t k = 0; k < 100000; ++k) {
                uint8_t pl[128], t[16], r[16]; ff1c_payload(k, 128, pl);
                aes_cmac_sw256(&a2, &sub, pl, 128, t);
                if (!ossl_cmac(k256.data(), 32, pl, 128, r) || memcmp(t, r, 16) != 0) { fprintf(stderr, "cmac256 ref mismatch k=%u\n", k); return 1; }
                h += ff1c_splitmix64(fnv(t, 16) ^ k);
                if (k + 1 == 16) h16 = h;
                if (k + 1 == 10000) h10 = h;
            }
            printf("#define FF1C_CHK_CMAC256 0x%016llxull       /* k < 16 (게이트) */\n", (unsigned long long)h16);
            printf("#define FF1C_CHK_CMAC256_100K 0x%016llxull\n#define FF1C_CHK_CMAC256_10K  0x%016llxull\n", (unsigned long long)h, (unsigned long long)h10);
        }
    }
    return 0;
}

// ───── Dbit64 (2026-12-06 추가, 카운터 은닉 41·57비트) ─────
static void digits_of_u64(uint64_t x, uint32_t n, uint32_t *X) { for (uint32_t i = 0; i < n; ++i) X[i] = (uint32_t)((x >> (n - 1 - i)) & 1u); }
static uint64_t u64_of_digits(const uint32_t *X, uint32_t n) { uint64_t x = 0; for (uint32_t i = 0; i < n; ++i) x = (x << 1) | X[i]; return x; }
static uint64_t mask_n(uint32_t n) { return n == 64 ? ~0ull : ((1ull << n) - 1); }
static vector<uint64_t> edge_inputs(uint32_t n)
{
    const uint64_t m = mask_n(n), u = n / 2, v = n - u;
    return {0ull, m, 0x5555555555555555ull & m, 0xAAAAAAAAAAAAAAAAull & m, 1ull, 1ull << (n - 1),
            (mask_n((uint32_t)u) << v) & m /* 앞 반쪽 모두 1 */, mask_n((uint32_t)v) /* 뒤 반쪽 모두 1 */};
}
static int run_dbit64(size_t N)
{
    const char *keys[2] = {KEYHEX, "000102030405060708090A0B0C0D0E0F"};
    std::mt19937_64 rng(20261206);
    size_t total = 0;
    for (const char *kh : keys) {
        auto key = hexv(kh);
        aes128_sw aes; aes128_sw_init(&aes, key.data());
        for (uint32_t n = 20; n <= 64; ++n) {
            for (uint32_t t : {0u, 4u, 8u}) {
                ff1_Dbit64 E; ff1_D D; ff1_Dbit Db;
                const int eE = ff1_Dbit64_init_sw(&E, &aes, n, t), eD = ff1_D_init_sw(&D, &aes, 2, n, t);
                const bool hasDb = n <= 32;
                const int eDb = hasDb ? ff1_Dbit_init_sw(&Db, &aes, n, t) : 0;
                ff1_mpws w;
                const int eW = ff1_mpws_init(&w, 2, n);
                if (eE || eD || eDb || eW) { check(false, "dbit64 init"); continue; }
                vector<uint64_t> xs = edge_inputs(n);
                for (size_t c = 0; c < N; ++c) xs.push_back(rng() & mask_n(n));
                size_t okRef = 0, okA = 0, okD = 0, okDb = 0;
                vector<uint32_t> X(n), Y(n);
                for (uint64_t x : xs) {
                    uint8_t tw[8]; ff1c_tweak8(rng(), tw);
                    digits_of_u64(x, n, X.data());
                    const uint64_t y = ff1_Dbit64_encrypt_sw(&E, tw, x);
                    auto ref = ns3::ff1nist::Ff1EncryptDigits(2, key, vector<uint8_t>(tw, tw + t), X);
                    okRef += y == u64_of_digits(ref.data(), n);
                    okA += ff1_A_encrypt_sw(&w, 2, &aes, tw, t, X.data(), n, Y.data()) == 0 && y == u64_of_digits(Y.data(), n);
                    ff1_D_encrypt_sw(&D, tw, X.data(), Y.data()); okD += y == u64_of_digits(Y.data(), n);
                    if (hasDb) okDb += y == (uint64_t)ff1_Dbit_encrypt_sw(&Db, tw, (uint32_t)x);
                }
                ff1_mpws_clear(&w);
                const size_t M = xs.size();
                total += M;
                const bool ok = okRef == M && okA == M && okD == M && (!hasDb || okDb == M);
                if (!ok || n == 20 || n == 27 || n == 32 || n == 41 || n == 48 || n == 57 || n == 64) {
                    char what[200];
                    snprintf(what, sizeof what, "dbit64 key=%.6s n=%u tw=%u: %zu inputs, ==NIST %zu, ==A %zu, ==D %zu, ==Dbit %s",
                             kh, n, t, M, okRef, okA, okD, hasDb ? std::to_string(okDb).c_str() : "-");
                    check(ok, what);
                }
            }
        }
        ff1_Dbit64 E;
        char what[120];
        snprintf(what, sizeof what, "dbit64 key=%.6s refuses n=19 (%d) and n=65 (%d)", kh, ff1_Dbit64_init_sw(&E, &aes, 19, 8), ff1_Dbit64_init_sw(&E, &aes, 65, 8));
        check(ff1_Dbit64_init_sw(&E, &aes, 19, 8) == FF1C_E_N && ff1_Dbit64_init_sw(&E, &aes, 65, 8) == FF1C_E_N, what);
    }
    printf("dbit64: %zu encryptions compared in total, failures %d\n", total, fails);
    return fails ? 1 : 0;
}
static int run_fulldbit64(unsigned T)
{
    auto key = hexv(KEYHEX);
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    for (uint32_t t : {0u, 8u}) {
        ff1_Dbit64 E; ff1_Dbit Db;
        ff1_Dbit64_init_sw(&E, &aes, 27, t); ff1_Dbit_init_sw(&Db, &aes, 27, t);
        std::atomic<unsigned long long> bad{0};
        std::vector<std::thread> th;
        const uint32_t total = 1u << 27;
        for (unsigned k = 0; k < T; ++k)
            th.emplace_back([&, k] {
                unsigned long long nb = 0;
                for (uint32_t x = k; x < total; x += T) nb += ff1_Dbit64_encrypt_sw(&E, TWFIX, x) != (uint64_t)ff1_Dbit_encrypt_sw(&Db, TWFIX, x);
                bad += nb;
            });
        for (auto &h : th) h.join();
        char what[120];
        snprintf(what, sizeof what, "full 2^27, tweak %s: Dbit64 vs Dbit mismatches %llu", t ? "8 B fixed" : "empty", (unsigned long long)bad.load());
        check(bad == 0, what);
    }
    return fails ? 1 : 0;
}
static int run_dbit64dump(size_t N)
{
    auto key = hexv("000102030405060708090A0B0C0D0E0F");
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    std::mt19937_64 rng(20261207);
    for (uint32_t n = 20; n <= 64; ++n)
        for (uint32_t t : {0u, 4u, 8u}) {
            ff1_Dbit64 E; ff1_Dbit64_init_sw(&E, &aes, n, t);
            vector<uint64_t> xs = edge_inputs(n);
            for (size_t c = 0; c < N; ++c) xs.push_back(rng() & mask_n(n));
            for (uint64_t x : xs) {
                uint8_t tw[8]; ff1c_tweak8(rng(), tw);
                printf("%u ", n);
                if (t) for (uint32_t i = 0; i < t; ++i) printf("%02x", tw[i]); else printf("-");
                printf(" %llx %llx\n", (unsigned long long)x, (unsigned long long)ff1_Dbit64_encrypt_sw(&E, tw, x));
            }
        }
    return 0;
}

// 보드 WIDE 명령의 입력(fw_bench/main.c set_input 의 K_B64·K_DW 와 같은 식): n = 27 은 ff1c_block_bits(k), 그 밖은 자릿수 i = splitmix64(128k + i) & 1
static uint64_t wide_input(uint64_t k, uint32_t n)
{
    if (n == 27) return ff1c_block_bits(k);
    uint64_t x = 0;
    for (uint32_t i = 0; i < n; ++i) x = (x << 1) | (ff1c_splitmix64(k * 128u + i) & 1u);
    return x;
}
static int run_vectorswide()
{
    auto key = hexv(KEYHEX);
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    printf("/* ff1c_vectors_wide.h — xcheck vectorswide 가 만든다(손으로 고치지 말 것). 보드 WIDE 명령의 출력 요약값.\n"
           " * 키 2B7E…3C, radix 2, 입력은 fw_bench set_input 의 K_B64·K_DW, 트윅 = ff1c_tweak8(k) 의 앞 t 바이트.\n"
           " * 요약 = Σ_k splitmix64(splitmix64(k) ^ y). Dbit64 로 계산, D(모든 k)·Ff1EncryptDigits(k < 2,000)와 같음을 확인한 뒤 출력. */\n"
           "#ifndef FF1C_VECTORS_WIDE_H\n#define FF1C_VECTORS_WIDE_H\n");
    for (uint32_t n : {27u, 41u, 57u})
        for (uint32_t t : {4u, 8u}) {
            ff1_Dbit64 E; ff1_D D;
            if (ff1_Dbit64_init_sw(&E, &aes, n, t) || ff1_D_init_sw(&D, &aes, 2, n, t)) { fprintf(stderr, "init fail\n"); return 1; }
            uint64_t h = 0, h16 = 0, h10 = 0;
            vector<uint32_t> X(n), Y(n);
            for (uint64_t k = 0; k < 100000; ++k) {
                uint8_t tw[8]; ff1c_tweak8(k, tw);
                const uint64_t x = wide_input(k, n), y = ff1_Dbit64_encrypt_sw(&E, tw, x);
                digits_of_u64(x, n, X.data());
                ff1_D_encrypt_sw(&D, tw, X.data(), Y.data());
                if (u64_of_digits(Y.data(), n) != y) { fprintf(stderr, "D mismatch n=%u t=%u k=%llu\n", n, t, (unsigned long long)k); return 1; }
                if (k < 2000) {
                    auto ref = ns3::ff1nist::Ff1EncryptDigits(2, key, vector<uint8_t>(tw, tw + t), X);
                    if (u64_of_digits(ref.data(), n) != y) { fprintf(stderr, "NIST mismatch n=%u t=%u k=%llu\n", n, t, (unsigned long long)k); return 1; }
                }
                h += ff1c_splitmix64(ff1c_splitmix64(k) ^ y);
                if (k + 1 == 16) h16 = h;
                if (k + 1 == 10000) h10 = h;
            }
            printf("#define FF1C_WCHK_%u_T%u_16   0x%016llxull\n#define FF1C_WCHK_%u_T%u_10K  0x%016llxull\n#define FF1C_WCHK_%u_T%u_100K 0x%016llxull\n",
                   n, t, (unsigned long long)h16, n, t, (unsigned long long)h10, n, t, (unsigned long long)h);
        }
    printf("#endif\n");
    return 0;
}

// (2026-12-15) 보드 GRID 명령(radix·n 스윕)의 입력과 요약값. 입력은 host_bench 와 같다:
//   기수 2 n = 27 → ff1c_block_bits(k), 기수 2 n ≤ 32 → splitmix64(k) 의 하위 n 비트, 그 밖 → 자릿수 i = splitmix64(128k + i) mod radix.
static void grid_input(uint64_t k, uint32_t r, uint32_t n, uint32_t *X)
{
    if (r == 2 && n == 27) { ff1c_bits_to_digits(ff1c_block_bits(k), 27, X); return; }
    if (r == 2 && n <= 32) { ff1c_bits_to_digits((uint32_t)(ff1c_splitmix64(k) & (n == 32 ? 0xFFFFFFFFull : ((1ull << n) - 1))), n, X); return; }
    for (uint32_t i = 0; i < n; ++i) X[i] = (uint32_t)(ff1c_splitmix64(k * 128u + i) % r);
}
// 요약: h = splitmix64(k), 출력 자릿수마다 h ^= y_i; h *= FNV 소수, splitmix64(h). 보드 main.c grid_digest 와 같은 식
static uint64_t grid_digest(uint64_t k, const uint32_t *Y, uint32_t n)
{
    uint64_t h = ff1c_splitmix64(k);
    for (uint32_t i = 0; i < n; ++i) { h ^= Y[i]; h *= 1099511628211ull; }
    return ff1c_splitmix64(h);
}
static int run_vectorsgrid(const char *path)
{
    auto key = hexv(KEYHEX);
    aes128_sw aes; aes128_sw_init(&aes, key.data());
    auto g = read_grid(path);
    const size_t base = g.size();
    g.push_back({2, 41}); g.push_back({2, 57});   // 같은 빌드 기준점(WIDE 점), 지침 셈에 넣지 않음
    const uint32_t t = 8;
    printf("/* ff1c_vectors_grid.h — xcheck vectorsgrid 가 만든다(손으로 고치지 말 것). 보드 GRID 명령(radix·n 스윕)의 점 표와 출력 요약값.\n"
           " * 키 2B7E…3C, 트윅 = ff1c_tweak8(k) (8 B), 입력은 host_bench 와 같다(xcheck grid_input). 격자 = %s + 기수 2 n = 41·57 (extra).\n"
           " * 요약 = Σ_k grid_digest(k, 출력 자릿수). Y 로 계산하고, 모든 k 에서 D·D32·Dbit·Dbit64·C(잴 점에서)와, k < 2,000 에서 Ff1EncryptDigits 와 같음을 확인한 뒤 출력.\n"
           " * cfg 비트: 1 D, 2 D32, 4 Dbit, 8 Dbit64, 16 C (Y 는 모든 점). */\n"
           "#ifndef FF1C_VECTORS_GRID_H\n#define FF1C_VECTORS_GRID_H\n#include <stdint.h>\n"
           "typedef struct { uint32_t radix, n, extra, cfg; uint64_t chk16, chk2k, chk100k; } ff1c_grid_pt;\n"
           "#define FF1C_GRID_NPT %zuu\nstatic const ff1c_grid_pt FF1C_GRID[FF1C_GRID_NPT] = {\n", path, g.size());
    for (size_t pi = 0; pi < g.size(); ++pi) {
        const uint32_t r = g[pi].first, n = g[pi].second;
        const bool expD = pow_le(r, n - n / 2, 1ull << 56), expD32 = pow_le(r, n - n / 2, 1ull << 24);
        const bool expDb = r == 2 && n >= 20 && n <= 32, expDb64 = r == 2 && n >= 20 && n <= 64, expC = !expD;
        ff1_D D; ff1_D32 D32; ff1_Dbit Db; ff1_Dbit64 Db64; ff1_mpws w; ff1_mpsess Ys, Cs;
        const int eD = ff1_D_init_sw(&D, &aes, r, n, t), eD32 = ff1_D32_init_sw(&D32, &aes, r, n, t);
        const int eDb = r == 2 ? ff1_Dbit_init_sw(&Db, &aes, n, t) : FF1C_E_RADIX;
        const int eDb64 = r == 2 ? ff1_Dbit64_init_sw(&Db64, &aes, n, t) : FF1C_E_RADIX;
        if (ff1_mpws_init(&w, r, n) || ff1_Y_init_sw(&Ys, &w, &aes, r, n, t) || ff1_C_init_sw(&Cs, &w, &aes, r, n, t)) { fprintf(stderr, "mp init fail r=%u n=%u\n", r, n); return 1; }
        if ((eD == 0) != expD || (eD32 == 0) != expD32 || (eDb == 0) != expDb || (eDb64 == 0) != expDb64) { fprintf(stderr, "applicability mismatch r=%u n=%u\n", r, n); return 1; }
        vector<uint32_t> X(n), Y(n), Z(n);
        uint64_t h = 0, h16 = 0, h2k = 0;
        const uint32_t a0 = ff1c_alloc_count;
        for (uint64_t k = 0; k < 100000; ++k) {
            uint8_t tw[8]; ff1c_tweak8(k, tw);
            grid_input(k, r, n, X.data());
            ff1_Y_encrypt_sw(&Ys, tw, X.data(), Y.data());
            bool ok = true;
            if (expD) { ff1_D_encrypt_sw(&D, tw, X.data(), Z.data()); ok &= Z == Y; }
            if (expD32) { ff1_D32_encrypt_sw(&D32, tw, X.data(), Z.data()); ok &= Z == Y; }
            if (expDb) ok &= ff1_Dbit_encrypt_sw(&Db, tw, ff1c_digits_to_bits(X.data(), n)) == ff1c_digits_to_bits(Y.data(), n);
            if (expDb64) ok &= ff1_Dbit64_encrypt_sw(&Db64, tw, u64_of_digits(X.data(), n)) == u64_of_digits(Y.data(), n);
            if (expC) { ff1_C_encrypt_sw(&Cs, tw, X.data(), Z.data()); ok &= Z == Y; }
            if (k < 2000) ok &= ns3::ff1nist::Ff1EncryptDigits(r, key, vector<uint8_t>(tw, tw + t), X) == Y;
            if (!ok) { fprintf(stderr, "mismatch r=%u n=%u k=%llu\n", r, n, (unsigned long long)k); return 1; }
            h += grid_digest(k, Y.data(), n);
            if (k + 1 == 16) h16 = h;
            if (k + 1 == 2000) h2k = h;
        }
        if (ff1c_alloc_count != a0) { fprintf(stderr, "allocs r=%u n=%u\n", r, n); return 1; }
        ff1_mpws_clear(&w);
        const unsigned cfg = (expD ? 1u : 0u) | (expD32 ? 2u : 0u) | (expDb ? 4u : 0u) | (expDb64 ? 8u : 0u) | (expC ? 16u : 0u);
        printf("    {%uu, %uu, %uu, %uu, 0x%016llxull, 0x%016llxull, 0x%016llxull},\n", r, n, pi >= base ? 1u : 0u, cfg,
               (unsigned long long)h16, (unsigned long long)h2k, (unsigned long long)h);
        fprintf(stderr, "r=%u n=%u cfg=%u ok\n", r, n, cfg);
    }
    printf("};\n#endif\n");
    return 0;
}

int main(int argc, char **argv)
{
    ff1c_alloc_install();
    if (argc < 2) { printf("usage: %s kat | random N | full T | fullmp T | vectors | kat256 | random256 N | grid N [file] | dbit64 N | fulldbit64 T | dbit64dump N | vectorswide | vectorsgrid [file]\n", argv[0]); return 2; }
    std::string m = argv[1];
    if (m == "kat") return run_kat();
    if (m == "random") return run_random(argc > 2 ? (size_t)atoll(argv[2]) : 100000);
    if (m == "full") return run_full(argc > 2 ? (unsigned)atoi(argv[2]) : 8);
    if (m == "fullmp") return run_fullmp(argc > 2 ? (unsigned)atoi(argv[2]) : 8);
    if (m == "vectors") return run_vectors();
    if (m == "kat256") return run_kat256();
    if (m == "random256") return run_random256(argc > 2 ? (size_t)atoll(argv[2]) : 100000);
    if (m == "dbit64") return run_dbit64(argc > 2 ? (size_t)atoll(argv[2]) : 10000);
    if (m == "fulldbit64") return run_fulldbit64(argc > 2 ? (unsigned)atoi(argv[2]) : 8);
    if (m == "vectorswide") return run_vectorswide();
    if (m == "vectorsgrid") return run_vectorsgrid(argc > 2 ? argv[2] : "../../host/sweep_grid.txt");
    if (m == "dbit64dump") return run_dbit64dump(argc > 2 ? (size_t)atoll(argv[2]) : 100);
    if (m == "grid") return run_grid(argc > 2 ? (size_t)atoll(argv[2]) : 2000, argc > 3 ? argv[3] : "../../host/sweep_grid.txt");
    printf("unknown mode\n");
    return 2;
}
