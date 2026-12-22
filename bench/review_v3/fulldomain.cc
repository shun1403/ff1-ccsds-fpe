// fulldomain.cc — 전체 도메인(2^27) 검증과 cycle-walking 전수 통계 (2026-09-28)
//
// radix=2, n=27, 빈 트윅, 키 2B7E151628AED2A6ABF7158809CF4F3C. 입력 x (0 … 2^27−1) 의 digit = x 의 비트, MSB 먼저
// (시뮬레이터 식별자 bitVal = APID<<16 | ST<<8 | SST 와 같은 배치 → APID = x >> 16).
//  1) P[x] = Accelerated FF1 0할당(v3::AccelZ) 암호문, 전 입력에 대해 NIST FF1(fair::Ff1EncryptDigits = 원본 엔진 본문)과 비교
//  2) 복호 왕복: AccelZ.decrypt(P[x]) == x
//  3) 순열성: P 가 2^27 원소의 전단사인지(출력 중복 0) 비트셋으로 확인
//  4) cycle-walking: APID ∉ {0, 2047} 인 평문 x 마다 암호문 APID 가 유효해질 때까지의 호출 수 분포 (암호화·복호화)
//  5) P 를 little-endian uint32 파일로 저장 → Go(capitalone/fpe) 비교에 사용
// 사용: fulldomain <out.bin> [threads]
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <iostream>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "ff1_all.h"

static const uint32_t N = 1u << 27;
static inline void to_digits(uint32_t x, uint32_t* d) { for (int i = 0; i < 27; ++i) d[i] = (x >> (26 - i)) & 1u; }
static inline uint32_t from_digits(const uint32_t* d) { uint32_t x = 0; for (int i = 0; i < 27; ++i) x = (x << 1) | d[i]; return x; }
static inline bool bad(uint32_t y) { uint32_t a = y >> 16; return a == 0u || a == 2047u; }

int main(int argc, char** argv) {
    if (argc < 2) { printf("usage: %s <out.bin> [threads]\n", argv[0]); return 2; }
    const unsigned T = (argc > 2) ? (unsigned)std::stoul(argv[2]) : std::max(1u, std::thread::hardware_concurrency());
    auto k16 = ff1proposed::parse_key_hex("2B7E151628AED2A6ABF7158809CF4F3C");
    aesx::AES128 aes(k16);
    const std::vector<uint8_t> tw;
    std::vector<uint32_t> P(N);
    std::atomic<uint64_t> mis_nist{0}, mis_rt{0};
    auto work = [&](unsigned id) {
        v3::AccelZ<aesx::AES128> Z(aes, 2, 27, tw);
        uint32_t d[27], y[27], r[27];
        uint64_t mn = 0, mr = 0;
        for (uint32_t x = id; x < N; x += T) {
            to_digits(x, d);
            Z.encrypt(d, y);
            P[x] = from_digits(y);
            std::vector<uint32_t> X(d, d + 27);
            if (fair::Ff1EncryptDigits(2, aes, tw, X) != std::vector<uint32_t>(y, y + 27)) ++mn;
            Z.decrypt(y, r);
            if (from_digits(r) != x) ++mr;
        }
        mis_nist += mn; mis_rt += mr;
    };
    std::vector<std::thread> th;
    for (unsigned i = 0; i < T; ++i) th.emplace_back(work, i);
    for (auto& t : th) t.join();
    printf("threads=%u  domain=2^27=%u\n", T, N);
    printf("[1] AccelZ vs NIST FF1 불일치: %llu / %u\n", (unsigned long long)mis_nist.load(), N);
    printf("[2] 복호 왕복 실패: %llu / %u\n", (unsigned long long)mis_rt.load(), N);

    std::vector<uint64_t> seen(N / 64, 0);
    uint64_t dup = 0;
    for (uint32_t x = 0; x < N; ++x) { uint32_t y = P[x]; uint64_t m = 1ull << (y & 63); if (seen[y >> 6] & m) ++dup; seen[y >> 6] |= m; }
    uint64_t hit = 0; for (auto w : seen) hit += __builtin_popcountll(w);
    printf("[3] 순열성: 출력 중복 %llu, 서로 다른 출력 %llu / %u → %s\n", (unsigned long long)dup, (unsigned long long)hit, N,
           (dup == 0 && hit == N) ? "전단사" : "전단사 아님");

    // [4] cycle-walking 전수 통계
    std::vector<uint32_t> Pinv(N);
    for (uint32_t x = 0; x < N; ++x) Pinv[P[x]] = x;
    std::map<uint32_t, uint64_t> encH, decH;
    uint64_t valid = 0, bad_ct_first = 0;
    for (uint32_t x = 0; x < N; ++x) {
        if (bad(x)) continue;
        ++valid;
        uint32_t c = 1, y = P[x]; while (bad(y)) { y = P[y]; ++c; } encH[c]++;
        if (c > 1) ++bad_ct_first;
        uint32_t c2 = 1, z = Pinv[x]; while (bad(z)) { z = Pinv[z]; ++c2; } decH[c2]++;   // x 를 유효 암호문으로 보고 복호
    }
    printf("[4] cycle-walking: 유효 APID 평문 %llu 개 (APID ∉ {0,2047})\n", (unsigned long long)valid);
    printf("    재암호화가 필요한 평문 %llu 개 = %.6f%%   (기대 ≈ 2/2048 = %.6f%%)\n",
           (unsigned long long)bad_ct_first, 100.0 * bad_ct_first / valid, 100.0 * 2 / 2048);
    uint64_t tot = 0; for (auto& kv : encH) tot += kv.first * kv.second;
    printf("    암호화 호출 수 분포 (호출수: 평문 수):"); for (auto& kv : encH) printf(" %u:%llu", kv.first, (unsigned long long)kv.second);
    printf("\n    평균 호출 수 %.8f, 최대 %u\n", (double)tot / valid, encH.rbegin()->first);
    tot = 0; for (auto& kv : decH) tot += kv.first * kv.second;
    printf("    복호 호출 수 분포 (호출수: 암호문 수):"); for (auto& kv : decH) printf(" %u:%llu", kv.first, (unsigned long long)kv.second);
    printf("\n    평균 호출 수 %.8f, 최대 %u\n", (double)tot / valid, decH.rbegin()->first);

    FILE* f = fopen(argv[1], "wb");
    fwrite(P.data(), sizeof(uint32_t), N, f);
    fclose(f);
    printf("[5] 암호문 표 저장: %s (%u × uint32 LE)\n", argv[1], N);
    return 0;
}
