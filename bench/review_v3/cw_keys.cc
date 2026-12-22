// cw_keys.cc — 키 여러 개에서 cycle-walking 호출 횟수 분포 (전체 도메인 2^27, 2026-09-29)
// 키: NIST 샘플 키 2B7E151628AED2A6ABF7158809CF4F3C, 시뮬레이터 키 000102030405060708090a0b0c0d0e0f,
//     무작위 키 10개 (std::mt19937_64(20260929) 에서 16바이트씩). radix=2, n=27, 빈 트윅, Accelerated FF1 0할당.
// 각 키: P[x] = FF1(x) 를 전부 계산 → APID ∉ {0,2047} 인 평문 x 마다 유효한 암호문 APID 가 나올 때까지의 암호화 호출 수,
//        같은 방식으로 복호 방향(역순열). 호출 수 분포와 최댓값을 CSV 로 출력.
// 사용: cw_keys [threads]   (표준출력 CSV)
#include <cstdio>
#include <iostream>
#include <map>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include "ff1_all.h"

static const uint32_t N = 1u << 27;
static inline bool bad(uint32_t y) { uint32_t a = y >> 16; return a == 0u || a == 2047u; }

int main(int argc, char** argv) {
    const unsigned T = (argc > 1) ? (unsigned)std::stoul(argv[1]) : std::max(1u, std::thread::hardware_concurrency());
    std::vector<std::pair<std::string, std::array<uint8_t, 16>>> keys;
    keys.push_back({"nist_sample", ff1proposed::parse_key_hex("2B7E151628AED2A6ABF7158809CF4F3C")});
    keys.push_back({"sim_default", ff1proposed::parse_key_hex("000102030405060708090a0b0c0d0e0f")});
    std::mt19937_64 rng(20260929);
    for (int i = 0; i < 10; ++i) {
        std::array<uint8_t, 16> k; for (auto& b : k) b = (uint8_t)rng();
        keys.push_back({"random" + std::to_string(i + 1), k});
    }
    std::vector<uint32_t> P(N), Pinv(N);
    printf("key_name,key_hex,valid_plaintexts,enc_calls_1,enc_calls_2,enc_calls_3,enc_calls_4plus,enc_max,dec_calls_1,dec_calls_2,dec_calls_3,dec_calls_4plus,dec_max,permutation_ok\n");
    for (auto& [name, k] : keys) {
        aesx::AES128 aes(k);
        std::vector<std::thread> th;
        for (unsigned id = 0; id < T; ++id)
            th.emplace_back([&, id] {
                v3::AccelZ<aesx::AES128> Z(aes, 2, 27, {});
                uint32_t d[27], y[27];
                for (uint32_t x = id; x < N; x += T) {
                    for (int i = 0; i < 27; ++i) d[i] = (x >> (26 - i)) & 1u;
                    Z.encrypt(d, y);
                    uint32_t o = 0; for (int i = 0; i < 27; ++i) o = (o << 1) | y[i];
                    P[x] = o;
                }
            });
        for (auto& t : th) t.join();
        std::vector<uint8_t> seen(N / 8, 0); bool perm = true;
        for (uint32_t x = 0; x < N; ++x) { uint32_t y = P[x]; if (seen[y >> 3] & (1u << (y & 7))) perm = false; seen[y >> 3] |= (uint8_t)(1u << (y & 7)); Pinv[y] = x; }
        std::map<uint32_t, uint64_t> e, dd; uint64_t valid = 0;
        for (uint32_t x = 0; x < N; ++x) {
            if (bad(x)) continue;
            ++valid;
            uint32_t c = 1, y = P[x]; while (bad(y)) { y = P[y]; ++c; } e[c]++;
            uint32_t c2 = 1, z = Pinv[x]; while (bad(z)) { z = Pinv[z]; ++c2; } dd[c2]++;
        }
        auto g = [](std::map<uint32_t, uint64_t>& m, uint32_t c) { return m.count(c) ? m[c] : 0ull; };
        auto g4 = [](std::map<uint32_t, uint64_t>& m) { uint64_t s = 0; for (auto& kv : m) if (kv.first >= 4) s += kv.second; return s; };
        std::string hex; for (auto b : k) { char buf[3]; snprintf(buf, 3, "%02x", b); hex += buf; }
        printf("%s,%s,%llu,%llu,%llu,%llu,%llu,%u,%llu,%llu,%llu,%llu,%u,%d\n", name.c_str(), hex.c_str(), (unsigned long long)valid,
               (unsigned long long)g(e, 1), (unsigned long long)g(e, 2), (unsigned long long)g(e, 3), (unsigned long long)g4(e), e.rbegin()->first,
               (unsigned long long)g(dd, 1), (unsigned long long)g(dd, 2), (unsigned long long)g(dd, 3), (unsigned long long)g4(dd), dd.rbegin()->first, (int)perm);
        fflush(stdout);
    }
    return 0;
}
