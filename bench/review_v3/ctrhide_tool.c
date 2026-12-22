/* ctrhide_tool.c — 카운터까지 숨기는 설계(식별자 27 + SeqCount 14 [+ MTC 16] = 41·57비트) 가능성 검사용 도구 (2026-12-05).
 *
 *   ctrhide_tool check <n> <count> <tw 0|8>   radix 2, n 비트 무작위 입력 count 개: GMP 기반 A(NIST FF1) 대 D(uint64),
 *                                            n ≤ 48 이면 D32 도. 불일치 수를 출력. 시간은 재지 않는다.
 *   ctrhide_tool enc <n>                     표준입력 한 줄 "<x 16진> [트윅 16진]" → 표준출력 "<y 16진>" (D 경로, 같은 비트 배치)
 *   ctrhide_tool sample <n> <count>          독립 Python 구현 대조용: "<x> <y>" 16진 count 줄 (빈 트윅, D 경로)
 *
 * 키는 bench/review_v3/ff1_tool.cc 와 같은 시뮬레이터 기본 키 000102…0f (enc, sample), check 는 그 키와 NIST 예제 키 둘 다.
 * bench/ff1c 소스의 사본(build/ctrhide-x86/src)으로 빌드한다. 이 도구는 AEAD 를 쓰지 않으므로 aead.inc 는 빈 파일로 둔다. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ff1c.h"
#include "ff1c_mp.h"

static const uint8_t KEY_SIM[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
static const uint8_t KEY_NIST[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};

static void to_digits(uint64_t x, uint32_t n, uint32_t *X)
{
    for (uint32_t i = 0; i < n; ++i) X[i] = (uint32_t)((x >> (n - 1 - i)) & 1u);   /* X[0] = 최상위 비트 */
}
static uint64_t from_digits(const uint32_t *X, uint32_t n)
{
    uint64_t x = 0;
    for (uint32_t i = 0; i < n; ++i) x = (x << 1) | X[i];
    return x;
}
static int hexbytes(const char *h, uint8_t *o, uint32_t cap)
{
    size_t L = strlen(h);
    if (L % 2 || L / 2 > cap) return -1;
    for (size_t i = 0; i < L / 2; ++i) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1;
        o[i] = (uint8_t)v;
    }
    return (int)(L / 2);
}

static int check(uint32_t n, uint64_t count, uint32_t t)
{
    int bad_total = 0;
    const uint8_t *keys[2] = {KEY_SIM, KEY_NIST};
    for (int kk = 0; kk < 2; ++kk) {
        aes128_sw aes;
        aes128_sw_init(&aes, keys[kk]);
        ff1_mpws w;
        if (ff1_mpws_init(&w, 2, n) != FF1C_OK) { fprintf(stderr, "mpws_init 실패\n"); return 2; }
        ff1_D sD;
        int eD = ff1_D_init_sw(&sD, &aes, 2, n, t);
        ff1_D32 s32;
        int e32 = ff1_D32_init_sw(&s32, &aes, 2, n, t);
        if (eD != FF1C_OK) { fprintf(stderr, "D init 오류 %d (n=%u)\n", eD, n); return 2; }
        uint64_t badD = 0, bad32 = 0, n32 = 0;
        uint32_t X[FF1C_NMAX], YA[FF1C_NMAX], YD[FF1C_NMAX], Y32[FF1C_NMAX];
        const uint64_t mask = (n == 64) ? ~0ull : ((1ull << n) - 1);
        for (uint64_t k = 0; k < count; ++k) {
            uint64_t x = ff1c_splitmix64(k * 2 + (uint64_t)kk + 0x5EED) & mask;
            uint8_t tw[8];
            ff1c_tweak8(k, tw);
            to_digits(x, n, X);
            int eA = ff1_A_encrypt_sw(&w, 2, &aes, tw, t, X, n, YA);
            if (eA != FF1C_OK) { fprintf(stderr, "A 오류 %d\n", eA); return 2; }
            ff1_D_encrypt_sw(&sD, tw, X, YD);
            if (memcmp(YA, YD, n * sizeof(uint32_t))) badD++;
            if (e32 == FF1C_OK) {
                ff1_D32_encrypt_sw(&s32, tw, X, Y32);
                n32++;
                if (memcmp(YA, Y32, n * sizeof(uint32_t))) bad32++;
            }
        }
        printf("check key=%s n=%u tw=%u count=%llu  D_mismatch=%llu  D32=%s mismatch=%llu (D32 init %d)\n",
               kk ? "nist_sample" : "sim_default", n, t, (unsigned long long)count, (unsigned long long)badD,
               e32 == FF1C_OK ? "run" : "skip", (unsigned long long)bad32, e32);
        bad_total += (badD != 0) || (bad32 != 0);
        ff1_mpws_clear(&w);
    }
    return bad_total ? 1 : 0;
}

static int enc(uint32_t n)
{
    aes128_sw aes;
    aes128_sw_init(&aes, KEY_SIM);
    ff1_D s0;
    if (ff1_D_init_sw(&s0, &aes, 2, n, 0) != FF1C_OK) { fprintf(stderr, "D init 실패 n=%u\n", n); return 2; }
    char line[256], xs[64], ts[128];
    uint32_t X[FF1C_NMAX], Y[FF1C_NMAX];
    while (fgets(line, sizeof line, stdin)) {
        ts[0] = 0;
        int got = sscanf(line, "%63s %127s", xs, ts);
        if (got < 1) continue;
        uint64_t x = strtoull(xs, NULL, 16);
        to_digits(x, n, X);
        if (got == 2 && ts[0]) {
            uint8_t tw[64];
            int t = hexbytes(ts, tw, sizeof tw);
            if (t < 0) { fprintf(stderr, "트윅 형식 오류\n"); return 2; }
            ff1_D s;
            if (ff1_D_init_sw(&s, &aes, 2, n, (uint32_t)t) != FF1C_OK) return 2;
            ff1_D_encrypt_sw(&s, tw, X, Y);
        } else {
            ff1_D_encrypt_sw(&s0, NULL, X, Y);
        }
        printf("%llx\n", (unsigned long long)from_digits(Y, n));
    }
    return 0;
}

static int sample(uint32_t n, uint64_t count)
{
    aes128_sw aes;
    aes128_sw_init(&aes, KEY_SIM);
    ff1_D s0;
    if (ff1_D_init_sw(&s0, &aes, 2, n, 0) != FF1C_OK) return 2;
    uint32_t X[FF1C_NMAX], Y[FF1C_NMAX];
    const uint64_t mask = (1ull << n) - 1;
    for (uint64_t k = 0; k < count; ++k) {
        uint64_t x = ff1c_splitmix64(k + 0xABCD) & mask;
        to_digits(x, n, X);
        ff1_D_encrypt_sw(&s0, NULL, X, Y);
        printf("%llx %llx\n", (unsigned long long)x, (unsigned long long)from_digits(Y, n));
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 5 && !strcmp(argv[1], "check"))
        return check((uint32_t)atoi(argv[2]), strtoull(argv[3], NULL, 10), (uint32_t)atoi(argv[4]));
    if (argc >= 3 && !strcmp(argv[1], "enc")) return enc((uint32_t)atoi(argv[2]));
    if (argc >= 4 && !strcmp(argv[1], "sample")) return sample((uint32_t)atoi(argv[2]), strtoull(argv[3], NULL, 10));
    fprintf(stderr, "usage: %s check <n> <count> <0|8> | enc <n> | sample <n> <count>\n", argv[0]);
    return 2;
}
