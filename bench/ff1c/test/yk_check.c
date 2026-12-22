/* yk_check.c — (2026-12-18) Yk(청크 상수를 세션에서 계산한 Y)의 출력이 Y 와 같은지 본다. FF1C_YK 로 빌드.
 * 사용: yk_check <grid 파일> [K=20000]   격자 모든 점 + 기수 2 n = 41·57 에서, 트윅 0·8 B, 입력 k < K
 *   (입력은 host_bench 와 같다: 기수 2 n=27 → block_bits, 기수 2 n ≤ 32 → splitmix64(k) 하위 n 비트, 그 밖 → splitmix64(128k+i) mod radix).
 *   패킷 경로의 GMP 할당 수도 센다(0 이어야 함). Y 자체는 xcheck 가 NIST 참조와 대조한다. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ff1c.h"
#include "ff1c_mp.h"

static const uint8_t KEY[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
static void input(uint64_t k, uint32_t radix, uint32_t n, uint32_t *X)
{
    if (radix == 2 && n == 27) ff1c_bits_to_digits(ff1c_block_bits(k), 27, X);
    else if (radix == 2 && n <= 32) ff1c_bits_to_digits((uint32_t)(ff1c_splitmix64(k) & (n == 32 ? 0xFFFFFFFFull : ((1ull << n) - 1))), n, X);
    else for (uint32_t i = 0; i < n; ++i) X[i] = (uint32_t)(ff1c_splitmix64(k * 128u + i) % radix);
}
static int point(uint32_t radix, uint32_t n, uint32_t K, unsigned long *cases)
{
    static aes128_sw aes; aes128_sw_init(&aes, KEY);
    int bad = 0;
    for (uint32_t t = 0; t <= 8; t += 8) {
        static ff1_mpws w1, w2; static ff1_mpsess Y; static ff1_yksess Yk;
        if (ff1_mpws_init(&w1, radix, n) || ff1_mpws_init(&w2, radix, n)) { printf("ws init fail r%u n%u\n", radix, n); return 1; }
        int e1 = ff1_Y_init_sw(&Y, &w1, &aes, radix, n, t), e2 = ff1_Yk_init_sw(&Yk, &w2, &aes, radix, n, t);
        if (e1 || e2) { printf("init r%u n%u t%u: Y %d Yk %d\n", radix, n, t, e1, e2); bad += (e1 != e2); goto next; }
        uint32_t a0 = ff1c_alloc_count;
        for (uint32_t k = 0; k < K; ++k) {
            uint32_t X[FF1C_NMAX], A[FF1C_NMAX], B[FF1C_NMAX]; uint8_t tw[8];
            input(k, radix, n, X); ff1c_tweak8(k, tw);
            ff1_Y_encrypt_sw(&Y, t ? tw : NULL, X, A);
            ff1_Yk_encrypt_sw(&Yk, t ? tw : NULL, X, B);
            if (memcmp(A, B, n * 4)) { if (bad < 5) printf("MISMATCH r%u n%u t%u k%u\n", radix, n, t, k); ++bad; }
            ++*cases;
        }
        if (ff1c_alloc_count != a0) { printf("ALLOC r%u n%u t%u: %u\n", radix, n, t, ff1c_alloc_count - a0); ++bad; }
    next:
        ff1_mpws_clear(&w1); ff1_mpws_clear(&w2);
    }
    return bad;
}
int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <grid> [K]\n", argv[0]); return 2; }
    const uint32_t K = argc > 2 ? (uint32_t)atoi(argv[2]) : 20000;
    ff1c_alloc_install();
    FILE *f = fopen(argv[1], "r"); if (!f) return 2;
    char line[512]; int bad = 0, pts = 0; unsigned long cases = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || !strchr(line, ':')) continue;
        uint32_t radix = (uint32_t)atoi(line); char *p = strchr(line, ':') + 1, *tok;
        while ((tok = strtok(p, " \t\n"))) { p = NULL; bad += point(radix, (uint32_t)atoi(tok), K, &cases); ++pts; }
    }
    fclose(f);
    bad += point(2, 41, K, &cases); bad += point(2, 57, K, &cases); pts += 2;
    printf("yk_check points=%d cases=%lu bad=%d %s\n", pts, cases, bad, bad ? "FAIL" : "PASS");
    return bad != 0;
}
