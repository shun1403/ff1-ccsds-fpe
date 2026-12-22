/* host_bench.c — x86·Pi 용 호출별 타이밍. 방식:
 *   입력은 미리 만들고(패킷마다 다름), 워밍업 10,000(측정 입력과 겹치지 않음), 호출마다 clock_gettime(CLOCK_MONOTONIC).
 *   키 확장·세션 초기화·GMP 작업 공간 준비는 루프 밖 1회. 통계는 모집단 SD, p99 = 정렬[n·0.99].
 * 사용: host_bench <mode> <tw> [N=100000] [rep=0] [radix=2] [n=27] [keybits=128]
 *   mode: A B C D D32 Dbit Y ctr gcm conv      tw: 0(빈 트윅) | 8(패킷별 8 B 트윅 = 패킷 번호 k)
 *   conv = 27비트 ↔ 27자릿수 변환만(Dbit 와 자릿수 구성의 입력 형식 차이를 따로 보이려는 값, radix 2 n=27 만)
 *   ctr/gcm 은 P = 128 B, seq = k (tw·radix·n 무시)
 *   radix·n (R2-C1c 스윕): radix 2·n=27 이면 입력은 예전과 같은 ff1c_block_bits(k).
 *     radix 2·n ≤ 32 이면 비트 묶음 x = splitmix64(k) 의 하위 n 비트(Dbit 와 자릿수 구성이 같은 입력),
 *     그 밖에는 자릿수마다 splitmix64(k·128 + i) mod radix.
 *   keybits: 128 | 256 (AES-256 판 _sw256)
 *   구성이 그 radix·n 을 지원하지 않으면(D: M > 2^56, D32: M > 2^24, Dbit: radix ≠ 2 또는 n ∉ [20, 32]) 종료 코드 3.
 *   (2026-12-06) mode Dbit64: radix 2, 20 ≤ n ≤ 64 (카운터 은닉 41·57비트). 입력은 다른 구성과 같은 자릿수 열을 비트로 묶은 값이다
 *     (n ≤ 32 에서는 Dbit 의 bits[k] 와 같다). tw 는 0 | 4 | 8 (4 = 패킷별 8 B 트윅의 앞 4 B, 에포크 트윅 길이). 기존 모드의 입력·코드 경로는 그대로다. */
#define _POSIX_C_SOURCE 199309L
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ff1c.h"
#include "ff1c_mp.h"

static const uint8_t KEY[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
/* AES-256 키 = NIST SP 800-38G FF1-AES256 예제 키 */
static const uint8_t KEY256[32] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
                                   0xEF, 0x43, 0x59, 0xD8, 0xD5, 0x80, 0xAA, 0x4F, 0x7F, 0x03, 0x6D, 0x6F, 0x04, 0xFC, 0x6A, 0x94};
#define WARM 10000u
#define PAY 128u

static int cmp_d(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <A|B|C|D|D32|Dbit|Dbit64|Y|ctr|gcm|conv> <0|4|8> [N] [rep] [radix] [n] [keybits]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    const uint32_t t = (uint32_t)atoi(argv[2]);
    const size_t N = argc > 3 ? (size_t)atoll(argv[3]) : 100000;
    const unsigned rep = argc > 4 ? (unsigned)atoi(argv[4]) : 0;
    const uint32_t radix = argc > 5 ? (uint32_t)atoi(argv[5]) : 2;
    const uint32_t n = argc > 6 ? (uint32_t)atoi(argv[6]) : 27;
    const unsigned kb = argc > 7 ? (unsigned)atoi(argv[7]) : 128;
    if (t != 0 && t != 4 && t != 8) { fprintf(stderr, "tw must be 0, 4 or 8\n"); return 2; }
    if (kb != 128 && kb != 256) { fprintf(stderr, "keybits must be 128 or 256\n"); return 2; }
    if (n < 2 || n > FF1C_NMAX) { fprintf(stderr, "n out of range\n"); return 2; }
    const size_t TOT = N + WARM;
    const int std27 = (radix == 2 && n == 27);
    const int bitsin = (radix == 2 && n <= 32);

    int m;
    if      (!strcmp(mode, "A"))    m = 0;
    else if (!strcmp(mode, "B"))    m = 1;
    else if (!strcmp(mode, "C"))    m = 2;
    else if (!strcmp(mode, "D"))    m = 3;
    else if (!strcmp(mode, "D32"))  m = 4;
    else if (!strcmp(mode, "Dbit")) m = 5;
    else if (!strcmp(mode, "Y"))    m = 6;
    else if (!strcmp(mode, "ctr"))  m = 7;
    else if (!strcmp(mode, "gcm"))  m = 8;
    else if (!strcmp(mode, "conv")) m = 9;
    else if (!strcmp(mode, "Dbit64")) m = 10;
#ifdef FF1C_YK
    else if (!strcmp(mode, "Yk"))   m = 11;   /* (2026-12-18) Y 의 청크 상수를 세션에서 계산한 판, AES-128 만 */
#endif
    else { fprintf(stderr, "unknown mode %s\n", mode); return 2; }
    if (m == 9 && !std27) { fprintf(stderr, "conv is radix 2 n=27 only\n"); return 3; }

    ff1c_alloc_install();
    /* 키 일정·세션·출력 버퍼는 정적 저장소에 둔다(2026-11-20). main 의 스택 프레임에 두었던 첫 판은 같은 라이브러리 기계어로
     * x86 에서 호출마다 약 0.3 µs(D +10 %, ctr +17 %) 더 느렸다 — 배치(스택 위 키 일정과 출력 버퍼의 주소 관계) 탓의 측정 틀 효과.
     * 정적으로 옮기면 11-10 캠페인(build/x86-O2) 값과 같아진다. 그 판의 결과는 무효로 하고 쓰지 않았다. */
    static aes128_sw aes; aes128_sw_init(&aes, KEY);
    static aes256_sw aes2; aes256_sw_init(&aes2, KEY256);
    static ff1_D D; static ff1_D32 D32; static ff1_Dbit Db; static ff1_mpws w; static ff1_mpsess C, Y;
    static ff1_Dbit64 Db64;
#ifdef FF1C_YK
    static ff1_yksess Yk;
    if (m == 11 && kb != 128) { fprintf(stderr, "Yk is AES-128 only\n"); return 2; }
#endif
    int e = 0;
    if (ff1_mpws_init(&w, radix, n)) { fprintf(stderr, "mpws init failed\n"); return 1; }
    /* 구성마다 필요한 세션만 만든다(지원하지 않는 radix·n 이면 종료 코드 3) */
    switch (m) {
    case 2: e = kb == 128 ? ff1_C_init_sw(&C, &w, &aes, radix, n, t) : ff1_C_init_sw256(&C, &w, &aes2, radix, n, t); break;
    case 3: e = kb == 128 ? ff1_D_init_sw(&D, &aes, radix, n, t) : ff1_D_init_sw256(&D, &aes2, radix, n, t); break;
    case 4: e = kb == 128 ? ff1_D32_init_sw(&D32, &aes, radix, n, t) : ff1_D32_init_sw256(&D32, &aes2, radix, n, t); break;
    case 5:
        if (radix != 2) e = FF1C_E_RADIX;
        else e = kb == 128 ? ff1_Dbit_init_sw(&Db, &aes, n, t) : ff1_Dbit_init_sw256(&Db, &aes2, n, t);
        break;
    case 6: e = kb == 128 ? ff1_Y_init_sw(&Y, &w, &aes, radix, n, t) : ff1_Y_init_sw256(&Y, &w, &aes2, radix, n, t); break;
    case 10:
        if (radix != 2) e = FF1C_E_RADIX;
        else e = kb == 128 ? ff1_Dbit64_init_sw(&Db64, &aes, n, t) : ff1_Dbit64_init_sw256(&Db64, &aes2, n, t);
        break;
#ifdef FF1C_YK
    case 11: e = ff1_Yk_init_sw(&Yk, &w, &aes, radix, n, t); break;
#endif
    default: break;
    }
    if (m == 0 || m == 1) {   /* A·B 는 세션이 없으므로 한 번 불러 radix·n 지원 여부를 본다(입력 0…0) */
        uint32_t X0[FF1C_NMAX] = {0}, Y0[FF1C_NMAX];
        if (m == 0) e = kb == 128 ? ff1_A_encrypt_sw(&w, radix, &aes, NULL, 0, X0, n, Y0) : ff1_A_encrypt_sw256(&w, radix, &aes2, NULL, 0, X0, n, Y0);
        else        e = kb == 128 ? ff1_B_encrypt_sw(radix, &aes, NULL, 0, X0, n, Y0) : ff1_B_encrypt_sw256(radix, &aes2, NULL, 0, X0, n, Y0);
    }
    if (e) { fprintf(stderr, "MODE=%s radix=%u n=%u keybits=%u not supported (err %d)\n", mode, radix, n, kb, e); return 3; }

    uint32_t *bits = malloc(TOT * sizeof *bits);
    uint32_t *dig = malloc(TOT * n * sizeof *dig);
    uint8_t (*tw)[8] = malloc(TOT * sizeof *tw);
    uint8_t (*pl)[PAY] = malloc(TOT * sizeof *pl);
    double *us = malloc(N * sizeof *us);
    if (!bits || !dig || !tw || !pl || !us) return 1;
    for (size_t k = 0; k < TOT; ++k) {
        uint32_t *X = dig + k * n;
        if (std27) {
            bits[k] = ff1c_block_bits(k);
            ff1c_bits_to_digits(bits[k], 27, X);
        } else if (bitsin) {
            bits[k] = (uint32_t)(ff1c_splitmix64(k) & (n == 32 ? 0xFFFFFFFFull : ((1ull << n) - 1)));
            ff1c_bits_to_digits(bits[k], n, X);
        } else {
            bits[k] = 0;
            for (uint32_t i = 0; i < n; ++i) X[i] = (uint32_t)(ff1c_splitmix64((uint64_t)k * 128u + i) % radix);
        }
        ff1c_tweak8(k, tw[k]);
        ff1c_payload(k, PAY, pl[k]);
    }
    uint64_t *bits64 = NULL;   /* Dbit64 만: 같은 자릿수 열(0/1)을 비트로 묶은 입력 */
    if (m == 10) {
        bits64 = malloc(TOT * sizeof *bits64);
        if (!bits64) return 1;
        for (size_t k = 0; k < TOT; ++k) { uint64_t x = 0; const uint32_t *X = dig + k * n; for (uint32_t i = 0; i < n; ++i) x = (x << 1) | X[i]; bits64[k] = x; }
    }

    volatile uint32_t sink = 0;
    static uint32_t Yd[FF1C_NMAX];
    static uint8_t O[PAY + 16];
    uint32_t yb = 0;
    uint64_t y64 = 0;
    const uint32_t last = n - 1;

#define ONE(k) do { const uint8_t *T_ = t ? tw[k] : NULL; const uint32_t *X_ = dig + (size_t)(k) * n; switch (m) { \
    case 0: ff1_A_encrypt_sw(&w, radix, &aes, T_, t, X_, n, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 1: ff1_B_encrypt_sw(radix, &aes, T_, t, X_, n, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 2: ff1_C_encrypt_sw(&C, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 3: ff1_D_encrypt_sw(&D, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 4: ff1_D32_encrypt_sw(&D32, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 5: yb = ff1_Dbit_encrypt_sw(&Db, T_, bits[k]); sink ^= yb; break; \
    case 6: ff1_Y_encrypt_sw(&Y, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 7: aes_ctr_sw(&aes, pl[k], PAY, (uint32_t)(k), O); sink ^= O[0] ^ O[PAY - 1]; break; \
    case 8: aes_gcm_enc_sw(&aes, pl[k], PAY, (uint32_t)(k), O); sink ^= O[0] ^ O[PAY + 15]; break; \
    case 9: ff1c_bits_to_digits(bits[k], 27, Yd); yb = ff1c_digits_to_bits(Yd, 27); sink ^= yb; break; \
    case 10: y64 = ff1_Dbit64_encrypt_sw(&Db64, T_, bits64[k]); sink ^= (uint32_t)y64 ^ (uint32_t)(y64 >> 32); break; \
    YK_CASE } } while (0)
#ifdef FF1C_YK
#define YK_CASE case 11: ff1_Yk_encrypt_sw(&Yk, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break;
#else
#define YK_CASE
#endif

#define ONE256(k) do { const uint8_t *T_ = t ? tw[k] : NULL; const uint32_t *X_ = dig + (size_t)(k) * n; switch (m) { \
    case 0: ff1_A_encrypt_sw256(&w, radix, &aes2, T_, t, X_, n, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 1: ff1_B_encrypt_sw256(radix, &aes2, T_, t, X_, n, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 2: ff1_C_encrypt_sw256(&C, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 3: ff1_D_encrypt_sw256(&D, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 4: ff1_D32_encrypt_sw256(&D32, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 5: yb = ff1_Dbit_encrypt_sw256(&Db, T_, bits[k]); sink ^= yb; break; \
    case 6: ff1_Y_encrypt_sw256(&Y, T_, X_, Yd); sink ^= Yd[0] ^ Yd[last]; break; \
    case 7: aes_ctr_sw256(&aes2, pl[k], PAY, (uint32_t)(k), O); sink ^= O[0] ^ O[PAY - 1]; break; \
    case 8: aes_gcm_enc_sw256(&aes2, pl[k], PAY, (uint32_t)(k), O); sink ^= O[0] ^ O[PAY + 15]; break; \
    case 9: ff1c_bits_to_digits(bits[k], 27, Yd); yb = ff1c_digits_to_bits(Yd, 27); sink ^= yb; break; \
    case 10: y64 = ff1_Dbit64_encrypt_sw256(&Db64, T_, bits64[k]); sink ^= (uint32_t)y64 ^ (uint32_t)(y64 >> 32); break; } } while (0)

    uint32_t a0;
    if (kb == 128) {
        for (size_t j = 0; j < WARM; ++j) ONE(N + j);
        a0 = ff1c_alloc_count;
        for (size_t k = 0; k < N; ++k) {
            double t0 = now_us();
            ONE(k);
            double t1 = now_us();
            us[k] = t1 - t0;
        }
    } else {
        for (size_t j = 0; j < WARM; ++j) ONE256(N + j);
        a0 = ff1c_alloc_count;
        for (size_t k = 0; k < N; ++k) {
            double t0 = now_us();
            ONE256(k);
            double t1 = now_us();
            us[k] = t1 - t0;
        }
    }
    const uint32_t allocs = ff1c_alloc_count - a0;

    double sum = 0, acc = 0;
    for (size_t k = 0; k < N; ++k) sum += us[k];
    const double mean = sum / (double)N;
    for (size_t k = 0; k < N; ++k) { double d = us[k] - mean; acc += d * d; }
    qsort(us, N, sizeof *us, cmp_d);
    printf("MODE=%s TW=%u N=%zu rep=%u sink=%u allocs=%u mean=%.6f median=%.6f sd=%.6f p99=%.6f p999=%.6f min=%.6f max=%.6f"
           " radix=%u n=%u keybits=%u\n",
           mode, t, N, rep, (unsigned)sink, allocs, mean, us[N / 2], sqrt(acc / (double)N), us[(size_t)((double)N * 0.99)],
           us[(size_t)((double)N * 0.999)], us[0], us[N - 1], radix, n, kb);
    return 0;
}
