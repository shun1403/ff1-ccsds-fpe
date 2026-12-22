/* roundtrip.c — (2026-12-22) C 복호화(ff1c_dec.h)와 APID cycle-walking 의 왕복 검증, capitalone 대조용 암호문 표.
 *
 * 사용:
 *   roundtrip full27 <key hex 32> <tweak hex | -> [kmax=4]
 *       Dbit (radix 2, n = 27) 의 2^27 입력 전부:
 *         (1) 날 FF1: Decrypt(Encrypt(x)) = x  (2^27 개)
 *         (2) cycle-walking (상한 없이 걸어 순열을 본다): 허용 입력 2046·2^16 개마다 y = E_cw(x), 출력이 허용 집합에 있고
 *             서로 다르며(비트맵), D_cw(y) = x 인지; 호출 수 분포와 kmax 를 넘는 입력 수, 상한 kmax 로 돌렸을 때의 버림 수
 *   roundtrip sample <grid file> [K=100000]
 *       무작위 입력(splitmix64)으로 D·D32 는 격자의 모든 점, Dbit64 는 n = 20…64, Dbit 는 n = 20…32 에서
 *       트윅 길이 0 과 8 B (패킷별 트윅 값) 로 Decrypt(Encrypt(X)) = X; Dbit64 n = 41·57 은 cycle-walking 왕복도
 *   roundtrip table <key hex 32> <tweak hex | -> <out.bin>
 *       Dbit n = 27 의 2^27 암호문 표(uint32 LE, 인덱스 = 평문) — 외부 구현(capitalone/fpe) 대조용
 * 시간 측정은 하지 않는다(정확성 검증만). */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ff1c.h"
#include "ff1c_dec.h"

#define N27 (1u << 27)
static int NT = 20;

static int hex2bin(const char *h, uint8_t *o, size_t maxlen, size_t *len)
{
    if (!strcmp(h, "-")) { *len = 0; return 0; }
    size_t L = strlen(h);
    if (L % 2 || L / 2 > maxlen) return -1;
    for (size_t i = 0; i < L / 2; ++i) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1;
        o[i] = (uint8_t)v;
    }
    *len = L / 2;
    return 0;
}

/* ---------------- full27 ---------------- */
typedef struct {
    int id;
    const ff1_Dbit *s;
    const ff1c_cw *cw, *cwcap;
    const uint8_t *tw;
    uint64_t *bitmap;
    unsigned long raw_bad, cw_bad, out_excl, cap_drop, calls_hist[8], walk_err, dec_calls_mismatch;
    unsigned long admissible;
    uint64_t digest;
} job27;

static void *run27(void *p)
{
    job27 *j = (job27 *)p;
    for (uint32_t x = (uint32_t)j->id; x < N27; x += (uint32_t)NT) {
        const uint32_t e = ff1_Dbit_encrypt_sw(j->s, j->tw, x);
        if (ff1_Dbit_decrypt_sw(j->s, j->tw, e) != x) j->raw_bad++;
        if (ff1c_cw_is_excluded(j->cw, x >> 16)) continue;
        j->admissible++;
        uint32_t y, calls, x2, dcalls;
        if (ff1c_cw_encrypt_dbit_sw(j->s, j->cw, j->tw, x, &y, &calls) != FF1C_OK) { j->cw_bad++; continue; }
        j->calls_hist[calls < 7 ? calls : 7]++;
        if (ff1c_cw_is_excluded(j->cw, y >> 16)) j->out_excl++;
        __atomic_fetch_or(&j->bitmap[y >> 6], 1ull << (y & 63), __ATOMIC_RELAXED);
        if (ff1c_cw_decrypt_dbit_sw(j->s, j->cw, j->tw, y, &x2, &dcalls) != FF1C_OK || x2 != x) { j->walk_err++; continue; }
        if (dcalls != calls) j->dec_calls_mismatch++;
        uint32_t yc;
        if (ff1c_cw_encrypt_dbit_sw(j->s, j->cwcap, j->tw, x, &yc, NULL) == FF1C_E_CW_CAP) j->cap_drop++;
        j->digest += ff1c_splitmix64(((uint64_t)x << 32) | y);
    }
    return NULL;
}

static int do_full27(const char *keyhex, const char *twhex, uint32_t kmax)
{
    uint8_t key[16], tw[64];
    size_t kl, tl;
    if (hex2bin(keyhex, key, 16, &kl) || kl != 16 || hex2bin(twhex, tw, sizeof tw, &tl)) { fprintf(stderr, "bad key/tweak\n"); return 2; }
    static aes128_sw aes;
    aes128_sw_init(&aes, key);
    ff1_Dbit s;
    if (ff1_Dbit_init_sw(&s, &aes, 27, (uint32_t)tl)) { fprintf(stderr, "init fail\n"); return 2; }
    ff1c_cw cw, cwcap;
    ff1c_cw_init(&cw, (1u << 17) + 1u);   /* 순열 검사: 결정적 상한까지 걷는다 */
    ff1c_cw_init(&cwcap, kmax);           /* 송신 정책: kmax 에서 버림 */
    uint64_t *bitmap = calloc(N27 / 64, sizeof(uint64_t));
    job27 *J = calloc((size_t)NT, sizeof(job27));
    pthread_t *T = calloc((size_t)NT, sizeof(pthread_t));
    for (int i = 0; i < NT; ++i) {
        J[i].id = i; J[i].s = &s; J[i].cw = &cw; J[i].cwcap = &cwcap; J[i].tw = tw; J[i].bitmap = bitmap;
        pthread_create(&T[i], NULL, run27, &J[i]);
    }
    job27 tot = {0};
    for (int i = 0; i < NT; ++i) {
        pthread_join(T[i], NULL);
        tot.raw_bad += J[i].raw_bad; tot.cw_bad += J[i].cw_bad; tot.out_excl += J[i].out_excl; tot.cap_drop += J[i].cap_drop;
        tot.walk_err += J[i].walk_err; tot.dec_calls_mismatch += J[i].dec_calls_mismatch; tot.admissible += J[i].admissible;
        tot.digest += J[i].digest;
        for (int k = 0; k < 8; ++k) tot.calls_hist[k] += J[i].calls_hist[k];
    }
    unsigned long distinct = 0;
    for (uint32_t w = 0; w < N27 / 64; ++w) distinct += (unsigned long)__builtin_popcountll(bitmap[w]);
    unsigned long over = 0;
    for (uint32_t k = kmax + 1; k < 8; ++k) over += tot.calls_hist[k];
    printf("full27 key=%s tweak=%s (t=%zu) kmax=%u\n", keyhex, twhex, tl, kmax);
    printf("  raw FF1 Decrypt(Encrypt(x)) != x : %lu / %u\n", tot.raw_bad, N27);
    printf("  admissible inputs                : %lu (expected %u)\n", tot.admissible, 2046u << 16);
    printf("  cw encrypt errors                : %lu\n", tot.cw_bad);
    printf("  cw outputs with excluded APID    : %lu\n", tot.out_excl);
    printf("  cw distinct outputs              : %lu (duplicates %lu)\n", distinct, tot.admissible - tot.cw_bad - distinct);
    printf("  cw Decrypt(Encrypt(x)) != x      : %lu\n", tot.walk_err);
    printf("  decrypt walk length != encrypt   : %lu\n", tot.dec_calls_mismatch);
    printf("  calls histogram 1..6,7+          :");
    for (int k = 1; k < 8; ++k) printf(" %lu", tot.calls_hist[k]);
    printf("\n  inputs needing > kmax calls      : %lu ; dropped with cap kmax : %lu\n", over, tot.cap_drop);
    printf("  digest (sum splitmix(x<<32|y))   : %016llx\n", (unsigned long long)tot.digest);
    int ok = tot.raw_bad == 0 && tot.cw_bad == 0 && tot.out_excl == 0 && tot.walk_err == 0 && tot.dec_calls_mismatch == 0 &&
             distinct == tot.admissible && tot.admissible == (2046ul << 16) && over == tot.cap_drop;
    printf("  RESULT: %s\n", ok ? "PASS" : "FAIL");
    free(bitmap); free(J); free(T);
    return ok ? 0 : 1;
}

/* ---------------- table ---------------- */
typedef struct { int id; const ff1_Dbit *s; const uint8_t *tw; uint32_t *out; } jobT;
static void *runT(void *p)
{
    jobT *j = (jobT *)p;
    for (uint32_t x = (uint32_t)j->id; x < N27; x += (uint32_t)NT) j->out[x] = ff1_Dbit_encrypt_sw(j->s, j->tw, x);
    return NULL;
}
static int do_table(const char *keyhex, const char *twhex, const char *path)
{
    uint8_t key[16], tw[64];
    size_t kl, tl;
    if (hex2bin(keyhex, key, 16, &kl) || kl != 16 || hex2bin(twhex, tw, sizeof tw, &tl)) { fprintf(stderr, "bad key/tweak\n"); return 2; }
    static aes128_sw aes;
    aes128_sw_init(&aes, key);
    ff1_Dbit s;
    if (ff1_Dbit_init_sw(&s, &aes, 27, (uint32_t)tl)) { fprintf(stderr, "init fail\n"); return 2; }
    uint32_t *out = malloc((size_t)N27 * 4);
    jobT *J = calloc((size_t)NT, sizeof(jobT));
    pthread_t *T = calloc((size_t)NT, sizeof(pthread_t));
    for (int i = 0; i < NT; ++i) { J[i].id = i; J[i].s = &s; J[i].tw = tw; J[i].out = out; pthread_create(&T[i], NULL, runT, &J[i]); }
    for (int i = 0; i < NT; ++i) pthread_join(T[i], NULL);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return 2; }
    for (uint32_t x = 0; x < N27; ++x) {   /* little-endian 으로 쓴다 */
        uint8_t b[4] = {(uint8_t)out[x], (uint8_t)(out[x] >> 8), (uint8_t)(out[x] >> 16), (uint8_t)(out[x] >> 24)};
        fwrite(b, 1, 4, f);
    }
    fclose(f);
    printf("table key=%s tweak=%s (t=%zu) -> %s\n", keyhex, twhex, tl, path);
    free(out); free(J); free(T);
    return 0;
}

/* ---------------- sample ---------------- */
static const uint8_t KEY[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};

static int do_sample(const char *grid, uint32_t K)
{
    static aes128_sw aes;
    aes128_sw_init(&aes, KEY);
    unsigned long cases = 0, bad = 0, points_D = 0, points_D32 = 0;
    FILE *g = fopen(grid, "r");
    if (!g) { perror(grid); return 2; }
    char line[512];
    while (fgets(line, sizeof line, g)) {
        if (line[0] == '#' || !strchr(line, ':')) continue;
        uint32_t radix = (uint32_t)strtoul(line, NULL, 10);
        char *p = strchr(line, ':') + 1;
        for (;;) {
            char *e;
            unsigned long n = strtoul(p, &e, 10);
            if (e == p) break;
            p = e;
            for (uint32_t t = 0; t <= 8; t += 8) {
                ff1_D sD; ff1_D32 s32;
                int eD = ff1_D_init_sw(&sD, &aes, radix, (uint32_t)n, t), e32 = ff1_D32_init_sw(&s32, &aes, radix, (uint32_t)n, t);
                if (!eD && t == 0) points_D++;
                if (!e32 && t == 0) points_D32++;
                for (uint32_t k = 0; k < K; ++k) {
                    uint32_t X[FF1C_NMAX], Y[FF1C_NMAX], Z[FF1C_NMAX];
                    uint8_t tw[8];
                    for (uint32_t i = 0; i < n; ++i) X[i] = (uint32_t)(ff1c_splitmix64(((uint64_t)k << 8) + i + 0x9E37ull * radix + 0x51ull * n) % radix);
                    ff1c_tweak8(ff1c_splitmix64(k ^ 0xABCDull), tw);
                    if (!eD) {
                        ff1_D_encrypt_sw(&sD, tw, X, Y); ff1_D_decrypt_sw(&sD, tw, Y, Z);
                        cases++; if (memcmp(X, Z, n * 4)) bad++;
                    }
                    if (!e32) {
                        ff1_D32_encrypt_sw(&s32, tw, X, Y); ff1_D32_decrypt_sw(&s32, tw, Y, Z);
                        cases++; if (memcmp(X, Z, n * 4)) bad++;
                    }
                }
            }
        }
    }
    fclose(g);
    unsigned long bit_cases = 0, bit_bad = 0, cw_cases = 0, cw_bad = 0, cw_drop = 0;
    for (uint32_t n = 20; n <= 64; ++n)
        for (uint32_t t = 0; t <= 8; t += 8) {
            ff1_Dbit64 s64; ff1_Dbit sb;
            int e64 = ff1_Dbit64_init_sw(&s64, &aes, n, t), eb = (n <= 32) ? ff1_Dbit_init_sw(&sb, &aes, n, t) : -1;
            const uint64_t m = (n == 64) ? ~0ull : ((1ull << n) - 1);
            for (uint32_t k = 0; k < K; ++k) {
                uint8_t tw[8];
                ff1c_tweak8(ff1c_splitmix64(k ^ 0x5151ull), tw);
                const uint64_t x = ff1c_splitmix64(((uint64_t)k << 7) ^ n) & m;
                if (!e64) { bit_cases++; if (ff1_Dbit64_decrypt_sw(&s64, tw, ff1_Dbit64_encrypt_sw(&s64, tw, x)) != x) bit_bad++; }
                if (!eb) { bit_cases++; if (ff1_Dbit_decrypt_sw(&sb, tw, ff1_Dbit_encrypt_sw(&sb, tw, (uint32_t)x)) != (uint32_t)x) bit_bad++; }
            }
            if ((n == 41 || n == 57) && !e64) {
                ff1c_cw cw; ff1c_cw_init(&cw, 4);
                for (uint32_t k = 0; k < K; ++k) {
                    uint8_t tw[8];
                    ff1c_tweak8(k, tw);
                    uint64_t x = ff1c_splitmix64(((uint64_t)k << 7) ^ (n + 1000)) & m, y, x2;
                    if (ff1c_cw_is_excluded(&cw, (uint32_t)(x >> (n - 11)))) continue;
                    cw_cases++;
                    int r = ff1c_cw_encrypt_dbit64_sw(&s64, &cw, tw, x, &y, NULL);
                    if (r == FF1C_E_CW_CAP) { cw_drop++; continue; }
                    if (r || ff1c_cw_decrypt_dbit64_sw(&s64, &cw, tw, y, &x2, NULL) || x2 != x) cw_bad++;
                }
            }
        }
    printf("sample K=%u (random inputs, empty and 8-byte per-input tweaks, NIST sample key)\n", K);
    printf("  D/D32 grid points usable: D %lu, D32 %lu ; round trips %lu, mismatches %lu\n", points_D, points_D32, cases, bad);
    printf("  Dbit (n<=32) + Dbit64 (n=20..64) round trips %lu, mismatches %lu\n", bit_cases, bit_bad);
    printf("  Dbit64 n=41,57 cycle-walking round trips %lu, mismatches %lu, dropped at kmax=4 %lu\n", cw_cases, cw_bad, cw_drop);
    int ok = bad == 0 && bit_bad == 0 && cw_bad == 0;
    printf("  RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *nt = getenv("RT_THREADS");
    if (nt) NT = atoi(nt) > 0 ? atoi(nt) : NT;
    if (argc >= 4 && !strcmp(argv[1], "full27")) return do_full27(argv[2], argv[3], argc > 4 ? (uint32_t)atoi(argv[4]) : 4u);
    if (argc >= 5 && !strcmp(argv[1], "table")) return do_table(argv[2], argv[3], argv[4]);
    if (argc >= 3 && !strcmp(argv[1], "sample")) return do_sample(argv[2], argc > 3 ? (uint32_t)atoi(argv[3]) : 100000u);
    fprintf(stderr, "usage: roundtrip full27 <key> <tweak|-> [kmax] | table <key> <tweak|-> <out> | sample <grid> [K]\n");
    return 2;
}
