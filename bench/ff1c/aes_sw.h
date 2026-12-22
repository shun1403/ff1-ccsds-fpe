/* aes_sw.h — 바이트 단위 소프트웨어 AES-128 암호화 (FIPS-197).
 * 라운드 함수는 ff1proposed::aes128 (src/applications/model/ff1-engine-proposed.h) 과 같은 절차이고,
 * C++ 판처럼 헤더 안의 inline 함수라서 호출하는 쪽 번역 단위에서 펼쳐질 수 있다. */
#ifndef FF1C_AES_SW_H
#define FF1C_AES_SW_H
#include <stdint.h>
#include <string.h>

typedef struct {
    uint8_t rk[176];
} aes128_sw;

extern const uint8_t aes_sbox[256];
extern const uint8_t aes_rcon[11];

void aes128_sw_init(aes128_sw *a, const uint8_t key[16]);

static inline uint8_t aes_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
static inline void aes_sub_bytes(uint8_t *s) { for (int i = 0; i < 16; ++i) s[i] = aes_sbox[s[i]]; }
static inline void aes_shift_rows(uint8_t *s)
{
    uint8_t t[16];
    t[0] = s[0];   t[1] = s[5];   t[2] = s[10];  t[3] = s[15];
    t[4] = s[4];   t[5] = s[9];   t[6] = s[14];  t[7] = s[3];
    t[8] = s[8];   t[9] = s[13];  t[10] = s[2];  t[11] = s[7];
    t[12] = s[12]; t[13] = s[1];  t[14] = s[6];  t[15] = s[11];
    memcpy(s, t, 16);
}
static inline void aes_mix_columns(uint8_t *s)
{
    for (int c = 0; c < 4; ++c) {
        uint8_t *a = s + 4 * c;
        uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        a[0] = (uint8_t)(aes_xtime(a0) ^ (aes_xtime(a1) ^ a1) ^ a2 ^ a3);
        a[1] = (uint8_t)(a0 ^ aes_xtime(a1) ^ (aes_xtime(a2) ^ a2) ^ a3);
        a[2] = (uint8_t)(a0 ^ a1 ^ aes_xtime(a2) ^ (aes_xtime(a3) ^ a3));
        a[3] = (uint8_t)((aes_xtime(a0) ^ a0) ^ a1 ^ a2 ^ aes_xtime(a3));
    }
}
static inline void aes_add_round_key(uint8_t *s, const uint8_t *rk) { for (int i = 0; i < 16; ++i) s[i] ^= rk[i]; }

static inline void aes128_sw_enc(const aes128_sw *a, const uint8_t in[16], uint8_t out[16])
{
    memcpy(out, in, 16);
    aes_add_round_key(out, a->rk);
    for (int r = 1; r <= 9; ++r) {
        aes_sub_bytes(out); aes_shift_rows(out); aes_mix_columns(out); aes_add_round_key(out, a->rk + 16 * r);
    }
    aes_sub_bytes(out); aes_shift_rows(out); aes_add_round_key(out, a->rk + 160);
}

/* AES-256 (Nk = 8, Nr = 14, 240 B 라운드 키). 라운드 함수는 AES-128 과 같은 바이트 단위 구현이고,
 * 키 확장은 bench/review_v2/ff1_generic.h 의 aesx::AES256 과 같은 절차다. */
typedef struct {
    uint8_t rk[240];
} aes256_sw;

void aes256_sw_init(aes256_sw *a, const uint8_t key[32]);

static inline void aes256_sw_enc(const aes256_sw *a, const uint8_t in[16], uint8_t out[16])
{
    memcpy(out, in, 16);
    aes_add_round_key(out, a->rk);
    for (int r = 1; r <= 13; ++r) {
        aes_sub_bytes(out); aes_shift_rows(out); aes_mix_columns(out); aes_add_round_key(out, a->rk + 16 * r);
    }
    aes_sub_bytes(out); aes_shift_rows(out); aes_add_round_key(out, a->rk + 224);
}

#endif
