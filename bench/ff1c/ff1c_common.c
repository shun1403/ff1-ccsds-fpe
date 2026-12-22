/* ff1c_common.c — AES 백엔드와 무관한 도우미: GHASH, 입력·트윅·페이로드 생성 */
#include "ff1c.h"

#include <string.h>

/* GF(2^128) 곱셈, NIST SP 800-38D Algorithm 1 (src/applications/model/ff1-engine-aesgcm.h 의 gf128_mul 과 같다) */
void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16])
{
    uint8_t V[16];
    memset(Z, 0, 16);
    memcpy(V, Y, 16);
    for (int i = 0; i < 128; i++) {
        if (X[i / 8] & (0x80u >> (i % 8)))
            for (int j = 0; j < 16; j++) Z[j] ^= V[j];
        int lsb = V[15] & 0x01u;
        for (int j = 15; j > 0; j--) V[j] = (uint8_t)((V[j] >> 1) | (V[j - 1] << 7));
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xE1u;
    }
}

void ghash_update(const uint8_t H[16], const uint8_t *data, size_t len, uint8_t Yacc[16])
{
    for (size_t i = 0; i < len; i += 16) {
        uint8_t Xi[16] = {0};
        size_t blen = (len - i >= 16) ? 16u : (len - i);
        memcpy(Xi, data + i, blen);
        for (int j = 0; j < 16; j++) Yacc[j] ^= Xi[j];
        uint8_t tmp[16];
        gf128_mul(Yacc, H, tmp);
        memcpy(Yacc, tmp, 16);
    }
}

static const uint32_t APID_TABLE[20] = {100, 200, 300, 400, 500, 600, 700, 800, 900, 1000,
                                        1100, 1200, 1300, 1400, 1500, 1600, 1700, 1800, 1900, 2000};

uint32_t ff1c_block_bits(uint64_t k)
{
    uint32_t apid = APID_TABLE[k % 20], st = (uint32_t)((k / 10) % 23 + 1), sst = (uint32_t)(k % 255 + 1);
    return (apid << 16) | (st << 8) | sst;
}
void ff1c_bits_to_digits(uint32_t x, uint32_t n, uint32_t *X)
{
    for (uint32_t i = 0; i < n; ++i) X[i] = (x >> (n - 1 - i)) & 1u;
}
uint32_t ff1c_digits_to_bits(const uint32_t *X, uint32_t n)
{
    uint32_t x = 0;
    for (uint32_t i = 0; i < n; ++i) x = (x << 1) | (X[i] & 1u);
    return x;
}
void ff1c_tweak8(uint64_t k, uint8_t tw[8])
{
    for (int i = 7; i >= 0; --i) { tw[i] = (uint8_t)(k & 0xFF); k >>= 8; }
}
void ff1c_payload(uint64_t k, size_t P, uint8_t *p)
{
    for (size_t i = 0; i < P; ++i) p[i] = (uint8_t)((k * 131 + i * 7) & 0xFF);
}
uint64_t ff1c_splitmix64(uint64_t z)
{
    z += 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
