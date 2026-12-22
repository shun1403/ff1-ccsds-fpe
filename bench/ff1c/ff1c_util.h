/* ff1c_util.h — FF1 구성들이 함께 쓰는 내부 도우미 (bench/review_v1/review_ff1.h 의 rv:: 와 같은 계산) */
#ifndef FF1C_UTIL_H
#define FF1C_UTIL_H
#include <stdint.h>
#include <string.h>

#include "ff1c.h"

/* radix^e ≤ lim 이면 1 (out = radix^e) */
static inline int ff1c_pow_below_u64(uint32_t radix, uint32_t e, uint64_t lim, uint64_t *out)
{
    uint64_t p = 1;
    for (uint32_t i = 0; i < e; ++i) {
        if (p > lim / radix) return 0;
        p *= radix;
    }
    *out = p;
    return 1;
}
static inline uint32_t ff1c_bitlen_u64(uint64_t x) { uint32_t n = 0; while (x) { ++n; x >>= 1; } return n; }
static inline void ff1c_put_be64(uint8_t *o, uint64_t v, uint32_t nbytes)
{
    for (int k = (int)nbytes - 1; k >= 0; --k) { o[k] = (uint8_t)(v & 0xFF); v >>= 8; }
}
static inline void ff1c_put_be32(uint8_t *o, uint32_t v, uint32_t nbytes)
{
    for (int k = (int)nbytes - 1; k >= 0; --k) { o[k] = (uint8_t)(v & 0xFF); v >>= 8; }
}
static inline void ff1c_u32be(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)(v >> 24); o[1] = (uint8_t)(v >> 16); o[2] = (uint8_t)(v >> 8); o[3] = (uint8_t)v;
}
static inline void ff1c_make_P(uint8_t P[16], uint32_t radix, uint32_t u, uint32_t n, uint32_t t)
{
    P[0] = 0x01; P[1] = 0x02; P[2] = 0x01;
    P[3] = (uint8_t)((radix >> 16) & 0xff); P[4] = (uint8_t)((radix >> 8) & 0xff); P[5] = (uint8_t)(radix & 0xff);
    P[6] = 0x0A; P[7] = (uint8_t)(u & 0xff);
    ff1c_u32be(&P[8], n);
    ff1c_u32be(&P[12], t);
}
static inline uint32_t ff1c_q_len(uint32_t t, uint32_t b)
{
    uint32_t pad = (16 - ((t + b + 1) % 16)) % 16;
    return t + pad + 1 + b;
}
/* n ≥ 2, radix ∈ [2, 2^16], radix^n ≥ 10^6 */
static inline int ff1c_check_domain(uint32_t radix, uint32_t n)
{
    if (radix < 2 || radix > 65536u) return FF1C_E_RADIX;
    if (n < 2) return FF1C_E_N;
    uint64_t p = 1;
    uint32_t k = 0;
    while (k < n && p < 1000000ull) { p *= radix; ++k; }
    if (p < 1000000ull) return FF1C_E_DOMAIN;
    return FF1C_OK;
}

#endif
