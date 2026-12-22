/* ff1c_mp_util.h — GMP 구성이 함께 쓰는 내부 도우미 (vs::num_big·str_big·big_bytes, ff1yang chunked NUM/STR 의 mpz 판) */
#ifndef FF1C_MP_UTIL_H
#define FF1C_MP_UTIL_H
#include "ff1c_mp.h"
#include "ff1c_util.h"

#define FF1C_MP_BMAX 48u   /* b 최대 (C++ 판 nb[48] 과 같음) */
#define FF1C_MP_DMAX 64u   /* d 최대 (C++ 판 S[64] 와 같음) */

static inline uint32_t ff1c_mp_bitlen(mpz_srcptr x) { return mpz_sgn(x) == 0 ? 0u : (uint32_t)mpz_sizeinbase(x, 2); }

/* acc = NUM_radix(X[0..len-1]) — 자릿수마다 곱하고 더한다 (num_big) */
static inline void ff1c_mp_num(mpz_ptr acc, const uint32_t *X, uint32_t len, uint32_t radix)
{
    mpz_set_ui(acc, 0);
    for (uint32_t i = 0; i < len; ++i) {
        mpz_mul_ui(acc, acc, radix);
        mpz_add_ui(acc, acc, X[i]);
    }
}
/* x → b 바이트 big-endian (앞을 0 으로 채움) */
static inline void ff1c_mp_bytes(mpz_srcptr x, uint32_t b, uint8_t *out)
{
    size_t cnt = mpz_sgn(x) == 0 ? 0 : (mpz_sizeinbase(x, 2) + 7) / 8;
    memset(out, 0, b);
    if (cnt) mpz_export(out + (b - cnt), NULL, 1, 1, 1, 0, x);
}
/* out = STR^m_radix(x), x 는 바뀐다 (str_big) */
static inline void ff1c_mp_str(mpz_ptr x, uint32_t radix, uint32_t m, uint32_t *out)
{
    for (uint32_t i = 0; i < m; ++i) out[m - 1 - i] = (uint32_t)mpz_tdiv_q_ui(x, x, radix);
}

/* Yang 4.3: radix^c ≤ 2^32 − 1 인 가장 큰 c 자릿수씩 묶어 변환 (ff1yang::chunk_c) */
static inline uint32_t ff1c_chunk_c(uint32_t radix)
{
    uint64_t cap = 1;
    uint32_t c = 0;
    while (cap * radix <= 0xFFFFFFFFull) { cap *= radix; ++c; }
    return c ? c : 1;
}
static inline void ff1c_mp_num_chunked(mpz_ptr acc, const uint32_t *X, uint32_t n, uint32_t radix)
{
    const uint32_t c = ff1c_chunk_c(radix);
    mpz_set_ui(acc, 0);
    uint32_t i = 0;
    while (i < n) {
        uint32_t take = (n - i) < c ? (n - i) : c, chunk = 0, mult = 1;
        for (uint32_t k = 0; k < take; ++k) { chunk = chunk * radix + X[i + k]; mult *= radix; }
        mpz_mul_ui(acc, acc, mult);
        mpz_add_ui(acc, acc, chunk);
        i += take;
    }
}
static inline void ff1c_mp_str_chunked(mpz_ptr x, uint32_t radix, uint32_t m, uint32_t *out)
{
    const uint32_t c = ff1c_chunk_c(radix);
    for (uint32_t k = 0; k < m; ++k) out[k] = 0;
    uint32_t pos = m;
    while (pos > 0) {
        uint32_t take = pos < c ? pos : c, mult = 1;
        for (uint32_t k = 0; k < take; ++k) mult *= radix;
        uint32_t rem = (uint32_t)mpz_tdiv_q_ui(x, x, mult);
        for (uint32_t k = 0; k < take; ++k) { out[pos - 1 - k] = rem % radix; rem /= radix; }
        pos -= take;
    }
}

#ifdef FF1C_YK
/* (2026-12-18, 전체 검토 2.2 #7) Yk 전용: 청크 크기 c 와 radix^k (k ≤ c) 를 세션 초기화 때 한 번 계산해 둔 판.
 * 위 두 함수는 c 를 호출마다(암호화당 4번) 다시 구하고 STR 에서 radix^take 를 자릿수만큼 곱해 만든다. 나머지 절차는 같다. */
static inline void ff1c_mp_num_chunked_k(mpz_ptr acc, const uint32_t *X, uint32_t n, uint32_t radix, uint32_t c, const uint32_t *pw)
{
    mpz_set_ui(acc, 0);
    uint32_t i = 0;
    while (i < n) {
        uint32_t take = (n - i) < c ? (n - i) : c, chunk = 0;
        for (uint32_t k = 0; k < take; ++k) chunk = chunk * radix + X[i + k];
        mpz_mul_ui(acc, acc, pw[take]);
        mpz_add_ui(acc, acc, chunk);
        i += take;
    }
}
static inline void ff1c_mp_str_chunked_k(mpz_ptr x, uint32_t radix, uint32_t m, uint32_t *out, uint32_t c, const uint32_t *pw)
{
    for (uint32_t k = 0; k < m; ++k) out[k] = 0;
    uint32_t pos = m;
    while (pos > 0) {
        uint32_t take = pos < c ? pos : c;
        uint32_t rem = (uint32_t)mpz_tdiv_q_ui(x, x, pw[take]);
        for (uint32_t k = 0; k < take; ++k) { out[pos - 1 - k] = rem % radix; rem /= radix; }
        pos -= take;
    }
}
#endif

#endif
