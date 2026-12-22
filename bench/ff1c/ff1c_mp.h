/* ff1c_mp.h — GMP(mpz, 미리 할당) 위의 FF1 구성 A·C·Y. 심사 R2-C2c 의 "성숙한 다배정도 라이브러리 + 미리 할당" 기준선.
 *   A  사전연산 없음, GMP (NIST 절차 그대로, 라운드당 AES 2회) — 호출마다 radix^u, radix^v, b, d, P 계산
 *   C  P-블록 사전연산, GMP (라운드당 AES 1회)
 *   Y  Yang et al. 2024: P-블록 사전연산(4.1) + 반쪽을 라운드 내내 정수로 유지(4.2) + 32비트 청크 NUM/STR(4.3)
 * 모든 mpz 는 작업 공간(ff1_mpws) 초기화 때 mpz_init2 로 잡고, 패킷 경로에서는 할당하지 않는다(ff1c_alloc_count 로 확인).
 * NUM(S) mod M 은 mpz_import + mpz_tdiv_r, STR 은 mpz_tdiv_q_ui 로 한다(GMP 를 쓰는 보통의 방식). */
#ifndef FF1C_MP_H
#define FF1C_MP_H
#include <gmp.h>

#include "ff1c.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    mpz_t Mu, Mv, a, bb, c, y, tmp;
    uint32_t bits;            /* 각 mpz 에 미리 잡은 비트 수 */
} ff1_mpws;

typedef struct {
    const void *aes;
    uint32_t radix, n, u, v, b, d, t, ql;
    uint8_t stateP[16];
    ff1_mpws *ws;             /* Mu, Mv 는 여기 둔다 */
} ff1_mpsess;

/* 작업 공간: radix, n 최대값에 맞춰 mpz_init2. 반환 FF1C_OK / 오류 */
int ff1_mpws_init(ff1_mpws *w, uint32_t radix, uint32_t nmax);
void ff1_mpws_clear(ff1_mpws *w);
#ifdef FF1C_ALLOC_ARENA
/* 보드 전용(2026-12-15 GRID): 해제 없는 할당 영역의 현재 위치와 되돌리기 */
size_t ff1c_arena_mark(void);
void ff1c_arena_release(size_t mark);
#endif

int ff1_A_encrypt_sw(ff1_mpws *w, uint32_t radix, const aes128_sw *aes, const uint8_t *tw, uint32_t t,
                     const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_C_init_sw(ff1_mpsess *s, ff1_mpws *w, const aes128_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_C_encrypt_sw(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Y_init_sw(ff1_mpsess *s, ff1_mpws *w, const aes128_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_Y_encrypt_sw(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);

/* 소프트웨어 AES-256 판(접미사 _sw256, ff1c_mp_sw256.c) */
int ff1_A_encrypt_sw256(ff1_mpws *w, uint32_t radix, const aes256_sw *aes, const uint8_t *tw, uint32_t t,
                        const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_C_init_sw256(ff1_mpsess *s, ff1_mpws *w, const aes256_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_C_encrypt_sw256(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Y_init_sw256(ff1_mpsess *s, ff1_mpws *w, const aes256_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_Y_encrypt_sw256(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);

#ifdef FF1C_YK
/* (2026-12-18) Yk = Y 에서 청크 크기 c 와 radix^k 를 세션 초기화 때 한 번 계산하는 판(원고 수치가 아님, 차이 측정용).
 * FF1C_YK 를 정의한 빌드에만 있다. 기본 빌드의 기계어는 바뀌지 않는다. */
typedef struct {
    ff1_mpsess s;
    uint32_t c;               /* radix^c ≤ 2^32 − 1 인 가장 큰 c */
    uint32_t pw[33];          /* pw[k] = radix^k, k ≤ c */
} ff1_yksess;
int ff1_Yk_init_sw(ff1_yksess *k, ff1_mpws *w, const aes128_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_Yk_encrypt_sw(const ff1_yksess *k, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
#endif

/* GMP 할당 함수 계수기(mp_set_memory_functions). ff1c_alloc_install() 뒤의 alloc/realloc 호출 수 */
void ff1c_alloc_install(void);
extern volatile uint32_t ff1c_alloc_count;
extern volatile uint32_t ff1c_alloc_bytes;   /* 지금까지 잡은 바이트(해제 무시, 최댓값 근사) */

#ifdef __cplusplus
}
#endif
#endif
