/* ff1c.h — 이식용 C99 FF1 (NIST SP 800-38G) 구성들. x86·AArch64(Pi 3B)·Cortex-M7(SAMV71) 공통.
 *
 * 힙·예외·__int128 을 쓰지 않는다(GMP 구성 A·C·Y 는 ff1c_mp.h). 오류는 반환값(FF1C_E_*)으로 알린다.
 * 각 구성은 bench/final/final_bench.cc 의 같은 이름 구성과 같은 절차다:
 *   B    사전연산 없음, uint64          (= vs::B)    — 호출마다 radix^u, radix^v, b, d, P 계산, 라운드당 AES 2회
 *   D    P-블록 사전연산, uint64        (= v3::AccelZ, 논문 Accelerated FF1) — 라운드당 AES 1회
 *   D32  D 와 같은 절차를 uint32 산술로  (조건 M = radix^ceil(n/2) ≤ 2^24)
 *   Dbit radix 2 비트 묶음              (20 ≤ n ≤ 32; NUM = 비트 묶음, y = S 의 하위 m 비트, 나눗셈 없음)
 * 트윅은 호출마다 넘긴다(길이 t 는 세션에 고정 — P 블록이 t 에만 의존하므로 패킷별 트윅에서도 state_P 를 재사용).
 *
 * AES 백엔드마다 함수가 따로 있다: 접미사 _sw(소프트웨어, aes_sw.h), _hw(SAMV71 AES 주변장치, 보드에서만).
 * 세션 구조체의 aes 는 해당 백엔드의 문맥(aes128_sw* 등)을 가리킨다. */
#ifndef FF1C_H
#define FF1C_H
#include <stddef.h>
#include <stdint.h>

#include "aes_sw.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FF1C_NMAX 128u          /* 자릿수 최대 (digit 배열 구성) */
#define FF1C_QMAX 64u           /* Q 버퍼 크기: q_len(t, b) ≤ 64 */
#define FF1C_U64_LIMIT (1ull << 56)   /* D: M ≤ 2^56 → 256·acc + 255 < 2^64, A + y < 2^57 (논문 식 (9)) */
#define FF1C_U32_LIMIT (1ul << 24)    /* D32: M ≤ 2^24 → 256·acc + 255 < 2^32, A + y < 2^25 */

enum {
    FF1C_OK = 0,
    FF1C_E_N = -1,        /* n < 2, n > NMAX, Dbit 범위 밖 */
    FF1C_E_DOMAIN = -2,   /* radix^n < 10^6 */
    FF1C_E_FAST = -3,     /* 고정폭 산술 조건(M ≤ 2^56 / 2^24) 밖 */
    FF1C_E_TWEAK = -4,    /* Q 가 FF1C_QMAX 를 넘음 */
    FF1C_E_RADIX = -5     /* radix < 2 또는 > 2^16 */
};

typedef struct {
    const void *aes;
    uint32_t radix, n, u, v, b, d, t, ql;
    uint64_t Mu, Mv;
    uint8_t stateP[16];
} ff1_D;

typedef struct {
    const void *aes;
    uint32_t radix, n, u, v, b, d, t, ql;
    uint32_t Mu, Mv;
    uint8_t stateP[16];
} ff1_D32;

typedef struct {
    const void *aes;
    uint32_t n, u, v, b, t, ql;
    uint32_t mask_u, mask_v;
    uint8_t stateP[16];
} ff1_Dbit;

/* Dbit64 (2026-12-06): Dbit 와 같은 절차를 20 ≤ n ≤ 64 로 넓힌 판(반쪽 ≤ 32 비트, 입력·출력 uint64).
 * 카운터 은닉 설계(41·57비트)용. 기존 Dbit 는 원고 수치의 기계어를 바꾸지 않으려고 그대로 둔다. */
typedef struct {
    const void *aes;
    uint32_t n, u, v, b, t, ql;
    uint32_t mask_u, mask_v;
    uint8_t stateP[16];
} ff1_Dbit64;

/* AES-CMAC 서브키 (SP 800-38B): 키당 한 번 aes_cmac_init_* 로 만든다 */
typedef struct {
    uint8_t K1[16], K2[16];
} ff1c_cmac_sub;

/* ---- 소프트웨어 AES 백엔드 ---- */
int ff1_B_encrypt_sw(uint32_t radix, const aes128_sw *aes, const uint8_t *tw, uint32_t t,
                     const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_D_init_sw(ff1_D *s, const aes128_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D_encrypt_sw(const ff1_D *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_D32_init_sw(ff1_D32 *s, const aes128_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D32_encrypt_sw(const ff1_D32 *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Dbit_init_sw(ff1_Dbit *s, const aes128_sw *aes, uint32_t n, uint32_t t);
uint32_t ff1_Dbit_encrypt_sw(const ff1_Dbit *s, const uint8_t *tw, uint32_t x);
int ff1_Dbit64_init_sw(ff1_Dbit64 *s, const aes128_sw *aes, uint32_t n, uint32_t t);
uint64_t ff1_Dbit64_encrypt_sw(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t x);

/* AES-128-CTR / GCM (final 하니스 sb::CryptCtr / sb::EncryptGcm 과 같은 절차, GCM 의 H 는 호출마다 계산) */
void aes_ctr_sw(const aes128_sw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_gcm_enc_sw(const aes128_sw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out); /* out: len + 16 */
/* AES-CMAC (SP 800-38B, 2026-12-05): 서브키 초기화(키당 한 번)와 태그 16 B */
void aes_cmac_init_sw(ff1c_cmac_sub *s, const aes128_sw *aes);
void aes_cmac_sw(const aes128_sw *aes, const ff1c_cmac_sub *s, const uint8_t *in, size_t len, uint8_t tag[16]);

/* ---- 소프트웨어 AES-256 백엔드(접미사 _sw256, ff1c_sw256.c). 세션 구조체는 AES-128 판과 같다 ---- */
int ff1_B_encrypt_sw256(uint32_t radix, const aes256_sw *aes, const uint8_t *tw, uint32_t t,
                        const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_D_init_sw256(ff1_D *s, const aes256_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D_encrypt_sw256(const ff1_D *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_D32_init_sw256(ff1_D32 *s, const aes256_sw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D32_encrypt_sw256(const ff1_D32 *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Dbit_init_sw256(ff1_Dbit *s, const aes256_sw *aes, uint32_t n, uint32_t t);
uint32_t ff1_Dbit_encrypt_sw256(const ff1_Dbit *s, const uint8_t *tw, uint32_t x);
int ff1_Dbit64_init_sw256(ff1_Dbit64 *s, const aes256_sw *aes, uint32_t n, uint32_t t);
uint64_t ff1_Dbit64_encrypt_sw256(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t x);
void aes_ctr_sw256(const aes256_sw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_gcm_enc_sw256(const aes256_sw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_cmac_init_sw256(ff1c_cmac_sub *s, const aes256_sw *aes);
void aes_cmac_sw256(const aes256_sw *aes, const ff1c_cmac_sub *s, const uint8_t *in, size_t len, uint8_t tag[16]);

/* ---- 공통 도우미 ---- */
void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16]);
void ghash_update(const uint8_t H[16], const uint8_t *data, size_t len, uint8_t Yacc[16]);

/* final 하니스 block(k) 와 같은 입력: APID_TABLE[k%20] ‖ ST=(k/10)%23+1 ‖ SST=k%255+1 (27비트) */
uint32_t ff1c_block_bits(uint64_t k);
void ff1c_bits_to_digits(uint32_t x, uint32_t n, uint32_t *X);   /* X[0] = 최상위 비트 */
uint32_t ff1c_digits_to_bits(const uint32_t *X, uint32_t n);
void ff1c_tweak8(uint64_t k, uint8_t tw[8]);                      /* 패킷별 8 B 트윅 = k (big-endian) */
void ff1c_payload(uint64_t k, size_t P, uint8_t *p);              /* final 하니스 make_payload 와 같은 값 */
uint64_t ff1c_splitmix64(uint64_t z);                             /* 2^27 전수 요약값용 섞기 함수 */

#ifdef __cplusplus
}
#endif
#endif
