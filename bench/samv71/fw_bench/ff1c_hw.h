/* ff1c_hw.h — AES 주변장치 백엔드 함수 선언 (ff1c.h · ff1c_mp.h 의 _sw 함수와 같은 모양) */
#ifndef FF1C_HW_H
#define FF1C_HW_H
#include "aes_hw.h"
#include "ff1c.h"
#include "ff1c_mp.h"

int ff1_B_encrypt_hw(uint32_t radix, const aes128_hw *aes, const uint8_t *tw, uint32_t t,
                     const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_D_init_hw(ff1_D *s, const aes128_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D_encrypt_hw(const ff1_D *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_D32_init_hw(ff1_D32 *s, const aes128_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D32_encrypt_hw(const ff1_D32 *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Dbit_init_hw(ff1_Dbit *s, const aes128_hw *aes, uint32_t n, uint32_t t);
uint32_t ff1_Dbit_encrypt_hw(const ff1_Dbit *s, const uint8_t *tw, uint32_t x);
int ff1_Dbit64_init_hw(ff1_Dbit64 *s, const aes128_hw *aes, uint32_t n, uint32_t t);   /* 2026-12-06, 20 ≤ n ≤ 64 */
uint64_t ff1_Dbit64_encrypt_hw(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t x);
void aes_ctr_hw(const aes128_hw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_gcm_enc_hw(const aes128_hw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_cmac_init_hw(ff1c_cmac_sub *s, const aes128_hw *aes);   /* 주변장치에 그 키(ECB)가 들어 있을 때 부른다 */
void aes_cmac_hw(const aes128_hw *aes, const ff1c_cmac_sub *s, const uint8_t *in, size_t len, uint8_t tag[16]);

int ff1_A_encrypt_hw(ff1_mpws *w, uint32_t radix, const aes128_hw *aes, const uint8_t *tw, uint32_t t,
                     const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_C_init_hw(ff1_mpsess *s, ff1_mpws *w, const aes128_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_C_encrypt_hw(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Y_init_hw(ff1_mpsess *s, ff1_mpws *w, const aes128_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_Y_encrypt_hw(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
#ifdef FF1C_YK
int ff1_Yk_init_hw(ff1_yksess *k, ff1_mpws *w, const aes128_hw *aes, uint32_t radix, uint32_t n, uint32_t t);   /* 2026-12-18, 차이 측정용 */
void ff1_Yk_encrypt_hw(const ff1_yksess *k, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
#endif

/* AES-256 키를 넣은 주변장치 백엔드(접미사 _hw256, ff1c_hw256.c, 2026-11-20 추가) */
int ff1_B_encrypt_hw256(uint32_t radix, const aes256_hw *aes, const uint8_t *tw, uint32_t t,
                        const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_D_init_hw256(ff1_D *s, const aes256_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D_encrypt_hw256(const ff1_D *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_D32_init_hw256(ff1_D32 *s, const aes256_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_D32_encrypt_hw256(const ff1_D32 *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Dbit_init_hw256(ff1_Dbit *s, const aes256_hw *aes, uint32_t n, uint32_t t);
uint32_t ff1_Dbit_encrypt_hw256(const ff1_Dbit *s, const uint8_t *tw, uint32_t x);
int ff1_Dbit64_init_hw256(ff1_Dbit64 *s, const aes256_hw *aes, uint32_t n, uint32_t t);
uint64_t ff1_Dbit64_encrypt_hw256(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t x);
void aes_ctr_hw256(const aes256_hw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_gcm_enc_hw256(const aes256_hw *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);
void aes_cmac_init_hw256(ff1c_cmac_sub *s, const aes256_hw *aes);
void aes_cmac_hw256(const aes256_hw *aes, const ff1c_cmac_sub *s, const uint8_t *in, size_t len, uint8_t tag[16]);
int ff1_A_encrypt_hw256(ff1_mpws *w, uint32_t radix, const aes256_hw *aes, const uint8_t *tw, uint32_t t,
                        const uint32_t *X, uint32_t n, uint32_t *Y);
int ff1_C_init_hw256(ff1_mpsess *s, ff1_mpws *w, const aes256_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_C_encrypt_hw256(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);
int ff1_Y_init_hw256(ff1_mpsess *s, ff1_mpws *w, const aes256_hw *aes, uint32_t radix, uint32_t n, uint32_t t);
void ff1_Y_encrypt_hw256(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y);

#endif
