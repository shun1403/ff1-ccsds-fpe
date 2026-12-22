/* aes_hw.h — SAMV71 AES 주변장치(0x4006C000) 구동(수동 시작, 폴링).
 *   ECB 블록 하나: aes128_hw_enc / aes256_hw_enc (어느 키 크기로 동작할지는 aes_hw_load_ecb 로 미리 넣은 키가 정한다)
 *   GCM 메시지 하나: aes_gcm_enc_hwgcm (주변장치의 GCM 모드 — GHASH 까지 하드웨어, 2026-11-20 추가)
 * 주변장치는 하나뿐이라 키·모드도 하나다. 측정 펌웨어는 구성마다 측정 구간 밖에서 aes_hw_load_ecb / aes_hw_load_gcm 으로
 * 필요한 모드와 키를 넣고 시작한다. 데이터·키·IV 워드는 바이트 배열을 little-endian 32비트로 읽은 값
 * (Microchip ASF 예제의 key128 = {0x16157e2b, …} 와 같은 순서) — 게이트의 FIPS-197 예제와 GCM 시험 사례로 확인한다. */
#ifndef AES_HW_H
#define AES_HW_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sam.h"

typedef struct {
    uint32_t key_loaded;
} aes128_hw;
typedef struct {
    uint32_t key_loaded;
} aes256_hw;

/* GCM 키(워드로 바꿔 둔 것). 데이터시트 56.4.4.3.1 에 따라 메시지마다 키를 다시 써서 H 를 만들고 GHASH 를 지운다 */
typedef struct {
    uint32_t kw[8];
    uint32_t nk;      /* 4 (AES-128) | 8 (AES-256) */
} aes_gcm_hwk;

void aes_hw_load_ecb(const uint8_t *key, uint32_t keybytes);   /* SWRST → MR = ECB + 키 크기 → 키 */
void aes128_hw_init(aes128_hw *a, const uint8_t key[16]);       /* 클록 켜기 + ECB-128 */
void aes256_hw_init(aes256_hw *a, const uint8_t key[32]);       /* 클록 켜기 + ECB-256 */
void aes_gcm_hwk_init(aes_gcm_hwk *g, const uint8_t *key, uint32_t keybytes);
void aes_hw_load_gcm(const aes_gcm_hwk *g);                     /* SWRST → MR = GCM + GTAGEN + 키 크기 */
/* P 는 16 의 배수(주변장치가 정렬되지 않은 끝 블록을 지원하지 않는다), AAD 없음, IV = 0^64 ‖ seq. out: len + 16 (태그) */
void aes_gcm_enc_hwgcm(const aes_gcm_hwk *g, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out);

static inline void aes_hw_block(const uint8_t in[16], uint8_t out[16])
{
    uint32_t w[4];
    memcpy(w, in, 16);
    AES_REGS->AES_IDATAR[0] = w[0];
    AES_REGS->AES_IDATAR[1] = w[1];
    AES_REGS->AES_IDATAR[2] = w[2];
    AES_REGS->AES_IDATAR[3] = w[3];
    AES_REGS->AES_CR = AES_CR_START_Msk;
    while (!(AES_REGS->AES_ISR & AES_ISR_DATRDY_Msk)) {
    }
    w[0] = AES_REGS->AES_ODATAR[0];
    w[1] = AES_REGS->AES_ODATAR[1];
    w[2] = AES_REGS->AES_ODATAR[2];
    w[3] = AES_REGS->AES_ODATAR[3];
    memcpy(out, w, 16);
}
static inline void aes128_hw_enc(const aes128_hw *a, const uint8_t in[16], uint8_t out[16]) { (void)a; aes_hw_block(in, out); }
static inline void aes256_hw_enc(const aes256_hw *a, const uint8_t in[16], uint8_t out[16]) { (void)a; aes_hw_block(in, out); }

#endif
