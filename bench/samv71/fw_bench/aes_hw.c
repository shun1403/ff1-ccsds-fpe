/* aes_hw.c — AES 주변장치 초기화·모드 전환, GCM 모드 메시지 처리 */
#include "aes_hw.h"

static void aes_hw_clock_on(void) { PMC_REGS->PMC_PCER1 = (1u << (ID_AES - 32u)); }

static void aes_hw_key(const uint32_t *kw, uint32_t nk)
{
    for (uint32_t i = 0; i < nk; ++i) AES_REGS->AES_KEYWR[i] = kw[i];
}

void aes_hw_load_ecb(const uint8_t *key, uint32_t keybytes)
{
    uint32_t k[8];
    memcpy(k, key, keybytes);
    AES_REGS->AES_CR = AES_CR_SWRST_Msk;
    AES_REGS->AES_MR = AES_MR_CKEY_PASSWD | AES_MR_CIPHER(1) | AES_MR_SMOD_MANUAL_START |
                       (keybytes == 32u ? AES_MR_KEYSIZE_AES256 : AES_MR_KEYSIZE_AES128) | AES_MR_OPMOD_ECB | AES_MR_PROCDLY(0);
    aes_hw_key(k, keybytes / 4u);
}

void aes128_hw_init(aes128_hw *a, const uint8_t key[16])
{
    aes_hw_clock_on();
    aes_hw_load_ecb(key, 16u);
    a->key_loaded = 1;
}
void aes256_hw_init(aes256_hw *a, const uint8_t key[32])
{
    aes_hw_clock_on();
    aes_hw_load_ecb(key, 32u);
    a->key_loaded = 1;
}

void aes_gcm_hwk_init(aes_gcm_hwk *g, const uint8_t *key, uint32_t keybytes)
{
    memset(g->kw, 0, sizeof g->kw);
    memcpy(g->kw, key, keybytes);
    g->nk = keybytes / 4u;
}

void aes_hw_load_gcm(const aes_gcm_hwk *g)
{
    aes_hw_clock_on();
    AES_REGS->AES_CR = AES_CR_SWRST_Msk;
    AES_REGS->AES_MR = AES_MR_CKEY_PASSWD | AES_MR_CIPHER(1) | AES_MR_SMOD_MANUAL_START |
                       (g->nk == 8u ? AES_MR_KEYSIZE_AES256 : AES_MR_KEYSIZE_AES128) | AES_MR_OPMOD_GCM | AES_MR_GTAGEN_Msk |
                       AES_MR_PROCDLY(0);
}

/* 데이터시트 DS60001527J 56.4.4.3.1 "Processing a Complete Message with Tag Generation" 순서:
 *   (1) MR = GCM + GTAGEN (aes_hw_load_gcm)  (2) 키 쓰기 → DATRDY(H 생성 끝, GHASH 지워짐, 56.4.4.2)
 *   (3)(4) J0 = IV ‖ 0^31 ‖ 1, IVR = inc32(J0)  (5) AADLEN = 0, CLEN = len  (6) 블록마다 IDATAR → START → DATRDY → ODATAR
 *   (7) TAGRDY → TAGR. J0 의 하위 4 바이트는 1 이라 0xFFFFFFFF 가 아니다(이 절차의 전제). DATRDY 는 START 로 지워진다(56.5.6). */
void aes_gcm_enc_hwgcm(const aes_gcm_hwk *g, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out)
{
    aes_hw_key(g->kw, g->nk);
    while (!(AES_REGS->AES_ISR & AES_ISR_DATRDY_Msk)) {
    }
    uint8_t icb[16];
    memset(icb, 0, 16);
    icb[8] = (uint8_t)(seq >> 24); icb[9] = (uint8_t)(seq >> 16); icb[10] = (uint8_t)(seq >> 8); icb[11] = (uint8_t)seq;
    icb[15] = 0x02u;   /* inc32(J0), J0 = 0^64 ‖ seq ‖ 00000001 */
    uint32_t w[4];
    memcpy(w, icb, 16);
    AES_REGS->AES_IVR[0] = w[0];
    AES_REGS->AES_IVR[1] = w[1];
    AES_REGS->AES_IVR[2] = w[2];
    AES_REGS->AES_IVR[3] = w[3];
    AES_REGS->AES_AADLENR = 0u;
    AES_REGS->AES_CLENR = (uint32_t)len;
    for (size_t off = 0; off < len; off += 16u) {
        memcpy(w, in + off, 16);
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
        memcpy(out + off, w, 16);
    }
    while (!(AES_REGS->AES_ISR & AES_ISR_TAGRDY_Msk)) {
    }
    w[0] = AES_REGS->AES_TAGR[0];
    w[1] = AES_REGS->AES_TAGR[1];
    w[2] = AES_REGS->AES_TAGR[2];
    w[3] = AES_REGS->AES_TAGR[3];
    memcpy(out + len, w, 16);
}
