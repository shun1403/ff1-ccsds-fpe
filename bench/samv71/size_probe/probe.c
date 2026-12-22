/* probe.c — 코드 크기·정적 RAM 측정용 펌웨어(보드에 올리지 않음). CFG_* 하나만 정의해 그 구성만 링크한다.
 * KB256 을 정의하면 AES-256 판(_sw256 / _hw256), CFG_gcmhw 는 주변장치 GCM 모드(PROBE_HW 와 함께, 2026-11-20 추가),
 * CFG_cmac 은 AES-CMAC 서브키 초기화 + 128 B 태그(2026-12-05 추가). CFG_Dbit64 는 n = 57·트윅 4 B 의 비트 묶음 경로(2026-12-06 추가).
 * 기준(CFG_NONE)도 같은 하니스(입력을 digit 으로 바꾸고 결과를 volatile 에 씀)를 넣어, 차이 = 구성 코드 + 그 구성이 쓰는 AES.
 * 입력은 volatile 에서 읽어 상수 접힘을 막는다. 크기는 build_probe.sh 가 arm-none-eabi-size -A 로 모은다. */
#include <stdint.h>

#include "sam.h"
#include "ff1c.h"
#include "ff1c_mp.h"
#if defined(PROBE_HW)
#include "aes_hw.h"
#include "ff1c_hw.h"
#endif

volatile uint32_t sink;
volatile uint32_t in_x = 0x0640101u;
volatile uint8_t in_tw[8];
static const uint8_t KEY[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
static const uint8_t KEY256[32] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
                                   0xEF, 0x43, 0x59, 0xD8, 0xD5, 0x80, 0xAA, 0x4F, 0x7F, 0x03, 0x6D, 0x6F, 0x04, 0xFC, 0x6A, 0x94};

void _on_reset(void)
{
    SCB->CPACR |= (0xFu << 20);
    __DSB();
    __ISB();
    WDT_REGS->WDT_MR = WDT_MR_WDDIS_Msk;
    RSWDT_REGS->RSWDT_MR = RSWDT_MR_WDDIS_Msk;
}

#if defined(PROBE_HW) && defined(KB256)
#define BK(f) f##_hw256
static aes256_hw aes;
#define AES_INIT() aes256_hw_init(&aes, KEY256)
#define AES_ENC1(b) aes256_hw_enc(&aes, (b), (b))
#elif defined(PROBE_HW)
#define BK(f) f##_hw
static aes128_hw aes;
#define AES_INIT() aes128_hw_init(&aes, KEY)
#define AES_ENC1(b) aes128_hw_enc(&aes, (b), (b))
#elif defined(KB256)
#define BK(f) f##_sw256
static aes256_sw aes;
#define AES_INIT() aes256_sw_init(&aes, KEY256)
#define AES_ENC1(b) aes256_sw_enc(&aes, (b), (b))
#else
#define BK(f) f##_sw
static aes128_sw aes;
#define AES_INIT() aes128_sw_init(&aes, KEY)
#define AES_ENC1(b) aes128_sw_enc(&aes, (b), (b))
#endif

int main(void)
{
    uint32_t X[27], Y[27], x = in_x;
    uint8_t tw[8], pl[128], O[144];
    for (int i = 0; i < 8; ++i) tw[i] = in_tw[i];
    ff1c_bits_to_digits(x, 27, X);
    (void)tw; (void)pl; (void)O; (void)Y;
#if defined(CFG_NONE)
    uint32_t a = 0;
    for (int i = 0; i < 27; ++i) a += X[i];
    sink = a;
#elif defined(CFG_AES)
    AES_INIT();
    uint8_t b[16] = {(uint8_t)x};
    AES_ENC1(b);
    sink = b[0] + X[0];
#elif defined(CFG_B)
    AES_INIT();
    sink = (uint32_t)BK(ff1_B_encrypt)(2, &aes, tw, 8, X, 27, Y) + Y[0];
#elif defined(CFG_D)
    AES_INIT();
    static ff1_D s;
    BK(ff1_D_init)(&s, &aes, 2, 27, 8);
    BK(ff1_D_encrypt)(&s, tw, X, Y);
    sink = Y[0];
#elif defined(CFG_D32)
    AES_INIT();
    static ff1_D32 s;
    BK(ff1_D32_init)(&s, &aes, 2, 27, 8);
    BK(ff1_D32_encrypt)(&s, tw, X, Y);
    sink = Y[0];
#elif defined(CFG_Dbit)
    AES_INIT();
    static ff1_Dbit s;
    BK(ff1_Dbit_init)(&s, &aes, 27, 8);
    sink = BK(ff1_Dbit_encrypt)(&s, tw, x) + X[0];
#elif defined(CFG_Dbit64)
    /* 2026-12-06: 카운터 은닉 57비트(트윅 4 B = 에포크 트윅). 입력은 27비트 x 를 두 번 이어 붙인 57비트(크기 측정용, 값 무관) */
    AES_INIT();
    static ff1_Dbit64 s;
    BK(ff1_Dbit64_init)(&s, &aes, 57, 4);
    uint64_t r = BK(ff1_Dbit64_encrypt)(&s, tw, ((uint64_t)x << 30) | x);
    sink = (uint32_t)r + (uint32_t)(r >> 32) + X[0];
#elif defined(CFG_A) || defined(CFG_C) || defined(CFG_Y)
    AES_INIT();
    ff1c_alloc_install();
    static ff1_mpws w;
    ff1_mpws_init(&w, 2, 27);
#if defined(CFG_A)
    BK(ff1_A_encrypt)(&w, 2, &aes, tw, 8, X, 27, Y);
#elif defined(CFG_C)
    static ff1_mpsess s;
    BK(ff1_C_init)(&s, &w, &aes, 2, 27, 8);
    BK(ff1_C_encrypt)(&s, tw, X, Y);
#else
    static ff1_mpsess s;
    BK(ff1_Y_init)(&s, &w, &aes, 2, 27, 8);
    BK(ff1_Y_encrypt)(&s, tw, X, Y);
#endif
    sink = Y[0] + ff1c_alloc_bytes;
#elif defined(CFG_ctr)
    AES_INIT();
    for (int i = 0; i < 128; ++i) pl[i] = (uint8_t)(x + i);
    BK(aes_ctr)(&aes, pl, 128, x, O);
    sink = O[0] + X[0];
#elif defined(CFG_gcm)
    AES_INIT();
    for (int i = 0; i < 128; ++i) pl[i] = (uint8_t)(x + i);
    BK(aes_gcm_enc)(&aes, pl, 128, x, O);
    sink = O[0] + X[0];
#elif defined(CFG_cmac)
    /* AES-CMAC (2026-12-05): 서브키 초기화 + 128 B 태그 하나 */
    AES_INIT();
    static ff1c_cmac_sub cs;
    BK(aes_cmac_init)(&cs, &aes);
    for (int i = 0; i < 128; ++i) pl[i] = (uint8_t)(x + i);
    BK(aes_cmac)(&aes, &cs, pl, 128, O);
    sink = O[0] + X[0];
#elif defined(CFG_gcmhw) && defined(PROBE_HW)
    (void)aes; (void)KEY; (void)KEY256;
    static aes_gcm_hwk g;
#if defined(KB256)
    aes_gcm_hwk_init(&g, KEY256, 32u);
#else
    aes_gcm_hwk_init(&g, KEY, 16u);
#endif
    aes_hw_load_gcm(&g);
    for (int i = 0; i < 128; ++i) pl[i] = (uint8_t)(x + i);
    aes_gcm_enc_hwgcm(&g, pl, 128, x, O);
    sink = O[0] + X[0];
#else
#error "define one CFG_*"
#endif
    for (;;) {
    }
}
