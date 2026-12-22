/* oled.c — (fw_test/oled.c 에 두 배 글씨·가운데 정렬을 더한 공용 판) SSD1306 구동. TWIHS0 를 폴링으로만 쓴다(인터럽트·DMA 없음). */
#include "sam.h"
#include "oled.h"
#include "font5x7.h"

static uint8_t fb[128 * 64 / 8];
static uint8_t g_addr;

#define SPINS 400000u

/* 상태 레지스터를 읽으며 mask 를 기다린다. NACK 이면 즉시 실패. 읽으면 지워지는 비트라 한 번 읽은 값으로 판단한다. */
static bool twi_wait(uint32_t mask)
{
    for (uint32_t i = 0; i < SPINS; ++i) {
        uint32_t sr = TWIHS0_REGS->TWIHS_SR;
        if (sr & TWIHS_SR_NACK_Msk)
            return false;
        if (sr & mask)
            return true;
    }
    return false;
}

/* 제어 바이트 하나 + data[n] 을 한 번의 쓰기 전송으로 보낸다. */
static bool twi_write(uint8_t addr, uint8_t ctrl, const uint8_t *data, uint32_t n)
{
    if (addr != 0x3Cu && addr != 0x3Du)   /* SSD1306 주소가 아니면 버스에 아무것도 보내지 않는다(같은 버스의 EEPROM·코덱 보호) */
        return false;
    TWIHS0_REGS->TWIHS_MMR = TWIHS_MMR_DADR(addr);   /* 쓰기 방향, 내부 주소 없음 */
    TWIHS0_REGS->TWIHS_THR = ctrl;                   /* 첫 바이트를 쓰면 START 가 나간다 */
    bool ok = true;
    for (uint32_t i = 0; ok && i < n; ++i) {
        ok = twi_wait(TWIHS_SR_TXRDY_Msk);
        if (ok)
            TWIHS0_REGS->TWIHS_THR = data[i];
    }
    if (ok)
        ok = twi_wait(TWIHS_SR_TXRDY_Msk);
    TWIHS0_REGS->TWIHS_CR = TWIHS_CR_STOP_Msk;
    bool done = twi_wait(TWIHS_SR_TXCOMP_Msk);
    return ok && done;
}

static void twi_init(uint32_t mck)
{
    PMC_REGS->PMC_PCER0 = (1u << ID_PIOA) | (1u << ID_TWIHS0);
    PIOA_REGS->PIO_PUER = PIO_PA3 | PIO_PA4;
    PIOA_REGS->PIO_ABCDSR[0] &= ~(PIO_PA3 | PIO_PA4);     /* 주변장치 A */
    PIOA_REGS->PIO_ABCDSR[1] &= ~(PIO_PA3 | PIO_PA4);
    PIOA_REGS->PIO_PDR = PIO_PA3 | PIO_PA4;
    TWIHS0_REGS->TWIHS_CR = TWIHS_CR_SWRST_Msk;
    TWIHS0_REGS->TWIHS_CR = TWIHS_CR_MSDIS_Msk | TWIHS_CR_SVDIS_Msk;
    /* SCL 반주기 = (DIV + 3) / mck. 350 kHz 목표: 고속 모드의 tLOW >= 1.3 us 를 대칭 파형으로 지킨다. */
    uint32_t div = mck / (2u * 350000u);
    div = div > 3u ? div - 3u : 0u;
    if (div > 255u)
        div = 255u;
    TWIHS0_REGS->TWIHS_CWGR = TWIHS_CWGR_CLDIV(div) | TWIHS_CWGR_CHDIV(div) | TWIHS_CWGR_CKDIV(0);
    TWIHS0_REGS->TWIHS_CR = TWIHS_CR_MSEN_Msk;
}

static const uint8_t init_cmds[] = {
    0xAE,             /* 화면 끔 */
    0xD5, 0x80,       /* 표시 클록 분주 */
    0xA8, 0x3F,       /* 64줄 */
    0xD3, 0x00,       /* 표시 오프셋 0 */
    0x40,             /* 시작 줄 0 */
    0x8D, 0x14,       /* 내부 충전 펌프 켬 */
    0x20, 0x00,       /* 가로 주소 모드 */
    0xA1, 0xC8,       /* 좌우·상하 방향 */
    0xDA, 0x12,       /* COM 핀 배치(128x64) */
    0x81, 0xCF,       /* 밝기 */
    0xD9, 0xF1,       /* 사전 충전 */
    0xDB, 0x40,       /* VCOMH */
    0xA4,             /* 화면 버퍼 내용대로 표시 */
    0xA6,             /* 정상(반전 아님) */
    0xAF,             /* 화면 켬 */
};

uint8_t oled_init(uint32_t mck)
{
    twi_init(mck);
    static const uint8_t cand[] = {0x3D, 0x3C};
    for (unsigned i = 0; i < sizeof cand; ++i) {
        if (twi_write(cand[i], 0x00, init_cmds, sizeof init_cmds)) {
            g_addr = cand[i];
            return g_addr;
        }
    }
    g_addr = 0;
    return 0;
}

void oled_clear(void)
{
    for (unsigned i = 0; i < sizeof fb; ++i)
        fb[i] = 0;
}

void oled_text(int row, const char *s)
{
    if (row < 0 || row >= OLED_ROWS)
        return;
    uint8_t *line = &fb[row * 128];
    for (int i = 0; i < 128; ++i)
        line[i] = 0;
    for (int col = 0; col < OLED_COLS && s[col]; ++col) {
        char c = s[col];
        if (c < 0x20 || c > 0x7E)
            c = '?';
        const uint8_t *g = font5x7[c - 0x20];
        for (int k = 0; k < 5; ++k)
            line[col * 6 + k] = g[k];
    }
}

bool oled_flush(void)
{
    if (!g_addr)
        return false;
    static const uint8_t window[] = {0x21, 0, 127, 0x22, 0, 7};   /* 열 0–127, 페이지 0–7 */
    if (!twi_write(g_addr, 0x00, window, sizeof window))
        return false;
    return twi_write(g_addr, 0x40, fb, sizeof fb);
}

/* 5x7 글리프의 세로 7점을 14점으로 늘린 값(아래 8점, 위 8점) */
static uint16_t stretch(uint8_t g)
{
    uint16_t s = 0;
    for (int b = 0; b < 8; ++b)
        if (g >> b & 1u)
            s |= (uint16_t)(3u << (2 * b));
    return s;
}

void oled_text_big(int row, int x, const char *s)
{
    if (row < 0 || row + 1 >= OLED_ROWS)
        return;
    uint8_t *top = &fb[row * 128], *bot = &fb[(row + 1) * 128];
    for (; *s && x + 10 <= 128; ++s, x += 12) {
        char c = *s;
        if (c < 0x20 || c > 0x7E)
            c = '?';
        const uint8_t *g = font5x7[c - 0x20];
        for (int k = 0; k < 5; ++k) {
            uint16_t v = stretch(g[k]);
            top[x + 2 * k] = top[x + 2 * k + 1] = (uint8_t)(v & 0xFF);
            bot[x + 2 * k] = bot[x + 2 * k + 1] = (uint8_t)(v >> 8);
        }
    }
}

void oled_text_center(int row, const char *s)
{
    int n = 0;
    while (s[n] && n < OLED_COLS)
        ++n;
    char line[OLED_COLS + 1];
    int pad = (OLED_COLS - n) / 2, i = 0;
    for (; i < pad; ++i)
        line[i] = ' ';
    for (int j = 0; j < n; ++j)
        line[i++] = s[j];
    line[i] = 0;
    oled_text(row, line);
}
