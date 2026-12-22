/* board.c — 공용 보드 코드. 시계·시리얼·LED 부분은 fw_test/main.c 와 같은 절차다. */
#include "board.h"

volatile uint32_t g_ms;
static bool g_uart_ok;

/* 리셋 핸들러가 .data/.bss 를 준비한 직후 부른다. FPU 를 먼저 켜고, 리셋 뒤 켜져 있는 워치독 두 개를 끈다. */
void _on_reset(void)
{
    SCB->CPACR |= (0xFu << 20);
    __DSB();
    __ISB();
    WDT_REGS->WDT_MR = WDT_MR_WDDIS_Msk;
    RSWDT_REGS->RSWDT_MR = RSWDT_MR_WDDIS_Msk;
}

void SysTick_Handler(void) { g_ms++; }

/* ---------- 시리얼: USART1, PA21 = RXD1(주변장치 A), PB4 = TXD1(주변장치 D) ---------- */
void uart_init(uint32_t mck)
{
    PMC_REGS->PMC_PCER0 = (1u << ID_PIOA) | (1u << ID_PIOB) | (1u << ID_USART1);
    MATRIX_REGS->CCFG_SYSIO |= CCFG_SYSIO_SYSIO4_Msk;
    PIOA_REGS->PIO_ABCDSR[0] &= ~PIO_PA21;
    PIOA_REGS->PIO_ABCDSR[1] &= ~PIO_PA21;
    PIOA_REGS->PIO_PDR = PIO_PA21;
    PIOB_REGS->PIO_ABCDSR[0] |= PIO_PB4;
    PIOB_REGS->PIO_ABCDSR[1] |= PIO_PB4;
    PIOB_REGS->PIO_PDR = PIO_PB4;
    USART1_REGS->US_CR = US_CR_USART_RSTRX_Msk | US_CR_USART_RSTTX_Msk | US_CR_USART_RXDIS_Msk |
                         US_CR_USART_TXDIS_Msk | US_CR_USART_RSTSTA_Msk;
    USART1_REGS->US_MR = US_MR_USART_MODE_NORMAL | US_MR_USART_USCLKS_MCK | US_MR_USART_CHRL_8_BIT |
                         US_MR_USART_PAR_NO | US_MR_USART_NBSTOP_1_BIT | US_MR_USART_CHMODE_NORMAL;
    uint32_t n = (mck + BAUD) / (2u * BAUD);
    USART1_REGS->US_BRGR = US_BRGR_CD(n >> 3) | US_BRGR_FP(n & 7u);
    USART1_REGS->US_CR = US_CR_USART_TXEN_Msk | US_CR_USART_RXEN_Msk;
    g_uart_ok = true;
}
void uart_putc(char c)
{
    while (!(USART1_REGS->US_CSR & US_CSR_USART_TXRDY_Msk)) {
    }
    USART1_REGS->US_THR = (uint8_t)c;
}
void uart_puts(const char *s)
{
    for (; *s; ++s) {
        if (*s == '\n') uart_putc('\r');
        uart_putc(*s);
    }
}
void uart_flush(void)
{
    while (!(USART1_REGS->US_CSR & US_CSR_USART_TXEMPTY_Msk)) {
    }
}
int uart_getc_timeout(uint32_t ms)
{
    uint32_t t0 = DWT->CYCCNT, lim = ms * (CPU_HZ / 1000u);
    for (;;) {
        uint32_t csr = USART1_REGS->US_CSR;
        if (csr & (US_CSR_USART_OVRE_Msk | US_CSR_USART_FRAME_Msk)) USART1_REGS->US_CR = US_CR_USART_RSTSTA_Msk;
        if (csr & US_CSR_USART_RXRDY_Msk) return (int)(USART1_REGS->US_RHR & 0xFFu);
        if (DWT->CYCCNT - t0 >= lim) return -1;
    }
}
int uart_getline(char *buf, int cap, uint32_t ms)
{
    int n = 0;
    for (;;) {
        int c = uart_getc_timeout(ms);
        if (c < 0) return -1;
        if (c == '\r') continue;
        if (c == '\n') { buf[n] = 0; return n; }
        if (n < cap - 1) buf[n++] = (char)c;
    }
}

/* ---------- 시계 ---------- */
static bool wait_pmc(uint32_t mask)
{
    for (uint32_t i = 0; i < 5000000u; ++i)
        if (PMC_REGS->PMC_SR & mask) return true;
    return false;
}
/* 12 MHz 크리스털 → PLLA = 12 x (24 + 1) / 1 = 300 MHz → HCLK 300 MHz, MCK = HCLK / 2 = 150 MHz */
const char *clock_init(void)
{
    EFC_REGS->EEFC_FMR = EEFC_FMR_FWS(6) | EEFC_FMR_CLOE_Msk;
    uint32_t mor = PMC_REGS->CKGR_MOR & ~(CKGR_MOR_KEY_Msk | CKGR_MOR_MOSCXTBY_Msk | CKGR_MOR_MOSCXTST_Msk);
    PMC_REGS->CKGR_MOR = mor | CKGR_MOR_KEY_PASSWD | CKGR_MOR_MOSCXTEN_Msk | CKGR_MOR_MOSCXTST(0x08);
    if (!wait_pmc(PMC_SR_MOSCXTS_Msk)) return "12 MHz crystal did not start";
    PMC_REGS->CKGR_MOR = (PMC_REGS->CKGR_MOR & ~CKGR_MOR_KEY_Msk) | CKGR_MOR_KEY_PASSWD | CKGR_MOR_MOSCSEL_Msk;
    if (!wait_pmc(PMC_SR_MOSCSELS_Msk)) return "main clock switch to crystal timed out";
    if (!wait_pmc(PMC_SR_MCKRDY_Msk)) return "MCKRDY after crystal switch timed out";
    PMC_REGS->CKGR_PLLAR = CKGR_PLLAR_ONE_Msk | CKGR_PLLAR_MULA(24) | CKGR_PLLAR_PLLACOUNT(0x3F) | CKGR_PLLAR_DIVA(1);
    if (!wait_pmc(PMC_SR_LOCKA_Msk)) return "PLLA did not lock";
    PMC_REGS->PMC_MCKR = (PMC_REGS->PMC_MCKR & ~PMC_MCKR_MDIV_Msk) | PMC_MCKR_MDIV_PCK_DIV2;
    if (!wait_pmc(PMC_SR_MCKRDY_Msk)) return "MCKRDY after MDIV timed out";
    PMC_REGS->PMC_MCKR = (PMC_REGS->PMC_MCKR & ~PMC_MCKR_CSS_Msk) | PMC_MCKR_CSS_PLLA_CLK;
    if (!wait_pmc(PMC_SR_MCKRDY_Msk)) return "MCKRDY after PLLA switch timed out";
    return 0;
}
void dwt_init(void)
{
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->LAR = 0xC5ACCE55u;
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}
uint32_t rtt_read(void)
{
    uint32_t a, b;
    do {
        a = RTT_REGS->RTT_VR;
        b = RTT_REGS->RTT_VR;
    } while (a != b);
    return a;
}
uint32_t measure_cycles_per_s(bool *xtal32)
{
    SUPC_REGS->SUPC_CR = SUPC_CR_KEY_PASSWD | SUPC_CR_XTALSEL_Msk;
    uint32_t t0 = DWT->CYCCNT;
    while (!(SUPC_REGS->SUPC_SR & SUPC_SR_OSCSEL_Msk) && (DWT->CYCCNT - t0) < 3u * CPU_HZ) {
    }
    *xtal32 = (SUPC_REGS->SUPC_SR & SUPC_SR_OSCSEL_Msk) != 0;
    RTT_REGS->RTT_MR = RTT_MR_RTPRES(32) | RTT_MR_RTTRST_Msk;
    uint32_t v = rtt_read();
    while (rtt_read() == v) {
    }
    uint32_t v0 = rtt_read(), c0 = DWT->CYCCNT;
    while (rtt_read() - v0 < 1024u) {
    }
    return DWT->CYCCNT - c0;
}

/* ---------- LED: LED0 = PA23, LED1 = PC9, 둘 다 낮음이 켜짐 ---------- */
void leds_init(void)
{
    PMC_REGS->PMC_PCER0 = (1u << ID_PIOA) | (1u << ID_PIOC);
    PIOA_REGS->PIO_SODR = PIO_PA23;
    PIOA_REGS->PIO_OER = PIO_PA23;
    PIOA_REGS->PIO_PER = PIO_PA23;
    PIOC_REGS->PIO_SODR = PIO_PC9;
    PIOC_REGS->PIO_OER = PIO_PC9;
    PIOC_REGS->PIO_PER = PIO_PC9;
}
void leds_set(bool led0, bool led1)
{
    if (led0) PIOA_REGS->PIO_CODR = PIO_PA23; else PIOA_REGS->PIO_SODR = PIO_PA23;
    if (led1) PIOC_REGS->PIO_CODR = PIO_PC9; else PIOC_REGS->PIO_SODR = PIO_PC9;
}
void leds_toggle(void)
{
    if (PIOA_REGS->PIO_ODSR & PIO_PA23) PIOA_REGS->PIO_CODR = PIO_PA23; else PIOA_REGS->PIO_SODR = PIO_PA23;
    if (PIOC_REGS->PIO_ODSR & PIO_PC9) PIOC_REGS->PIO_CODR = PIO_PC9; else PIOC_REGS->PIO_SODR = PIO_PC9;
}
void fault_blink(void)
{
    leds_init();
    leds_set(true, false);
    for (;;) {
        leds_toggle();
        for (volatile uint32_t i = 0; i < 3000000u; ++i) {
        }
    }
}
void HardFault_Handler(void)
{
    if (g_uart_ok) uart_puts("\n[fault] HardFault\n");
    fault_blink();
}

/* ---------- 글자 만들기 ---------- */
char *put_str(char *p, const char *s)
{
    while (*s) *p++ = *s++;
    *p = 0;
    return p;
}
char *put_u64(char *p, uint64_t v)
{
    char t[21];
    int n = 0;
    do { t[n++] = (char)('0' + v % 10u); v /= 10u; } while (v);
    while (n) *p++ = t[--n];
    *p = 0;
    return p;
}
char *put_dec(char *p, uint32_t v)
{
    char t[10];
    int n = 0;
    do { t[n++] = (char)('0' + v % 10u); v /= 10u; } while (v);
    while (n) *p++ = t[--n];
    *p = 0;
    return p;
}
char *put_dec2(char *p, uint32_t v)
{
    *p++ = (char)('0' + (v / 10u) % 10u);
    *p++ = (char)('0' + v % 10u);
    *p = 0;
    return p;
}
char *put_hex(char *p, uint32_t v, int digits)
{
    static const char h[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; --i) *p++ = h[(v >> (4 * i)) & 0xFu];
    *p = 0;
    return p;
}
char *put_mhz(char *p, uint32_t cycles)
{
    uint32_t x100 = (cycles + 5000u) / 10000u;
    p = put_dec(p, x100 / 100u);
    *p++ = '.';
    return put_dec2(p, x100 % 100u);
}
char *put_fix(char *p, uint64_t num, uint64_t den, int decimals)
{
    uint64_t scale = 1;
    for (int i = 0; i < decimals; ++i) scale *= 10u;
    uint64_t q = (num * scale + den / 2) / den;
    p = put_u64(p, q / scale);
    if (decimals > 0) {
        *p++ = '.';
        uint64_t f = q % scale;
        for (uint64_t s = scale / 10u; s > 0; s /= 10u) *p++ = (char)('0' + (f / s) % 10u);
        *p = 0;
    }
    return p;
}
char *put_hms(char *p, uint32_t sec)
{
    p = put_dec2(p, (sec / 3600u) % 100u);
    *p++ = ':';
    p = put_dec2(p, (sec / 60u) % 60u);
    *p++ = ':';
    return put_dec2(p, sec % 60u);
}
