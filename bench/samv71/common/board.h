/* board.h — SAMV71 Xplained Ultra 공용 보드 코드 (fw_test/main.c 에서 옮김): 시계 300 MHz, USART1 가상 COM,
 * DWT 사이클 카운터, 32.768 kHz 크리스털 기준 클록 측정, RTT 경과 시간, LED, 글자 만들기(printf 없이). */
#ifndef BOARD_H
#define BOARD_H
#include <stdbool.h>
#include <stdint.h>

#include "sam.h"

#define RC_HZ   12000000u   /* 리셋 직후 주 RC (CKGR_MOR.MOSCRCF = 2 실측) */
#define CPU_HZ  300000000u
#define MCK_HZ  150000000u
#define BAUD    115200u

#define EXPECT_CIDR  0xA1220E01u   /* ATSAMV71Q21 B판 */
#define EXPECT_CPUID 0x411FC271u   /* Cortex-M7 r1p1 */

extern volatile uint32_t g_ms;

void uart_init(uint32_t mck);
void uart_putc(char c);
void uart_puts(const char *s);
void uart_flush(void);
int uart_getc_timeout(uint32_t ms);          /* 받은 바이트, 시간 넘으면 -1 (DWT 로 잰다) */
int uart_getline(char *buf, int cap, uint32_t ms);   /* 줄 하나(끝 '\n' 제거), 길이 또는 -1 */

const char *clock_init(void);                 /* 실패하면 이유, 성공하면 0 */
void dwt_init(void);
uint32_t measure_cycles_per_s(bool *xtal32);  /* 32.768 kHz 크리스털 1 초 동안의 CPU 사이클. RTT 를 1024 Hz 로 둔다 */
uint32_t rtt_read(void);                      /* measure_cycles_per_s 뒤 1/1024 s 눈금 */

void leds_init(void);
void leds_set(bool led0, bool led1);
void leds_toggle(void);
void fault_blink(void);

char *put_str(char *p, const char *s);
char *put_dec(char *p, uint32_t v);
char *put_u64(char *p, uint64_t v);
char *put_dec2(char *p, uint32_t v);
char *put_hex(char *p, uint32_t v, int digits);
char *put_mhz(char *p, uint32_t cycles);      /* 1 초 사이클 → "299.99" */
char *put_fix(char *p, uint64_t num, uint64_t den, int decimals);   /* num/den 을 소수 decimals 자리까지(반올림) */
char *put_hms(char *p, uint32_t sec);         /* hh:mm:ss */

#endif
