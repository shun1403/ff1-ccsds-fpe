/* size_probe_host.c — x86·Pi 용 코드 크기·스택 프로브 (보드의 bench/samv71/size_probe/probe.c 와 같은 생각).
 *   CFG_* 하나만 정의해 그 구성만 링크한다(-ffunction-sections -Wl,--gc-sections). 코드 크기 = 이 프로그램 − CFG_NONE 프로그램.
 *   KB256 을 정의하면 AES-256 판(_sw256)을 링크한다.
 *   스택: 전용 스택(1 MiB — AArch64 glibc 의 PTHREAD_STACK_MIN 은 128 KiB)을 준 스레드 안에서, 호출 직전의 스택 포인터 아래를
 *         다시 칠하고(보드 fw_bench 의 stack_probe 와 같은 방식) 암호화를 한 번 부른 뒤, 칠이 지워진 가장 깊은 곳까지의 거리를 잰다.
 *         (스레드 시작 코드가 쓴 깊이에 가려지지 않는다.) 세션 초기화·GMP 작업 공간은 주 스레드에서 미리 한다.
 *         결과에서 CFG_NONE 의 값(호출 자체의 비용)을 빼는 것은 run_size_probe.sh 가 한다.
 *   출력: "STACK=<바이트> SINK=<값>" 한 줄. 입력은 volatile 에서 읽어 상수 접힘을 막는다. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ff1c.h"
#include "ff1c_mp.h"

volatile uint32_t sink;
volatile uint32_t in_x = 0x0640101u;
volatile uint8_t in_tw[8];
static const uint8_t KEY[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
static const uint8_t KEY256[32] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
                                   0xEF, 0x43, 0x59, 0xD8, 0xD5, 0x80, 0xAA, 0x4F, 0x7F, 0x03, 0x6D, 0x6F, 0x04, 0xFC, 0x6A, 0x94};

#if defined(KB256)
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

static uint32_t X[27], Y[27], x;
static uint8_t tw[8], pl[128], O[144];
#if defined(CFG_D)
static ff1_D s;
#elif defined(CFG_D32)
static ff1_D32 s;
#elif defined(CFG_Dbit)
static ff1_Dbit s;
#elif defined(CFG_A) || defined(CFG_C) || defined(CFG_Y)
static ff1_mpws w;
static ff1_mpsess s;
#endif

static void setup(void)
{
    x = in_x;
    for (int i = 0; i < 8; ++i) tw[i] = in_tw[i];
    ff1c_bits_to_digits(x, 27, X);
    for (int i = 0; i < 128; ++i) pl[i] = (uint8_t)(x + i);
#if !defined(CFG_NONE)
    AES_INIT();
#endif
#if defined(CFG_D)
    BK(ff1_D_init)(&s, &aes, 2, 27, 8);
#elif defined(CFG_D32)
    BK(ff1_D32_init)(&s, &aes, 2, 27, 8);
#elif defined(CFG_Dbit)
    BK(ff1_Dbit_init)(&s, &aes, 27, 8);
#elif defined(CFG_A) || defined(CFG_C) || defined(CFG_Y)
    ff1c_alloc_install();
    ff1_mpws_init(&w, 2, 27);
#if defined(CFG_C)
    BK(ff1_C_init)(&s, &w, &aes, 2, 27, 8);
#elif defined(CFG_Y)
    BK(ff1_Y_init)(&s, &w, &aes, 2, 27, 8);
#endif
#endif
}

/* 패킷 경로: 암호화 한 번 */
static __attribute__((noinline)) void work(void)
{
#if defined(CFG_NONE)
    uint32_t a = 0;
    for (int i = 0; i < 27; ++i) a += X[i];
    sink = a;
#elif defined(CFG_AES)
    uint8_t b[16] = {(uint8_t)x};
    AES_ENC1(b);
    sink = b[0] + X[0];
#elif defined(CFG_B)
    sink = (uint32_t)BK(ff1_B_encrypt)(2, &aes, tw, 8, X, 27, Y) + Y[0];
#elif defined(CFG_D)
    BK(ff1_D_encrypt)(&s, tw, X, Y);
    sink = Y[0];
#elif defined(CFG_D32)
    BK(ff1_D32_encrypt)(&s, tw, X, Y);
    sink = Y[0];
#elif defined(CFG_Dbit)
    sink = BK(ff1_Dbit_encrypt)(&s, tw, x) + X[0];
#elif defined(CFG_A)
    BK(ff1_A_encrypt)(&w, 2, &aes, tw, 8, X, 27, Y);
    sink = Y[0];
#elif defined(CFG_C)
    BK(ff1_C_encrypt)(&s, tw, X, Y);
    sink = Y[0];
#elif defined(CFG_Y)
    BK(ff1_Y_encrypt)(&s, tw, X, Y);
    sink = Y[0];
#elif defined(CFG_ctr)
    BK(aes_ctr)(&aes, pl, 128, x, O);
    sink = O[0] + X[0];
#elif defined(CFG_gcm)
    BK(aes_gcm_enc)(&aes, pl, 128, x, O);
    sink = O[0] + X[0];
#else
#error "define one CFG_*"
#endif
}

#define STK (1024u * 1024u)
static uint8_t *mem;
static size_t g_depth;
static void *packet(void *arg)
{
    (void)arg;
    volatile uint8_t marker = 0;
    uint8_t *sp = (uint8_t *)&marker;
    size_t top = (size_t)(sp - mem) - 256u;
    memset(mem, 0xA5, top);
    work();
    size_t lo = 0;
    while (lo < top && mem[lo] == 0xA5) ++lo;   /* 스택은 높은 주소에서 낮은 쪽으로 자란다 */
    g_depth = (size_t)(sp - mem) - lo;
    (void)marker;
    return NULL;
}

int main(void)
{
    setup();
    mem = aligned_alloc(4096, STK);
    if (!mem) return 1;
    memset(mem, 0xA5, STK);
    pthread_attr_t at;
    if (pthread_attr_init(&at) || pthread_attr_setstack(&at, mem, STK)) { fprintf(stderr, "setstack failed\n"); return 1; }
    pthread_t th;
    if (pthread_create(&th, &at, packet, NULL)) { fprintf(stderr, "pthread_create failed\n"); return 1; }
    pthread_join(th, NULL);
    if (g_depth == 0 || g_depth > STK) { fprintf(stderr, "stack probe failed\n"); return 1; }
    printf("STACK=%zu SINK=%u\n", g_depth, (unsigned)sink);
    return 0;
}
