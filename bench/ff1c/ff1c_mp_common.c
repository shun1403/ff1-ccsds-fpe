/* ff1c_mp_common.c — GMP 작업 공간과 할당 함수 계수기.
 * FF1C_ALLOC_ARENA 를 정의하면(보드) 정적 영역에서 잘라 주는 할당기를 쓰고(해제 없음, 잡은 양 = RAM 사용량),
 * 아니면(x86·Pi) malloc/realloc/free 를 감싸 호출 수만 센다. */
#include "ff1c_mp_util.h"

#include <stdlib.h>

volatile uint32_t ff1c_alloc_count = 0;
volatile uint32_t ff1c_alloc_bytes = 0;

#ifdef FF1C_ALLOC_ARENA
static uint8_t arena[FF1C_ALLOC_ARENA] __attribute__((aligned(8)));
static size_t arena_used = 0;
static void *cnt_alloc(size_t n)
{
    ++ff1c_alloc_count;
    n = (n + 7u) & ~(size_t)7u;
    if (arena_used + n > sizeof arena) {   /* 영역이 모자라면 멈춘다(측정 펌웨어가 잡아 보고) */
        for (;;) { }
    }
    void *p = arena + arena_used;
    arena_used += n;
    if (arena_used > ff1c_alloc_bytes) ff1c_alloc_bytes = (uint32_t)arena_used;   /* 최대 사용량(되돌려도 줄지 않음) */
    return p;
}
/* (2026-12-15, 보드 GRID) 점마다 GMP 작업 공간을 다시 잡으려고 영역을 표시한 곳으로 되돌린다.
 * 표시 뒤에 잡은 mpz 는 되돌린 뒤 쓰면 안 된다. */
size_t ff1c_arena_mark(void) { return arena_used; }
void ff1c_arena_release(size_t mark) { if (mark <= arena_used) arena_used = mark; }
static void *cnt_realloc(void *p, size_t old, size_t n)
{
    void *q = cnt_alloc(n);
    if (p) memcpy(q, p, old < n ? old : n);
    return q;
}
static void cnt_free(void *p, size_t n) { (void)p; (void)n; }
#else
static void *cnt_alloc(size_t n) { ++ff1c_alloc_count; ff1c_alloc_bytes += (uint32_t)n; return malloc(n); }
static void *cnt_realloc(void *p, size_t old, size_t n) { (void)old; ++ff1c_alloc_count; ff1c_alloc_bytes += (uint32_t)n; return realloc(p, n); }
static void cnt_free(void *p, size_t n) { (void)n; free(p); }
#endif

void ff1c_alloc_install(void) { mp_set_memory_functions(cnt_alloc, cnt_realloc, cnt_free); }

/* M ≤ radix^⌈nmax/2⌉ 의 비트 수로 b, d 를 어림하고, 가장 큰 값(S 를 들인 y)보다 64 비트 넉넉하게 잡는다(최소 8 limb) */
int ff1_mpws_init(ff1_mpws *w, uint32_t radix, uint32_t nmax)
{
    if (radix < 2 || radix > 65536u) return FF1C_E_RADIX;
    if (nmax < 2 || nmax > FF1C_NMAX) return FF1C_E_N;
    uint32_t lg = 0;
    while ((1ull << lg) < radix) ++lg;              /* ⌈log2 radix⌉ */
    const uint32_t bitsM = ((nmax + 1) / 2) * lg;
    const uint32_t b = (bitsM + 7) / 8, d = 4 * ((b + 3) / 4) + 4;
    w->bits = 8 * d + 64;
    /* mpz_ui_pow_ui 는 결과 크기를 limb 몇 개 넉넉하게 어림해 다시 잡으므로(A 의 첫 호출에서 2회 관측), 최소 8 limb 를 잡아 둔다 */
    if (w->bits < 8u * GMP_NUMB_BITS) w->bits = 8u * GMP_NUMB_BITS;
    mpz_init2(w->Mu, w->bits); mpz_init2(w->Mv, w->bits);
    mpz_init2(w->a, w->bits); mpz_init2(w->bb, w->bits); mpz_init2(w->c, w->bits);
    mpz_init2(w->y, w->bits); mpz_init2(w->tmp, w->bits);
    return FF1C_OK;
}
void ff1_mpws_clear(ff1_mpws *w)
{
    mpz_clear(w->Mu); mpz_clear(w->Mv); mpz_clear(w->a); mpz_clear(w->bb);
    mpz_clear(w->c); mpz_clear(w->y); mpz_clear(w->tmp);
}
