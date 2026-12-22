/* main.c — SAMV71 FF1 측정 펌웨어 (fw_bench). 설계: bench/samv71/WP1_DESIGN.md
 *
 * 시리얼 명령(115200 8N1, 줄 끝 \n):
 *   RUN <r>                 실행 r: 게이트 → 모든 구성 측정(순서는 r 로 섞음) → 결과 줄 → 화면 B
 *   QUICK <r>               같은 절차를 패킷 수 1/50 로(빠른 점검용, 결과는 쓰지 않음)
 *   SWEEP <cfg> <sw|hw> <0|8>  2^27 전 입력(D·D32·Dbit): 출력 요약값, 첫 호출 사이클 최댓값, cycle-walking 분포
 *   EXT <r>                 확장 구성(2026-11-20): FF1 7개 × AES-128/256 × sw/hw (트윅 8), AES-256 캐시 비운 상태,
 *                           CTR·GCM × AES-128/256 × sw/hw, 주변장치 GCM 모드(aes=hwgcm, hwgcm256). 게이트에 AES-256·GCM 항목 추가
 *                           (2026-12-05) AES-CMAC 128 B × {sw, hw, sw256, hw256} 데운 상태, {sw, hw} 비운 상태, 120 B × {sw, hw},
 *                           Dbit AES-128 {sw, hw} 비운 상태를 더함(66 구성). 게이트에 CMAC 예제·x86 요약값
 *   QUICKX <r>              EXT 를 패킷 수 1/50 로(점검용)
 *   WIDE <r>                (2026-12-06) 카운터 은닉 41·57비트와 경로 지침의 보드 점: radix 2, 트윅 8(Dbit64 는 4 도), AES-128 sw·hw.
 *                           n = 41: Dbit64·D·D32·Y·A, n = 57: Dbit64·D·Y·A, Dbit64 는 캐시 비운 상태도. n = 27 의 Dbit·Dbit64 는 같은 빌드 기준.
 *                           입력은 x86 host_bench 와 같다(n = 27: ff1c_block_bits, 그 밖: 자릿수 i = splitmix64(128k + i) & 1).
 *                           게이트 = gate() + gate_wide()(k < 16 요약값), 출력 요약값은 x86 xcheck vectorswide 의 상수와 대조
 *   QUICKW <r>              WIDE 를 패킷 수 1/50 로(점검용)
 *   GRID <r>                (2026-12-15) radix·n 스윕(R2-C1c, 보드): ff1c_vectors_grid.h 의 68 점(x86·Pi 스윕 66 점 + 기수 2 n = 41·57).
 *                           점마다 세션을 만들고(GMP 영역은 점이 끝나면 되돌림) Y·D·D32·Dbit·Dbit64 (와 법 > 2^56 의 C)를 AES-128 sw·hw,
 *                           트윅 8 로 잰다. 입력은 x86 host_bench 와 같다. 게이트 = gate() + gate_grid()(모든 점의 초기화와 k < 16 요약값).
 *                           점은 표 순서, 점 안의 구성 순서는 r 과 점 번호로 섞는다. 구성 이름 = <구성>_r<기수>n<n>
 *   QUICKG <r>              GRID 를 패킷 수 1/50 로(점검용; 요약값은 k < 2,000 과 대조하므로 chk 도 의미가 있다)
 *   YK <r>, QUICKYK <r>     (2026-12-18, FF1C_YK 빌드에만) GRID 와 같은 점·절차로 Y·Yk·D 만 잰다. Yk = 청크 상수를 세션에서
 *                           계산한 Y(전체 검토 2.2 #7, 원고 수치 아님). Yk 의 출력 요약값은 Y 와 같으므로 GRID 상수와 대조한다.
 *   LOOP <cfg> <aes> <secs> 전류 측정용(2026-12-02): CFGX 의 데운 구성 하나를 secs 초 동안 반복 → LOOP_DONE 줄.
 *                           LOOP idle spin|wfi <secs> 는 기준(빈 호출 반복, WFI 수면)
 *   aes= 값: sw, hw (AES-128, 기존과 같음), sw256, hw256 (AES-256), hwgcm, hwgcm256 (주변장치 GCM 모드, GHASH 도 하드웨어)
 * 결과 줄 형식(집계 스크립트가 읽음):
 *   RES run=.. opt=.. cfg=.. aes=.. tw=.. cache=.. n=.. w=.. sum=.. sumsq=.. min=.. p50=.. p90=.. p99=.. p999=.. p9999=.. max=..
 *       ovf=.. lost=.. top=v@k,... allocs=.. stack=.. chk=ok|BAD|later (later: CTR·GCM, 실행 끝의 sw/hw 대조; CMAC 은 x86 요약값과 대조해 ok|BAD)
 *   사이클 값은 측정 구간 비용(빈 호출 최솟값 ovh)을 뺀 값이다. µs 변환은 ENV 의 cps(32.768 kHz 기준 1 초 사이클)로 한다. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "board.h"
#include "oled.h"
#include "aes_hw.h"
#include "ff1c.h"
#include "ff1c_mp.h"
#include "ff1c_hw.h"
#include "ff1c_vectors.h"
#include "ff1c_vectors_wide.h"
#include "ff1c_vectors_grid.h"

#ifndef BUILD_DATE
#define BUILD_DATE "unknown"
#endif
#ifndef BUILD_OPT
#define BUILD_OPT "?"
#endif
#ifndef SRC_HASH
#define SRC_HASH "unknown"
#endif

#define N_WARM   100000u     /* 데운 상태 측정 패킷 수 */
#define N_COLD   10000u      /* 캐시 비운 상태 측정 패킷 수 */
#define WARMUP   10000u      /* 측정 입력과 겹치지 않는 입력 k = N .. N + WARMUP − 1 */
#define PREPASS  256u        /* 히스토그램 시작값을 고르는 사전 실행(기록 안 함) */
#define PAY      128u

static const uint8_t KEY[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
/* AES-256 키 = NIST SP 800-38G FF1-AES256 예제 키 (x86 host_bench·xcheck 와 같음) */
static const uint8_t KEY256[32] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
                                   0xEF, 0x43, 0x59, 0xD8, 0xD5, 0x80, 0xAA, 0x4F, 0x7F, 0x03, 0x6D, 0x6F, 0x04, 0xFC, 0x6A, 0x94};

#define LINE_CAP 768u   /* RES 줄 최악 약 540 자(숫자 최대 자릿수 기준) */
static char g_line[LINE_CAP];
static uint32_t g_cps;          /* 32.768 kHz 크리스털 기준 1 초 사이클 */
static uint32_t g_run;
static uint32_t g_mismatch;
static uint32_t g_rtt0;

/* ---------------- 엔진 ---------------- */
static aes128_sw g_aes_sw;
static aes128_hw g_aes_hw;
static ff1_D Dsw[2], Dhw[2];
static ff1_D32 D32sw[2], D32hw[2];
static ff1_Dbit Dbsw[2], Dbhw[2];
static ff1_mpws g_ws, g_ws_kat;   /* g_ws_kat: 예제용(radix 36, n ≤ 32 까지 들어가게 한 번만 잡음) */
static ff1_mpsess Csw[2], Chw[2], Ysw[2], Yhw[2];
/* AES-256 (EXT) */
static aes256_sw g_aes_sw256;
static aes256_hw g_aes_hw256;
static ff1_D Dsw256[2], Dhw256[2];
static ff1_D32 D32sw256[2], D32hw256[2];
static ff1_Dbit Dbsw256[2], Dbhw256[2];
static ff1_mpsess Csw256[2], Chw256[2], Ysw256[2], Yhw256[2];
static aes_gcm_hwk g_gcmk128, g_gcmk256;   /* 주변장치 GCM 모드용 키 */
static ff1c_cmac_sub g_cm_sw, g_cm_hw, g_cm_sw256, g_cm_hw256;   /* AES-CMAC 서브키(키당 한 번, engines_init) */
/* WIDE (2026-12-06): radix 2, n = 27·41·57. 세션은 engines_init 끝(주변장치 ECB-128)에서 만든다 */
static ff1_mpws g_wsw[2];                           /* [n 41·57] GMP 작업 공간(A·Y). Y 세션이 Mu·Mv 를 작업 공간에 두므로 n 마다 따로 */
static ff1_Dbit64 W_Db64sw[3][2], W_Db64hw[3][2];  /* [n 27·41·57][트윅 4·8] */
static ff1_D W_Dsw[2], W_Dhw[2];                    /* [n 41·57], 트윅 8 */
static ff1_D32 W_D32sw, W_D32hw;                    /* n 41 (M = 2^21), 트윅 8 */
static ff1_mpsess W_Ysw[2], W_Yhw[2];               /* [n 41·57], 트윅 8 */

/* 측정 입출력(전역): 시간을 재는 함수는 인자 없이 이것만 쓴다 */
static uint32_t g_X[27], g_Y[27], g_x, g_y, g_k;
static uint8_t g_tw[8], g_pl[PAY], g_O[PAY + 16];
static uint32_t g_nb;                 /* WIDE 구성의 비트 수(0 = 기존 27비트 구성) */
static uint32_t g_Xw[64], g_Yw[64];   /* WIDE 자릿수 입출력 */
static uint64_t g_x64, g_y64;         /* WIDE 비트 묶음 입출력 */
/* GRID (2026-12-15): 현재 점의 세션(점마다 다시 만듦)과 입출력 */
static ff1_mpws G_ws;                            /* Y·C 가 같이 쓴다(같은 radix·n 이라 Mu·Mv 가 같음) */
static ff1_mpsess G_Ysw, G_Yhw, G_Csw, G_Chw;
static ff1_D G_Dsw, G_Dhw;
static ff1_D32 G_D32sw, G_D32hw;
static ff1_Dbit G_Dbsw, G_Dbhw;
static ff1_Dbit64 G_Db64sw, G_Db64hw;
static uint32_t g_Xg[FF1C_NMAX], g_Yg[FF1C_NMAX], g_Zg[FF1C_NMAX];
static uint32_t g_gr, g_gn, g_gpt;              /* 현재 점의 기수·n·표 번호 */
#ifdef FF1C_YK
static ff1_yksess G_Yksw, G_Ykhw;               /* (2026-12-18) Yk 세션, 작업 공간은 G_ws 를 같이 쓴다 */
static bool g_ykmode;                           /* YK 명령: Y·Yk·D 만 잰다 */
#endif

#define NOINL __attribute__((noinline))
#define UNUSED __attribute__((unused))   /* AES-256 판은 트윅 8 만 측정하므로 트윅 0 감싸개는 쓰이지 않을 수 있다 */
static NOINL void f_empty(void) { __asm volatile("" ::: "memory"); }
#define FF1_WRAPS(BK)                                                                                                \
    static NOINL UNUSED void f_A_##BK##0(void) { ff1_A_encrypt_##BK(&g_ws, 2, &g_aes_##BK, 0, 0, g_X, 27, g_Y); }     \
    static NOINL UNUSED void f_A_##BK##8(void) { ff1_A_encrypt_##BK(&g_ws, 2, &g_aes_##BK, g_tw, 8, g_X, 27, g_Y); }  \
    static NOINL UNUSED void f_B_##BK##0(void) { ff1_B_encrypt_##BK(2, &g_aes_##BK, 0, 0, g_X, 27, g_Y); }            \
    static NOINL UNUSED void f_B_##BK##8(void) { ff1_B_encrypt_##BK(2, &g_aes_##BK, g_tw, 8, g_X, 27, g_Y); }         \
    static NOINL UNUSED void f_C_##BK##0(void) { ff1_C_encrypt_##BK(&C##BK[0], 0, g_X, g_Y); }                        \
    static NOINL UNUSED void f_C_##BK##8(void) { ff1_C_encrypt_##BK(&C##BK[1], g_tw, g_X, g_Y); }                     \
    static NOINL UNUSED void f_D_##BK##0(void) { ff1_D_encrypt_##BK(&D##BK[0], 0, g_X, g_Y); }                        \
    static NOINL UNUSED void f_D_##BK##8(void) { ff1_D_encrypt_##BK(&D##BK[1], g_tw, g_X, g_Y); }                     \
    static NOINL UNUSED void f_D32_##BK##0(void) { ff1_D32_encrypt_##BK(&D32##BK[0], 0, g_X, g_Y); }                  \
    static NOINL UNUSED void f_D32_##BK##8(void) { ff1_D32_encrypt_##BK(&D32##BK[1], g_tw, g_X, g_Y); }               \
    static NOINL UNUSED void f_Db_##BK##0(void) { g_y = ff1_Dbit_encrypt_##BK(&Db##BK[0], 0, g_x); }                 \
    static NOINL UNUSED void f_Db_##BK##8(void) { g_y = ff1_Dbit_encrypt_##BK(&Db##BK[1], g_tw, g_x); }              \
    static NOINL UNUSED void f_Y_##BK##0(void) { ff1_Y_encrypt_##BK(&Y##BK[0], 0, g_X, g_Y); }                        \
    static NOINL UNUSED void f_Y_##BK##8(void) { ff1_Y_encrypt_##BK(&Y##BK[1], g_tw, g_X, g_Y); }                     \
    static NOINL UNUSED void f_ctr_##BK(void) { aes_ctr_##BK(&g_aes_##BK, g_pl, PAY, g_k, g_O); }                    \
    static NOINL UNUSED void f_gcm_##BK(void) { aes_gcm_enc_##BK(&g_aes_##BK, g_pl, PAY, g_k, g_O); }               \
    static NOINL UNUSED void f_cmac_##BK(void) { aes_cmac_##BK(&g_aes_##BK, &g_cm_##BK, g_pl, PAY, g_O); }           \
    static NOINL UNUSED void f_cmac120_##BK(void) { aes_cmac_##BK(&g_aes_##BK, &g_cm_##BK, g_pl, 120u, g_O); }
FF1_WRAPS(sw)
FF1_WRAPS(hw)
FF1_WRAPS(sw256)
FF1_WRAPS(hw256)
static NOINL void f_gcm_hwgcm128(void) { aes_gcm_enc_hwgcm(&g_gcmk128, g_pl, PAY, g_k, g_O); }
static NOINL void f_gcm_hwgcm256(void) { aes_gcm_enc_hwgcm(&g_gcmk256, g_pl, PAY, g_k, g_O); }
#define WIDE_WRAPS(BK)                                                                                                    \
    static NOINL void f_W64_##BK##_27t8(void) { g_y64 = ff1_Dbit64_encrypt_##BK(&W_Db64##BK[0][1], g_tw, g_x64); }       \
    static NOINL void f_W64_##BK##_41t4(void) { g_y64 = ff1_Dbit64_encrypt_##BK(&W_Db64##BK[1][0], g_tw, g_x64); }       \
    static NOINL void f_W64_##BK##_41t8(void) { g_y64 = ff1_Dbit64_encrypt_##BK(&W_Db64##BK[1][1], g_tw, g_x64); }       \
    static NOINL void f_W64_##BK##_57t4(void) { g_y64 = ff1_Dbit64_encrypt_##BK(&W_Db64##BK[2][0], g_tw, g_x64); }       \
    static NOINL void f_W64_##BK##_57t8(void) { g_y64 = ff1_Dbit64_encrypt_##BK(&W_Db64##BK[2][1], g_tw, g_x64); }       \
    static NOINL void f_WD_##BK##_41(void) { ff1_D_encrypt_##BK(&W_D##BK[0], g_tw, g_Xw, g_Yw); }                        \
    static NOINL void f_WD_##BK##_57(void) { ff1_D_encrypt_##BK(&W_D##BK[1], g_tw, g_Xw, g_Yw); }                        \
    static NOINL void f_WD32_##BK##_41(void) { ff1_D32_encrypt_##BK(&W_D32##BK, g_tw, g_Xw, g_Yw); }                      \
    static NOINL void f_WY_##BK##_41(void) { ff1_Y_encrypt_##BK(&W_Y##BK[0], g_tw, g_Xw, g_Yw); }                        \
    static NOINL void f_WY_##BK##_57(void) { ff1_Y_encrypt_##BK(&W_Y##BK[1], g_tw, g_Xw, g_Yw); }                        \
    static NOINL void f_WA_##BK##_41(void) { ff1_A_encrypt_##BK(&g_wsw[0], 2, &g_aes_##BK, g_tw, 8, g_Xw, 41, g_Yw); }       \
    static NOINL void f_WA_##BK##_57(void) { ff1_A_encrypt_##BK(&g_wsw[1], 2, &g_aes_##BK, g_tw, 8, g_Xw, 57, g_Yw); }
WIDE_WRAPS(sw)
WIDE_WRAPS(hw)
#define GRID_WRAPS(BK)                                                                                     \
    static NOINL void f_GY_##BK(void) { ff1_Y_encrypt_##BK(&G_Y##BK, g_tw, g_Xg, g_Yg); }                 \
    static NOINL void f_GC_##BK(void) { ff1_C_encrypt_##BK(&G_C##BK, g_tw, g_Xg, g_Yg); }                 \
    static NOINL void f_GD_##BK(void) { ff1_D_encrypt_##BK(&G_D##BK, g_tw, g_Xg, g_Yg); }                 \
    static NOINL void f_GD32_##BK(void) { ff1_D32_encrypt_##BK(&G_D32##BK, g_tw, g_Xg, g_Yg); }           \
    static NOINL void f_GDb_##BK(void) { g_y = ff1_Dbit_encrypt_##BK(&G_Db##BK, g_tw, g_x); }              \
    static NOINL void f_GDb64_##BK(void) { g_y64 = ff1_Dbit64_encrypt_##BK(&G_Db64##BK, g_tw, g_x64); }
GRID_WRAPS(sw)
GRID_WRAPS(hw)
#ifdef FF1C_YK
static NOINL void f_GYk_sw(void) { ff1_Yk_encrypt_sw(&G_Yksw, g_tw, g_Xg, g_Yg); }
static NOINL void f_GYk_hw(void) { ff1_Yk_encrypt_hw(&G_Ykhw, g_tw, g_Xg, g_Yg); }
#endif

enum { K_DIG = 0, K_BIT = 1, K_PAY = 2, K_B64 = 3, K_DW = 4, K_GD = 5, K_GB = 6, K_GB64 = 7 };   /* K_B64·K_DW: WIDE 의 비트 묶음·자릿수 입력(n = nb); K_G*: GRID 의 자릿수·32비트·64비트 입력 */
/* 주변장치 모드(hwm): 0 = 기존 표(hw 이면 ECB-128), 1 = ECB-128, 2 = ECB-256, 3 = GCM-128, 4 = GCM-256 */
enum { HWM_DEFAULT = 0, HWM_ECB128 = 1, HWM_ECB256 = 2, HWM_GCM128 = 3, HWM_GCM256 = 4 };
typedef struct {
    const char *name;
    uint8_t kind, hw, tw, cold;
    void (*fn)(void);
    const char *aesn;      /* RES 의 aes= 값. 0 이면 hw ? "hw" : "sw" (기존 표) */
    uint8_t kb256, hwm;    /* AES-256 여부, 주변장치 모드 */
    uint8_t nb;            /* WIDE: 비트 수(0 = 기존 27비트 구성, 기존 표는 이 칸을 비워 0) */
} cfg_t;
static inline const char *aes_name(const cfg_t *c) { return c->aesn ? c->aesn : (c->hw ? "hw" : "sw"); }

#define CFG4(NM, F, KIND)                                                                                                       \
    {NM, KIND, 0, 0, 0, f_##F##_sw0, 0, 0, 0, 0}, {NM, KIND, 0, 8, 0, f_##F##_sw8, 0, 0, 0, 0}, {NM, KIND, 1, 0, 0, f_##F##_hw0, 0, 0, 0, 0},  \
        {NM, KIND, 1, 8, 0, f_##F##_hw8, 0, 0, 0, 0}, {NM, KIND, 0, 8, 1, f_##F##_sw8, 0, 0, 0, 0}, {NM, KIND, 1, 8, 1, f_##F##_hw8, 0, 0, 0, 0}
static const cfg_t CFGS[] = {
    CFG4("A", A, K_DIG), CFG4("B", B, K_DIG), CFG4("C", C, K_DIG), CFG4("D", D, K_DIG),
    CFG4("D32", D32, K_DIG), CFG4("Dbit", Db, K_BIT), CFG4("Y", Y, K_DIG),
    {"ctr", K_PAY, 0, 0, 0, f_ctr_sw, 0, 0, 0, 0}, {"ctr", K_PAY, 1, 0, 0, f_ctr_hw, 0, 0, 0, 0},
    {"gcm", K_PAY, 0, 0, 0, f_gcm_sw, 0, 0, 0, 0}, {"gcm", K_PAY, 1, 0, 0, f_gcm_hw, 0, 0, 0, 0},
    {"ctr", K_PAY, 0, 0, 1, f_ctr_sw, 0, 0, 0, 0}, {"ctr", K_PAY, 1, 0, 1, f_ctr_hw, 0, 0, 0, 0},
    {"gcm", K_PAY, 0, 0, 1, f_gcm_sw, 0, 0, 0, 0}, {"gcm", K_PAY, 1, 0, 1, f_gcm_hw, 0, 0, 0, 0},
};
#define NCFG (sizeof CFGS / sizeof CFGS[0])

/* EXT 표: FF1 은 트윅 8 만. AES-128 은 같은 빌드에서 AES-256 과 견주려고 다시 넣는다 */
#define CFGX_FF1(NM, F, KIND)                                                                                                   \
    {NM, KIND, 0, 8, 0, f_##F##_sw8, "sw", 0, HWM_DEFAULT, 0}, {NM, KIND, 1, 8, 0, f_##F##_hw8, "hw", 0, HWM_ECB128, 0},              \
        {NM, KIND, 0, 8, 0, f_##F##_sw2568, "sw256", 1, HWM_DEFAULT, 0}, {NM, KIND, 1, 8, 0, f_##F##_hw2568, "hw256", 1, HWM_ECB256, 0}, \
        {NM, KIND, 0, 8, 1, f_##F##_sw2568, "sw256", 1, HWM_DEFAULT, 0}, {NM, KIND, 1, 8, 1, f_##F##_hw2568, "hw256", 1, HWM_ECB256, 0}
static const cfg_t CFGX[] = {
    CFGX_FF1("A", A, K_DIG), CFGX_FF1("B", B, K_DIG), CFGX_FF1("C", C, K_DIG), CFGX_FF1("D", D, K_DIG),
    CFGX_FF1("D32", D32, K_DIG), CFGX_FF1("Dbit", Db, K_BIT), CFGX_FF1("Y", Y, K_DIG),
    {"ctr", K_PAY, 0, 0, 0, f_ctr_sw, "sw", 0, HWM_DEFAULT, 0},       {"ctr", K_PAY, 1, 0, 0, f_ctr_hw, "hw", 0, HWM_ECB128, 0},
    {"ctr", K_PAY, 0, 0, 0, f_ctr_sw256, "sw256", 1, HWM_DEFAULT, 0}, {"ctr", K_PAY, 1, 0, 0, f_ctr_hw256, "hw256", 1, HWM_ECB256, 0},
    {"gcm", K_PAY, 0, 0, 0, f_gcm_sw, "sw", 0, HWM_DEFAULT, 0},       {"gcm", K_PAY, 1, 0, 0, f_gcm_hw, "hw", 0, HWM_ECB128, 0},
    {"gcm", K_PAY, 0, 0, 0, f_gcm_sw256, "sw256", 1, HWM_DEFAULT, 0}, {"gcm", K_PAY, 1, 0, 0, f_gcm_hw256, "hw256", 1, HWM_ECB256, 0},
    {"gcm", K_PAY, 1, 0, 0, f_gcm_hwgcm128, "hwgcm", 0, HWM_GCM128, 0}, {"gcm", K_PAY, 1, 0, 0, f_gcm_hwgcm256, "hwgcm256", 1, HWM_GCM256, 0},
    {"gcm", K_PAY, 0, 0, 1, f_gcm_sw, "sw", 0, HWM_DEFAULT, 0},       {"gcm", K_PAY, 0, 0, 1, f_gcm_sw256, "sw256", 1, HWM_DEFAULT, 0},
    {"gcm", K_PAY, 1, 0, 1, f_gcm_hwgcm128, "hwgcm", 0, HWM_GCM128, 0}, {"gcm", K_PAY, 1, 0, 1, f_gcm_hwgcm256, "hwgcm256", 1, HWM_GCM256, 0},
    /* AES-CMAC (2026-12-05, R2-C6d): 128 B(꽉 찬 블록 8 개, K1), 120 B(같은 페이로드 앞 120 B, 패딩·K2) */
    {"cmac", K_PAY, 0, 0, 0, f_cmac_sw, "sw", 0, HWM_DEFAULT, 0},       {"cmac", K_PAY, 1, 0, 0, f_cmac_hw, "hw", 0, HWM_ECB128, 0},
    {"cmac", K_PAY, 0, 0, 0, f_cmac_sw256, "sw256", 1, HWM_DEFAULT, 0}, {"cmac", K_PAY, 1, 0, 0, f_cmac_hw256, "hw256", 1, HWM_ECB256, 0},
    {"cmac", K_PAY, 0, 0, 1, f_cmac_sw, "sw", 0, HWM_DEFAULT, 0},       {"cmac", K_PAY, 1, 0, 1, f_cmac_hw, "hw", 0, HWM_ECB128, 0},
    {"cmac120", K_PAY, 0, 0, 0, f_cmac120_sw, "sw", 0, HWM_DEFAULT, 0}, {"cmac120", K_PAY, 1, 0, 0, f_cmac120_hw, "hw", 0, HWM_ECB128, 0},
    /* 같은 빌드에서 Dbit + CMAC 의 캐시 비운 최댓값 합을 내려고 Dbit AES-128 비운 상태도 */
    {"Dbit", K_BIT, 0, 8, 1, f_Db_sw8, "sw", 0, HWM_DEFAULT, 0},        {"Dbit", K_BIT, 1, 8, 1, f_Db_hw8, "hw", 0, HWM_ECB128, 0},
};
#define NCFGX (sizeof CFGX / sizeof CFGX[0])

/* WIDE 표 (2026-12-06). 이름에 비트 수를 넣는다(집계 스크립트를 고치지 않으려고) */
#define CW(NM, F, KIND, HW, TW, COLD, NB) {NM, KIND, HW, TW, COLD, F, (HW) ? "hw" : "sw", 0, (HW) ? HWM_ECB128 : HWM_DEFAULT, NB}
#define CW2(NM, F, KIND, TW, COLD, NB) CW(NM, f_##F##_sw_##NB, KIND, 0, TW, COLD, NB), CW(NM, f_##F##_hw_##NB, KIND, 1, TW, COLD, NB)
static const cfg_t CFGW[] = {
    /* n = 27 같은 빌드 기준: 기존 Dbit(원고 값의 함수) 와 Dbit64 */
    {"Dbit", K_BIT, 0, 8, 0, f_Db_sw8, "sw", 0, HWM_DEFAULT, 0}, {"Dbit", K_BIT, 1, 8, 0, f_Db_hw8, "hw", 0, HWM_ECB128, 0},
    CW("Dbit64_n27", f_W64_sw_27t8, K_B64, 0, 8, 0, 27), CW("Dbit64_n27", f_W64_hw_27t8, K_B64, 1, 8, 0, 27),
    /* n = 41 (APID 11 + ST 8 + SST 8 + Seq 14) */
    CW("Dbit64_n41", f_W64_sw_41t8, K_B64, 0, 8, 0, 41), CW("Dbit64_n41", f_W64_hw_41t8, K_B64, 1, 8, 0, 41),
    CW("Dbit64_n41", f_W64_sw_41t8, K_B64, 0, 8, 1, 41), CW("Dbit64_n41", f_W64_hw_41t8, K_B64, 1, 8, 1, 41),
    CW("Dbit64_n41", f_W64_sw_41t4, K_B64, 0, 4, 0, 41), CW("Dbit64_n41", f_W64_hw_41t4, K_B64, 1, 4, 0, 41),
    CW2("D_n41", WD, K_DW, 8, 0, 41), CW2("D32_n41", WD32, K_DW, 8, 0, 41), CW2("Y_n41", WY, K_DW, 8, 0, 41), CW2("A_n41", WA, K_DW, 8, 0, 41),
    /* n = 57 (+ MTC 16) */
    CW("Dbit64_n57", f_W64_sw_57t8, K_B64, 0, 8, 0, 57), CW("Dbit64_n57", f_W64_hw_57t8, K_B64, 1, 8, 0, 57),
    CW("Dbit64_n57", f_W64_sw_57t8, K_B64, 0, 8, 1, 57), CW("Dbit64_n57", f_W64_hw_57t8, K_B64, 1, 8, 1, 57),
    CW("Dbit64_n57", f_W64_sw_57t4, K_B64, 0, 4, 0, 57), CW("Dbit64_n57", f_W64_hw_57t4, K_B64, 1, 4, 0, 57),
    CW2("D_n57", WD, K_DW, 8, 0, 57), CW2("Y_n57", WY, K_DW, 8, 0, 57), CW2("A_n57", WA, K_DW, 8, 0, 57),
};
#define NCFGW (sizeof CFGW / sizeof CFGW[0])
#define NRES 72u   /* 결과 칸 수 ≥ max(NCFG, NCFGX) */
_Static_assert(NCFG <= NRES && NCFGX <= NRES && NCFGW <= NRES, "NRES too small");

/* 구성을 재기 전에(측정 구간 밖) 주변장치를 그 구성이 쓰는 모드·키로 둔다. sw 구성도 ECB-128 로 되돌린다 */
static void hw_prepare(const cfg_t *c)
{
    switch (c->hwm) {
    case HWM_ECB256: aes_hw_load_ecb(KEY256, 32u); break;
    case HWM_GCM128: aes_hw_load_gcm(&g_gcmk128); break;
    case HWM_GCM256: aes_hw_load_gcm(&g_gcmk256); break;
    default: aes_hw_load_ecb(KEY, 16u); break;
    }
}

/* ---------------- 입력·출력 요약 ---------------- */
static inline bool is_grid(const cfg_t *c) { return c->kind >= K_GD; }
/* GRID 입력: x86 host_bench 와 같다(기수 2 n = 27 → block_bits, 기수 2 n ≤ 32 → splitmix64(k) 하위 n 비트, 그 밖 → splitmix64(128k + i) mod radix) */
static void grid_input(uint32_t k, uint8_t kind)
{
    const uint32_t r = g_gr, n = g_gn;
    g_k = k;
    ff1c_tweak8(k, g_tw);
    if (r == 2u && n == 27u) ff1c_bits_to_digits(ff1c_block_bits(k), 27, g_Xg);
    else if (r == 2u && n <= 32u) ff1c_bits_to_digits((uint32_t)(ff1c_splitmix64(k) & (n == 32u ? 0xFFFFFFFFull : ((1ull << n) - 1u))), n, g_Xg);
    else if ((r & (r - 1u)) == 0u) for (uint32_t i = 0; i < n; ++i) g_Xg[i] = (uint32_t)(ff1c_splitmix64((uint64_t)k * 128u + i) & (r - 1u));   /* = mod r */
    else for (uint32_t i = 0; i < n; ++i) g_Xg[i] = (uint32_t)(ff1c_splitmix64((uint64_t)k * 128u + i) % r);
    if (kind == K_GB) g_x = ff1c_digits_to_bits(g_Xg, n);
    if (kind == K_GB64) { uint64_t x = 0; for (uint32_t i = 0; i < n; ++i) x = (x << 1) | g_Xg[i]; g_x64 = x; }
}
static inline void set_input(uint32_t k, uint8_t kind)
{
    if (kind >= K_GD) { grid_input(k, kind); return; }
    g_k = k;
    g_x = ff1c_block_bits(k);
    ff1c_tweak8(k, g_tw);
    if (kind == K_DIG) ff1c_bits_to_digits(g_x, 27, g_X);
    if (kind == K_PAY) ff1c_payload(k, PAY, g_pl);
    if (kind == K_B64 || kind == K_DW) {   /* WIDE: x86 host_bench 와 같은 입력 */
        const uint32_t n = g_nb;
        uint64_t x = 0;
        if (n == 27) x = g_x;
        else for (uint32_t i = 0; i < n; ++i) x = (x << 1) | (ff1c_splitmix64((uint64_t)k * 128u + i) & 1u);
        g_x64 = x;
        if (kind == K_DW) for (uint32_t i = 0; i < n; ++i) g_Xw[i] = (uint32_t)((x >> (n - 1u - i)) & 1u);
    }
}
static uint64_t fnv64(const uint8_t *b, uint32_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (uint32_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; }
    return h;
}
static inline bool is_cmac(const cfg_t *c) { return c->name[0] == 'c' && c->name[1] == 'm'; }
static inline uint32_t pay_out_len(const cfg_t *c) { return c->name[0] == 'g' ? PAY + 16u : (is_cmac(c) ? 16u : PAY); }
/* CMAC 의 x86 요약값: k < 16 (게이트·LOOP), k < 100,000 (데운 상태), k < 10,000 (비운 상태) */
static uint64_t cmac_want(const cfg_t *c, uint32_t N)
{
    const bool l120 = c->name[4] == '1';
    if (N == 16u) return l120 ? FF1C_CHK_CMAC120_128 : (c->kb256 ? FF1C_CHK_CMAC256 : FF1C_CHK_CMAC128);
    if (N == N_COLD) return l120 ? 0 : (c->kb256 ? FF1C_CHK_CMAC256_10K : FF1C_CHK_CMAC128_10K);
    return l120 ? FF1C_CHK_CMAC120_128_100K : (c->kb256 ? FF1C_CHK_CMAC256_100K : FF1C_CHK_CMAC128_100K);
}
/* GRID 요약: h = splitmix64(k), 출력 자릿수마다 h ^= y_i; h *= FNV 소수, splitmix64(h) (x86 xcheck grid_digest 와 같은 식) */
static uint64_t grid_digest(uint32_t k, const uint32_t *Y, uint32_t n)
{
    uint64_t h = ff1c_splitmix64(k);
    for (uint32_t i = 0; i < n; ++i) { h ^= Y[i]; h *= 1099511628211ull; }
    return ff1c_splitmix64(h);
}
static inline uint64_t out_digest(uint32_t k, const cfg_t *c)
{
    if (is_grid(c)) {   /* 비트 묶음 구성의 출력도 자릿수로 풀어 같은 식 */
        const uint32_t n = g_gn;
        const uint32_t *Yd = g_Yg;
        if (c->kind == K_GB) { ff1c_bits_to_digits(g_y, n, g_Zg); Yd = g_Zg; }
        if (c->kind == K_GB64) { for (uint32_t i = 0; i < n; ++i) g_Zg[i] = (uint32_t)((g_y64 >> (n - 1u - i)) & 1u); Yd = g_Zg; }
        return grid_digest(k, Yd, n);
    }
    if (c->kind == K_DIG) return ff1c_splitmix64(((uint64_t)k << 27) | ff1c_digits_to_bits(g_Y, 27));
    if (c->kind == K_BIT) return ff1c_splitmix64(((uint64_t)k << 27) | g_y);
    if (c->kind == K_B64 || c->kind == K_DW) {   /* WIDE: splitmix64(splitmix64(k) ^ y), y = 출력 비트열 (x86 xcheck vectorswide 와 같은 식) */
        uint64_t y = g_y64;
        if (c->kind == K_DW) { y = 0; for (uint32_t i = 0; i < c->nb; ++i) y = (y << 1) | g_Yw[i]; }
        return ff1c_splitmix64(ff1c_splitmix64(k) ^ y);
    }
    return ff1c_splitmix64(fnv64(g_O, pay_out_len(c)) ^ k);
}

/* WIDE 의 x86 요약값(ff1c_vectors_wide.h, xcheck vectorswide): k < 16 (게이트), k < 10,000 (비운 상태), k < 100,000 (데운 상태) */
static uint64_t wide_want(uint32_t nb, uint32_t tw, uint32_t N)
{
#define WW(NB, T) if (nb == NB && tw == T) return N == 16u ? FF1C_WCHK_##NB##_T##T##_16 : (N == N_COLD ? FF1C_WCHK_##NB##_T##T##_10K : FF1C_WCHK_##NB##_T##T##_100K);
    WW(27, 4) WW(27, 8) WW(41, 4) WW(41, 8) WW(57, 4) WW(57, 8)
#undef WW
    return 0;
}

/* ---------------- 통계: 1 사이클(또는 w 사이클) 히스토그램 + 범위 밖 값 목록 ---------------- */
#define HB 16384u
#define OVMAX 4096u
static uint32_t hist[HB];
static uint32_t ovv[OVMAX], ovn, ov_lost;
typedef struct {
    uint32_t n, base, w, min, max;
    uint64_t sum, sumsq;
    uint32_t topv[8], topk[8];
} st_t;
static void st_reset(st_t *s, uint32_t base, uint32_t w)
{
    memset(hist, 0, sizeof hist);
    ovn = ov_lost = 0;
    memset(s, 0, sizeof *s);
    s->base = base; s->w = w; s->min = 0xFFFFFFFFu;
}
static inline void st_add(st_t *s, uint32_t v, uint32_t k)
{
    s->n++;
    s->sum += v;
    s->sumsq += (uint64_t)v * v;
    if (v < s->min) s->min = v;
    if (v > s->max) s->max = v;
    uint32_t i = (v - s->base) / s->w;
    if (v >= s->base && i < HB) hist[i]++;
    else if (ovn < OVMAX) ovv[ovn++] = v;
    else ov_lost++;
    if (v > s->topv[7] || s->n <= 8) {
        int j = 7;
        while (j > 0 && s->topv[j - 1] < v) { s->topv[j] = s->topv[j - 1]; s->topk[j] = s->topk[j - 1]; --j; }
        s->topv[j] = v; s->topk[j] = k;
    }
}
static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}
/* 정렬했을 때 idx 번째(0 부터) 값. 히스토그램 칸은 칸의 시작값을 돌려준다(w = 1 이면 정확) */
static uint32_t st_at(const st_t *s, uint32_t idx)
{
    uint32_t nu = 0;
    while (nu < ovn && ovv[nu] < s->base) ++nu;
    if (idx < nu) return ovv[idx];
    idx -= nu;
    for (uint32_t b = 0; b < HB; ++b) {
        if (idx < hist[b]) return s->base + b * s->w;
        idx -= hist[b];
    }
    return (nu + idx < ovn) ? ovv[nu + idx] : s->max;
}

/* ---------------- 스택 칠하기 ---------------- */
extern uint32_t _sstack;
static NOINL uint32_t stack_probe(void (*fn)(void))
{
    uint32_t sp = __get_MSP();
    uint32_t *lo = &_sstack, *hi = (uint32_t *)(sp - 256u);
    for (uint32_t *p = lo; p < hi; ++p) *p = 0xDEADBEEFu;
    fn();
    uint32_t *p = lo;
    while (p < hi && *p == 0xDEADBEEFu) ++p;
    return sp - (uint32_t)p;
}

/* ---------------- 출력 도우미 ---------------- */
static char *kv(char *p, const char *k, uint64_t v)
{
    p = put_str(p, " ");
    p = put_str(p, k);
    p = put_str(p, "=");
    return put_u64(p, v);
}
static void say(const char *s)
{
    if (s == g_line && strlen(g_line) >= LINE_CAP - 1u) {   /* g_line 이 가득 찼으면 넘쳤을 수 있다 → 멈춤 */
        uart_puts("\nFATAL line buffer overflow\n");
        fault_blink();
    }
    uart_puts(s);
}

/* ---------------- 화면 ---------------- */
static uint32_t elapsed_s(void) { return (rtt_read() - g_rtt0) / 1024u; }
static void screen_a(const char *cfgname, uint32_t idx, uint32_t ncfg, const st_t *s, uint32_t p99)
{
    char t[64], *p;
    oled_clear();
    oled_text(0, "FF1 BENCH   SAMV71-B");
    oled_text(1, cfgname);
    p = put_str(t, "run ");
    p = put_dec(p, g_run);
    p = put_str(p, " cfg ");
    p = put_dec(p, idx);
    p = put_str(p, "/");
    put_dec(p, ncfg);
    oled_text(2, t);
    p = put_str(t, "mean ");
    p = put_fix(p, s->sum, s->n, 1);
    put_str(p, " cyc");
    oled_text(3, t);
    p = put_str(t, "     ");
    p = put_fix(p, s->sum * 1000000ull / s->n, (uint64_t)g_cps, 3);
    put_str(p, " us");
    oled_text(4, t);
    p = put_str(t, "p99 ");
    p = put_dec(p, p99);
    p = put_str(p, " max ");
    put_dec(p, s->max);
    oled_text(5, t);
    p = put_str(t, "elapsed  ");
    put_hms(p, elapsed_s());
    oled_text(6, t);
    p = put_str(t, "mismatch ");
    put_dec(p, g_mismatch);
    oled_text(7, t);
    oled_flush();
}
static void screen_b(uint64_t sum, uint32_t n, uint32_t p99, uint32_t mx)
{
    char t[64], *p;
    oled_clear();
    oled_text_center(0, "ACCELERATED FF1");
    p = put_fix(t, sum * 1000000ull / n, (uint64_t)g_cps, 2);
    put_str(p, " us");
    int len = (int)strlen(t);
    oled_text_big(2, (128 - (len * 12 - 2)) / 2, t);
    oled_text_center(4, "per packet (mean)");
    p = put_str(t, "p99 ");
    p = put_fix(p, (uint64_t)p99 * 1000000ull, (uint64_t)g_cps, 2);
    p = put_str(p, " max ");
    p = put_fix(p, (uint64_t)mx * 1000000ull, (uint64_t)g_cps, 2);
    oled_text_center(5, t);
    oled_text_center(6, BUILD_OPT " tw8 swAES warm");
    oled_text_center(7, "Cortex-M7 300MHz");
    oled_flush();
}

/* ---------------- 게이트 ---------------- */
static bool gate_item(const char *what, bool ok)
{
    char *p = put_str(g_line, "GATE ");
    p = put_str(p, what);
    put_str(p, ok ? " PASS\n" : " FAIL\n");
    say(g_line);
    return ok;
}
static uint32_t dig_to_str_cmp(const uint32_t *Y, uint32_t n, const char *ct)
{
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t d = (uint32_t)(ct[i] >= '0' && ct[i] <= '9' ? ct[i] - '0' : ct[i] - 'a' + 10);
        if (Y[i] != d) return 0;
    }
    return 1;
}
static void hexbytes(const char *h, uint8_t *o, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t v = 0;
        for (int j = 0; j < 2; ++j) {
            char c = h[2 * i + j];
            v = v * 16u + (uint32_t)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        }
        o[i] = (uint8_t)v;
    }
}
static bool gate(void)
{
    bool all = true;
    /* AES-128 FIPS-197 C.1, 두 백엔드 */
    {
        uint8_t k[16], pt[16], ct[16], o[16];
        hexbytes("000102030405060708090a0b0c0d0e0f", k, 16);
        hexbytes("00112233445566778899aabbccddeeff", pt, 16);
        hexbytes("69c4e0d86a7b0430d8cdb78070b4c55a", ct, 16);
        aes128_sw a; aes128_sw_init(&a, k); aes128_sw_enc(&a, pt, o);
        all &= gate_item("aes_sw_fips197", memcmp(o, ct, 16) == 0);
        aes128_hw h; aes128_hw_init(&h, k); aes128_hw_enc(&h, pt, o);
        all &= gate_item("aes_hw_fips197", memcmp(o, ct, 16) == 0);
        aes128_hw_init(&g_aes_hw, KEY);   /* 측정 키로 되돌림 */
    }
    /* FF1 NIST SP 800-38G AES-128 예제 #1–#3 */
    static const struct { uint32_t radix; const char *tw, *pt, *ct; } S[3] = {
        {10, "", "0123456789", "2433477484"},
        {10, "39383736353433323130", "0123456789", "6124200773"},
        {36, "3737373770717273373737", "0123456789abcdefghi", "a9tv40mll9kdu509eum"},
    };
    for (int i = 0; i < 3; ++i) {
        uint8_t tw[16];
        uint32_t t = (uint32_t)strlen(S[i].tw) / 2, n = (uint32_t)strlen(S[i].pt), X[32], Y[32];
        hexbytes(S[i].tw, tw, t);
        for (uint32_t j = 0; j < n; ++j) X[j] = (uint32_t)(S[i].pt[j] <= '9' ? S[i].pt[j] - '0' : S[i].pt[j] - 'a' + 10);
        bool ok = true;
        for (int bk = 0; bk < 2; ++bk) {
            int e;
            ff1_D D; ff1_D32 D32; ff1_mpsess C, Ys;
            if (!bk) {
                e = ff1_B_encrypt_sw(S[i].radix, &g_aes_sw, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D_init_sw(&D, &g_aes_sw, S[i].radix, n, t); if (!e) ff1_D_encrypt_sw(&D, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D32_init_sw(&D32, &g_aes_sw, S[i].radix, n, t);
                if (S[i].radix == 36) ok &= e == FF1C_E_FAST;
                else { if (!e) ff1_D32_encrypt_sw(&D32, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct); }
                e = ff1_A_encrypt_sw(&g_ws_kat, S[i].radix, &g_aes_sw, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_C_init_sw(&C, &g_ws_kat, &g_aes_sw, S[i].radix, n, t); if (!e) ff1_C_encrypt_sw(&C, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_Y_init_sw(&Ys, &g_ws_kat, &g_aes_sw, S[i].radix, n, t); if (!e) ff1_Y_encrypt_sw(&Ys, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
            } else {
                e = ff1_B_encrypt_hw(S[i].radix, &g_aes_hw, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D_init_hw(&D, &g_aes_hw, S[i].radix, n, t); if (!e) ff1_D_encrypt_hw(&D, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D32_init_hw(&D32, &g_aes_hw, S[i].radix, n, t);
                if (S[i].radix == 36) ok &= e == FF1C_E_FAST;
                else { if (!e) ff1_D32_encrypt_hw(&D32, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct); }
                e = ff1_A_encrypt_hw(&g_ws_kat, S[i].radix, &g_aes_hw, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_C_init_hw(&C, &g_ws_kat, &g_aes_hw, S[i].radix, n, t); if (!e) ff1_C_encrypt_hw(&C, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_Y_init_hw(&Ys, &g_ws_kat, &g_aes_hw, S[i].radix, n, t); if (!e) ff1_Y_encrypt_hw(&Ys, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
            }
        }
        char nm[64], *p = put_str(nm, "ff1_nist_sample");
        p = put_dec(p, (uint32_t)i + 1);
        put_str(p, "_ABCDD32Y_swhw");
        all &= gate_item(nm, ok);
    }
    /* radix 2 n 27 벡터(빈 트윅·8 B 트윅): 모든 구성 × 두 백엔드 */
    for (int mode = 0; mode < 2; ++mode) {
        const uint32_t (*V)[3] = mode ? ff1c_vec_tw8 : ff1c_vec_empty;
        uint32_t bad = 0;
        for (uint32_t i = 0; i < FF1C_NVEC; ++i) {
            ff1c_tweak8(V[i][0], g_tw);
            g_x = V[i][1];
            ff1c_bits_to_digits(g_x, 27, g_X);
            for (uint32_t c = 0; c < NCFG; ++c) {
                const cfg_t *cf = &CFGS[c];
                if (cf->kind == K_PAY || cf->tw != (mode ? 8 : 0) || cf->cold) continue;
                memset(g_Y, 0xFF, sizeof g_Y); g_y = 0xFFFFFFFFu;
                cf->fn();
                uint32_t y = cf->kind == K_BIT ? g_y : ff1c_digits_to_bits(g_Y, 27);
                bad += y != V[i][2];
            }
        }
        all &= gate_item(mode ? "ff1_radix2_vectors_tw8_all_cfg" : "ff1_radix2_vectors_tw0_all_cfg", bad == 0);
    }
    /* CTR·GCM: x86 참조 요약값(P = 128, seq = k, k = 0..15) */
    for (int bk = 0; bk < 2; ++bk) {
        uint64_t hc = 0, hg = 0;
        for (uint32_t k = 0; k < 16; ++k) {
            ff1c_payload(k, PAY, g_pl);
            if (bk) aes_ctr_hw(&g_aes_hw, g_pl, PAY, k, g_O); else aes_ctr_sw(&g_aes_sw, g_pl, PAY, k, g_O);
            hc += ff1c_splitmix64(fnv64(g_O, PAY) ^ k);
            if (bk) aes_gcm_enc_hw(&g_aes_hw, g_pl, PAY, k, g_O); else aes_gcm_enc_sw(&g_aes_sw, g_pl, PAY, k, g_O);
            hg += ff1c_splitmix64(fnv64(g_O, PAY + 16) ^ k);
        }
        all &= gate_item(bk ? "ctr_gcm_hw_vs_x86" : "ctr_gcm_sw_vs_x86", hc == FF1C_CHK_CTR128 && hg == FF1C_CHK_GCM128);
    }
    return all;
}

/* EXT 게이트(기존 게이트 뒤에): AES-256 과 주변장치 GCM 모드 */
static bool gate_ext(void)
{
    bool all = true;
    /* AES-256 FIPS-197 C.3, 두 백엔드 */
    {
        uint8_t k[32], pt[16], ct[16], o[16];
        hexbytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", k, 32);
        hexbytes("00112233445566778899aabbccddeeff", pt, 16);
        hexbytes("8ea2b7ca516745bfeafc49904b496089", ct, 16);
        aes256_sw a; aes256_sw_init(&a, k); aes256_sw_enc(&a, pt, o);
        all &= gate_item("aes256_sw_fips197", memcmp(o, ct, 16) == 0);
        aes_hw_load_ecb(k, 32u); aes_hw_block(pt, o);
        all &= gate_item("aes256_hw_fips197", memcmp(o, ct, 16) == 0);
        aes_hw_load_ecb(KEY256, 32u);   /* 측정 키 */
    }
    /* FF1 NIST SP 800-38G AES-256 예제 #7–#9 (키 = KEY256) */
    static const struct { uint32_t radix; const char *tw, *pt, *ct; } S[3] = {
        {10, "", "0123456789", "6657667009"},
        {10, "39383736353433323130", "0123456789", "1001623463"},
        {36, "3737373770717273373737", "0123456789abcdefghi", "xs8a0azh2avyalyzuwd"},
    };
    for (int i = 0; i < 3; ++i) {
        uint8_t tw[16];
        uint32_t t = (uint32_t)strlen(S[i].tw) / 2, n = (uint32_t)strlen(S[i].pt), X[32], Y[32];
        hexbytes(S[i].tw, tw, t);
        for (uint32_t j = 0; j < n; ++j) X[j] = (uint32_t)(S[i].pt[j] <= '9' ? S[i].pt[j] - '0' : S[i].pt[j] - 'a' + 10);
        bool ok = true;
        for (int bk = 0; bk < 2; ++bk) {
            int e;
            ff1_D D; ff1_D32 D32; ff1_mpsess C, Ys;
            if (!bk) {
                e = ff1_B_encrypt_sw256(S[i].radix, &g_aes_sw256, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D_init_sw256(&D, &g_aes_sw256, S[i].radix, n, t); if (!e) ff1_D_encrypt_sw256(&D, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D32_init_sw256(&D32, &g_aes_sw256, S[i].radix, n, t);
                if (S[i].radix == 36) ok &= e == FF1C_E_FAST;
                else { if (!e) ff1_D32_encrypt_sw256(&D32, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct); }
                e = ff1_A_encrypt_sw256(&g_ws_kat, S[i].radix, &g_aes_sw256, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_C_init_sw256(&C, &g_ws_kat, &g_aes_sw256, S[i].radix, n, t); if (!e) ff1_C_encrypt_sw256(&C, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_Y_init_sw256(&Ys, &g_ws_kat, &g_aes_sw256, S[i].radix, n, t); if (!e) ff1_Y_encrypt_sw256(&Ys, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
            } else {
                e = ff1_B_encrypt_hw256(S[i].radix, &g_aes_hw256, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D_init_hw256(&D, &g_aes_hw256, S[i].radix, n, t); if (!e) ff1_D_encrypt_hw256(&D, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_D32_init_hw256(&D32, &g_aes_hw256, S[i].radix, n, t);
                if (S[i].radix == 36) ok &= e == FF1C_E_FAST;
                else { if (!e) ff1_D32_encrypt_hw256(&D32, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct); }
                e = ff1_A_encrypt_hw256(&g_ws_kat, S[i].radix, &g_aes_hw256, tw, t, X, n, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_C_init_hw256(&C, &g_ws_kat, &g_aes_hw256, S[i].radix, n, t); if (!e) ff1_C_encrypt_hw256(&C, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
                e = ff1_Y_init_hw256(&Ys, &g_ws_kat, &g_aes_hw256, S[i].radix, n, t); if (!e) ff1_Y_encrypt_hw256(&Ys, tw, X, Y); ok &= !e && dig_to_str_cmp(Y, n, S[i].ct);
            }
        }
        char nm[64], *p = put_str(nm, "ff1_aes256_sample");
        p = put_dec(p, (uint32_t)i + 7);
        put_str(p, "_ABCDD32Y_swhw");
        all &= gate_item(nm, ok);
    }
    /* radix 2 n 27 AES-256 벡터(트윅 8 B): EXT 표의 AES-256 FF1 구성 모두 (주변장치는 ECB-256 상태) */
    {
        uint32_t bad = 0;
        for (uint32_t i = 0; i < FF1C_NVEC; ++i) {
            ff1c_tweak8(ff1c_vec256_tw8[i][0], g_tw);
            g_x = ff1c_vec256_tw8[i][1];
            ff1c_bits_to_digits(g_x, 27, g_X);
            for (uint32_t c = 0; c < NCFGX; ++c) {
                const cfg_t *cf = &CFGX[c];
                if (cf->kind == K_PAY || !cf->kb256 || cf->cold) continue;
                memset(g_Y, 0xFF, sizeof g_Y); g_y = 0xFFFFFFFFu;
                cf->fn();
                uint32_t y = cf->kind == K_BIT ? g_y : ff1c_digits_to_bits(g_Y, 27);
                bad += y != ff1c_vec256_tw8[i][2];
            }
        }
        all &= gate_item("ff1_aes256_radix2_vectors_tw8_all_cfg", bad == 0);
    }
    /* CTR·GCM AES-256 (sw, hw=ECB+소프트웨어 GHASH): x86 참조 요약값 */
    for (int bk = 0; bk < 2; ++bk) {
        uint64_t hc = 0, hg = 0;
        for (uint32_t k = 0; k < 16; ++k) {
            ff1c_payload(k, PAY, g_pl);
            if (bk) aes_ctr_hw256(&g_aes_hw256, g_pl, PAY, k, g_O); else aes_ctr_sw256(&g_aes_sw256, g_pl, PAY, k, g_O);
            hc += ff1c_splitmix64(fnv64(g_O, PAY) ^ k);
            if (bk) aes_gcm_enc_hw256(&g_aes_hw256, g_pl, PAY, k, g_O); else aes_gcm_enc_sw256(&g_aes_sw256, g_pl, PAY, k, g_O);
            hg += ff1c_splitmix64(fnv64(g_O, PAY + 16) ^ k);
        }
        all &= gate_item(bk ? "ctr_gcm256_hw_vs_x86" : "ctr_gcm256_sw_vs_x86", hc == FF1C_CHK_CTR256 && hg == FF1C_CHK_GCM256);
    }
    /* 주변장치 GCM 모드: McGrew–Viega 시험 사례 2(AES-128)·14(AES-256) — 키 0, IV 0^96, P = 0^128 */
    {
        static const uint8_t z[32] = {0};
        uint8_t o[32], c2[16], t2[16], c14[16], t14[16];
        hexbytes("0388dace60b6a392f328c2b971b2fe78", c2, 16); hexbytes("ab6e47d42cec13bdf53a67b21257bddf", t2, 16);
        hexbytes("cea7403d4d606b6e074ec5d3baf39d18", c14, 16); hexbytes("d0d1c8a799996bf0265b98b5d48ab919", t14, 16);
        aes_gcm_hwk zk;
        aes_gcm_hwk_init(&zk, z, 16u); aes_hw_load_gcm(&zk); memset(o, 0xAA, sizeof o); aes_gcm_enc_hwgcm(&zk, z, 16u, 0u, o);
        all &= gate_item("gcm_hwgcm128_testcase2", memcmp(o, c2, 16) == 0 && memcmp(o + 16, t2, 16) == 0);
        aes_gcm_hwk_init(&zk, z, 32u); aes_hw_load_gcm(&zk); memset(o, 0xAA, sizeof o); aes_gcm_enc_hwgcm(&zk, z, 16u, 0u, o);
        all &= gate_item("gcm_hwgcm256_testcase14", memcmp(o, c14, 16) == 0 && memcmp(o + 16, t14, 16) == 0);
    }
    /* 주변장치 GCM 모드: 측정 키로 x86 참조 요약값(P = 128, seq = k, k = 0..15) */
    for (int kb = 0; kb < 2; ++kb) {
        const aes_gcm_hwk *g = kb ? &g_gcmk256 : &g_gcmk128;
        aes_hw_load_gcm(g);
        uint64_t hg = 0;
        for (uint32_t k = 0; k < 16; ++k) {
            ff1c_payload(k, PAY, g_pl);
            aes_gcm_enc_hwgcm(g, g_pl, PAY, k, g_O);
            hg += ff1c_splitmix64(fnv64(g_O, PAY + 16) ^ k);
        }
        all &= gate_item(kb ? "gcm_hwgcm256_vs_x86" : "gcm_hwgcm128_vs_x86", hg == (kb ? FF1C_CHK_GCM256 : FF1C_CHK_GCM128));
    }
    /* AES-CMAC (2026-12-05): RFC 4493 예제 1–4(키 = KEY, 측정 키와 같다), SP 800-38B D.3 AES-256 예제, 서브키, x86 요약값 */
    {
        static const char MSG[] = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
        static const uint32_t LENS[4] = {0, 16, 40, 64};
        static const char *T128[4] = {"bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
                                      "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"};
        static const char *T256[4] = {"028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c",
                                      "aaf3d8f1de5640c232f5b169b9c911e6", "e1992190549f6ed5696a2c056c315410"};
        uint8_t m[64], k1[16], k2[16], want[16], tag[16];
        hexbytes(MSG, m, 64);
        /* AES-128: 측정에 쓰는 서브키(g_cm_sw, g_cm_hw) 그대로 */
        aes_hw_load_ecb(KEY, 16u);
        hexbytes("fbeed618357133667c85e08f7236a8de", k1, 16); hexbytes("f7ddac306ae266ccf90bc11ee46d513b", k2, 16);
        bool ok_s = !memcmp(g_cm_sw.K1, k1, 16) && !memcmp(g_cm_sw.K2, k2, 16);
        bool ok_h = !memcmp(g_cm_hw.K1, k1, 16) && !memcmp(g_cm_hw.K2, k2, 16);
        for (int i = 0; i < 4; ++i) {
            hexbytes(T128[i], want, 16);
            aes_cmac_sw(&g_aes_sw, &g_cm_sw, m, LENS[i], tag); ok_s &= !memcmp(tag, want, 16);
            aes_cmac_hw(&g_aes_hw, &g_cm_hw, m, LENS[i], tag); ok_h &= !memcmp(tag, want, 16);
        }
        all &= gate_item("cmac_sw_rfc4493_ex1-4", ok_s);
        all &= gate_item("cmac_hw_rfc4493_ex1-4", ok_h);
        /* AES-256: 예제 키로 서브키를 새로 만든다(주변장치에는 그 키를 잠시 넣음) */
        uint8_t kc[32];
        hexbytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", kc, 32);
        hexbytes("cad1ed03299eedac2e9a99808621502f", k1, 16); hexbytes("95a3da06533ddb585d3533010c42a0d9", k2, 16);
        aes256_sw as; aes256_sw_init(&as, kc);
        ff1c_cmac_sub ss, sh;
        aes_cmac_init_sw256(&ss, &as);
        aes_hw_load_ecb(kc, 32u);
        aes256_hw ah = {0};   /* 주변장치 블록 호출은 문맥을 읽지 않는다(키는 위에서 넣음) */
        aes_cmac_init_hw256(&sh, &ah);
        ok_s = !memcmp(ss.K1, k1, 16) && !memcmp(ss.K2, k2, 16);
        ok_h = !memcmp(sh.K1, k1, 16) && !memcmp(sh.K2, k2, 16);
        for (int i = 0; i < 4; ++i) {
            hexbytes(T256[i], want, 16);
            aes_cmac_sw256(&as, &ss, m, LENS[i], tag); ok_s &= !memcmp(tag, want, 16);
            aes_cmac_hw256(&ah, &sh, m, LENS[i], tag); ok_h &= !memcmp(tag, want, 16);
        }
        all &= gate_item("cmac256_sw_sp800_38b_d3", ok_s);
        all &= gate_item("cmac256_hw_sp800_38b_d3", ok_h);
        /* 측정 키·측정 입력(payload(k, 128), k = 0..15)의 x86 요약값: 128 B·120 B (AES-128), 128 B (AES-256) */
        for (int kb = 0; kb < 2; ++kb) {
            aes_hw_load_ecb(kb ? KEY256 : KEY, kb ? 32u : 16u);
            for (int bk = 0; bk < 2; ++bk) {
                uint64_t h = 0, h120 = 0;
                for (uint32_t k = 0; k < 16; ++k) {
                    ff1c_payload(k, PAY, g_pl);
                    if (!kb) {
                        if (bk) aes_cmac_hw(&g_aes_hw, &g_cm_hw, g_pl, PAY, tag); else aes_cmac_sw(&g_aes_sw, &g_cm_sw, g_pl, PAY, tag);
                        h += ff1c_splitmix64(fnv64(tag, 16) ^ k);
                        if (bk) aes_cmac_hw(&g_aes_hw, &g_cm_hw, g_pl, 120u, tag); else aes_cmac_sw(&g_aes_sw, &g_cm_sw, g_pl, 120u, tag);
                        h120 += ff1c_splitmix64(fnv64(tag, 16) ^ k);
                    } else {
                        if (bk) aes_cmac_hw256(&g_aes_hw256, &g_cm_hw256, g_pl, PAY, tag); else aes_cmac_sw256(&g_aes_sw256, &g_cm_sw256, g_pl, PAY, tag);
                        h += ff1c_splitmix64(fnv64(tag, 16) ^ k);
                    }
                }
                static const char *nm[2][2] = {{"cmac128_120_sw_vs_x86", "cmac128_120_hw_vs_x86"}, {"cmac256_sw_vs_x86", "cmac256_hw_vs_x86"}};
                all &= gate_item(nm[kb][bk], kb ? h == FF1C_CHK_CMAC256 : (h == FF1C_CHK_CMAC128 && h120 == FF1C_CHK_CMAC120_128));
            }
        }
    }
    aes_hw_load_ecb(KEY, 16u);   /* 기존 상태(ECB-128, 측정 키)로 */
    return all;
}

/* WIDE 게이트(gate() 뒤에): 데운 상태 WIDE 구성마다 k < 16 의 출력 요약값이 x86 값과 같은지. 기존 Dbit 는 gate() 가 본다 */
static bool gate_wide(void)
{
    bool all = true;
    char what[64];
    for (uint32_t c = 0; c < NCFGW; ++c) {
        const cfg_t *cf = &CFGW[c];
        if (!cf->nb || cf->cold) continue;
        hw_prepare(cf);
        g_nb = cf->nb;
        uint64_t chk = 0;
        for (uint32_t k = 0; k < 16u; ++k) { set_input(k, cf->kind); cf->fn(); chk += out_digest(k, cf); }
        char *p = put_str(what, "wide ");
        p = put_str(p, cf->name);
        p = put_str(p, " ");
        p = put_str(p, aes_name(cf));
        p = put_str(p, cf->tw == 4 ? " tw4" : " tw8");
        *p = 0;
        all = gate_item(what, chk == wide_want(cf->nb, cf->tw, 16u)) && all;
    }
    aes_hw_load_ecb(KEY, 16u);
    g_nb = 0;
    return all;
}

/* ---------------- 측정 ---------------- */
static uint32_t g_ovh;   /* 빈 호출 측정 구간 비용(최솟값) */

static uint32_t time_one(void (*fn)(void), bool cold)
{
    if (cold) {
        SCB_CleanInvalidateDCache();
        SCB_InvalidateICache();
    }
    __DSB();
    __ISB();
    uint32_t t0 = DWT->CYCCNT;
    fn();
    uint32_t t1 = DWT->CYCCNT;
    return t1 - t0;
}
static void calibrate(void)
{
    uint32_t mn = 0xFFFFFFFFu;
    __disable_irq();
    for (uint32_t i = 0; i < 2000u; ++i) {
        uint32_t v = time_one(f_empty, false);
        if (v < mn) mn = v;
    }
    __enable_irq();
    g_ovh = mn;
    char *p = put_str(g_line, "OVH");
    p = kv(p, "empty_call_min_cycles", mn);
    put_str(p, "\n");
    say(g_line);
}

static uint64_t g_res_sum[NRES];
static uint32_t g_res_n[NRES], g_res_p99[NRES], g_res_max[NRES];
static uint64_t g_res_chk[NRES];

static void run_cfg(const cfg_t *c, uint32_t ci, uint32_t order_idx, uint32_t ncfg, uint32_t divisor)
{
    hw_prepare(c);   /* 주변장치 모드·키(측정 구간 밖) */
    g_nb = c->nb;    /* WIDE 입력의 비트 수(기존 구성은 0) */
    const uint32_t N = (c->cold ? N_COLD : N_WARM) / divisor, W = WARMUP / divisor;
    st_t s;
    char nm[48], *p;

    /* 사전 실행 → 히스토그램 시작값과 칸 너비 */
    uint32_t pmin = 0xFFFFFFFFu, pmax = 0;
    __disable_irq();
    for (uint32_t j = 0; j < PREPASS; ++j) {
        set_input(N + W + j, c->kind);
        uint32_t v = time_one(c->fn, c->cold) - g_ovh;
        if (v < pmin) pmin = v;
        if (v > pmax) pmax = v;
    }
    __enable_irq();
    uint32_t base = pmin > 1024u ? pmin - 1024u : 0u, w = 1;
    while ((pmax - base) / w >= HB / 4u) w <<= 1;
    st_reset(&s, base, w);

    /* 워밍업(데운 상태 구성만 의미가 있지만 모든 구성에 같은 절차) */
    for (uint32_t j = 0; j < W; ++j) {
        set_input(N + j, c->kind);
        c->fn();
    }
    const uint32_t a0 = ff1c_alloc_count;
    uint64_t chk = 0;
    leds_set(true, (order_idx & 1u) != 0);
    __disable_irq();
    for (uint32_t k = 0; k < N; ++k) {
        set_input(k, c->kind);
        uint32_t v = time_one(c->fn, c->cold) - g_ovh;
        st_add(&s, v, k);
        chk += out_digest(k, c);
    }
    __enable_irq();
    leds_set(false, (order_idx & 1u) != 0);
    const uint32_t allocs = ff1c_alloc_count - a0;

    /* 출력 대조: FF1·CMAC 은 x86 참조 요약값, CTR·GCM 은 같은 실행의 sw/hw 끼리(끝에서) */
    bool chk_ok = true;
    if (is_cmac(c) && divisor == 1) {
        chk_ok = chk == cmac_want(c, N);
        if (!chk_ok) g_mismatch++;
    }
    if (c->nb && divisor == 1) {
        chk_ok = chk == wide_want(c->nb, c->tw, N);
        if (!chk_ok) g_mismatch++;
    }
    if (is_grid(c) && (divisor == 1 || divisor == 50)) {   /* GRID: k < 100,000 (GRID) 또는 k < 2,000 (QUICKG) */
        chk_ok = chk == (divisor == 1 ? FF1C_GRID[g_gpt].chk100k : FF1C_GRID[g_gpt].chk2k);
        if (!chk_ok) g_mismatch++;
    }
    if (c->kind != K_PAY && !c->nb && !is_grid(c) && divisor == 1) {
        uint64_t want = c->kb256 ? (c->tw ? (c->cold ? FF1C_CHK256_TW8_10K : FF1C_CHK256_TW8_100K) : (c->cold ? FF1C_CHK256_TW0_10K : FF1C_CHK256_TW0_100K))
                                 : (c->tw ? (c->cold ? FF1C_CHK_TW8_10K : FF1C_CHK_TW8_100K) : (c->cold ? FF1C_CHK_TW0_10K : FF1C_CHK_TW0_100K));
        chk_ok = chk == want;
        if (!chk_ok) g_mismatch++;
    }
    g_res_chk[ci] = chk;

    set_input(1u, c->kind);
    uint32_t stk = stack_probe(c->fn);

    qsort(ovv, ovn, sizeof ovv[0], cmp_u32);
    uint32_t p50 = st_at(&s, s.n / 2), p90 = st_at(&s, (uint32_t)((uint64_t)s.n * 90u / 100u)),
             p99 = st_at(&s, (uint32_t)((uint64_t)s.n * 99u / 100u)), p999 = st_at(&s, (uint32_t)((uint64_t)s.n * 999u / 1000u)),
             p9999 = st_at(&s, (uint32_t)((uint64_t)s.n * 9999u / 10000u));
    g_res_sum[ci] = s.sum; g_res_n[ci] = s.n; g_res_p99[ci] = p99; g_res_max[ci] = s.max;

    p = put_str(g_line, "RES");
    p = kv(p, "run", g_run);
    p = put_str(p, " opt=" BUILD_OPT " cfg=");
    p = put_str(p, c->name);
    p = put_str(p, " aes=");
    p = put_str(p, aes_name(c));
    p = kv(p, "tw", c->tw);
    p = put_str(p, c->cold ? " cache=cold" : " cache=warm");
    p = kv(p, "n", s.n); p = kv(p, "w", s.w); p = kv(p, "sum", s.sum); p = kv(p, "sumsq", s.sumsq);
    p = kv(p, "min", s.min); p = kv(p, "p50", p50); p = kv(p, "p90", p90); p = kv(p, "p99", p99);
    p = kv(p, "p999", p999); p = kv(p, "p9999", p9999); p = kv(p, "max", s.max);
    p = kv(p, "ovf", ovn); p = kv(p, "lost", ov_lost);
    p = put_str(p, " top=");
    for (int j = 0; j < 8 && j < (int)s.n; ++j) {
        if (j) *p++ = ',';
        p = put_dec(p, s.topv[j]);
        *p++ = '@';
        p = put_dec(p, s.topk[j]);
    }
    p = kv(p, "allocs", allocs);
    p = kv(p, "stack", stk);
    p = put_str(p, (c->kind == K_PAY && !is_cmac(c)) ? " chk=later" : (chk_ok ? " chk=ok" : " chk=BAD"));
    put_str(p, "\n");
    say(g_line);

    p = put_str(nm, c->name);
    p = put_str(p, ".");
    p = put_str(p, aes_name(c));
    p = put_str(p, c->tw ? ".t8" : ".t0");
    p = put_str(p, c->cold ? ".cold " : ".warm ");
    put_str(p, BUILD_OPT);
    screen_a(nm, order_idx + 1u, ncfg, &s, p99);
}

static uint32_t xs32(uint32_t *st)
{
    uint32_t x = *st;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return *st = x;
}

static void do_run(uint32_t r, uint32_t divisor, const cfg_t *T, uint32_t NT, int set)   /* set: 0 RUN, 1 EXT, 2 WIDE */
{
    char *p;
    g_run = r;
    g_mismatch = 0;
    g_rtt0 = rtt_read();
    p = put_str(g_line, "BEGIN");
    p = kv(p, "run", r);
    p = kv(p, "divisor", divisor);
    p = kv(p, "ncfg", NT);
    p = put_str(p, set == 1 ? " set=EXT" : (set == 2 ? " set=WIDE" : " set=RUN"));
    put_str(p, " opt=" BUILD_OPT "\n");
    say(g_line);
    bool gok = gate();
    if (set == 1) gok = gate_ext() && gok;
    if (set == 2) gok = gate_wide() && gok;
    if (!gok) {
        g_mismatch++;
        say("END gate=FAIL\n");
        oled_clear(); oled_text(0, "FF1 BENCH  GATE FAIL"); oled_flush();
        return;
    }
    calibrate();
    uint32_t order[NRES];
    for (uint32_t i = 0; i < NT; ++i) order[i] = i;
    uint32_t st = 0x9E3779B9u ^ (r * 2654435761u);
    if (!st) st = 1;
    for (uint32_t i = NT - 1; i > 0; --i) {   /* Fisher–Yates */
        uint32_t j = xs32(&st) % (i + 1u);
        uint32_t t = order[i]; order[i] = order[j]; order[j] = t;
    }
    for (uint32_t i = 0; i < NT; ++i) run_cfg(&T[order[i]], order[i], i, NT, divisor);
    aes_hw_load_ecb(KEY, 16u);   /* 기존 상태로 */
    /* CTR·GCM: 같은 실행에서 같은 키 크기·캐시 상태의 백엔드끼리(sw, hw, hwgcm) 출력 요약값이 같아야 한다 */
    for (uint32_t i = 0; i < NT; ++i)
        for (uint32_t j = i + 1; j < NT; ++j)
            if (T[i].kind == K_PAY && T[j].kind == K_PAY && !strcmp(T[i].name, T[j].name) &&
                T[i].cold == T[j].cold && T[i].kb256 == T[j].kb256 && g_res_chk[i] != g_res_chk[j])
                g_mismatch++;
    p = put_str(g_line, "END");
    p = kv(p, "run", r);
    p = kv(p, "mismatch", g_mismatch);
    p = kv(p, "elapsed_s", elapsed_s());
    put_str(p, "\n");
    say(g_line);
    for (uint32_t i = 0; i < NT; ++i)
        if (!strcmp(T[i].name, "D") && !T[i].hw && !T[i].kb256 && T[i].tw == 8 && !T[i].cold)
            screen_b(g_res_sum[i], g_res_n[i], g_res_p99[i], g_res_max[i]);
}

/* ---------------- GRID: radix·n 스윕 (2026-12-15) ---------------- */
#define GT_MAX 12u
static cfg_t g_GT[GT_MAX];
static char g_gname[GT_MAX][24];
static uint32_t g_gnt;
static void gt_add(const char *base, uint8_t kind, uint8_t hw, void (*fn)(void))
{
    char *p = put_str(g_gname[g_gnt], base);
    p = put_str(p, "_r");
    p = put_dec(p, g_gr);
    p = put_str(p, "n");
    put_dec(p, g_gn);
    cfg_t c = {g_gname[g_gnt], kind, hw, 8, 0, fn, hw ? "hw" : "sw", 0, hw ? HWM_ECB128 : HWM_DEFAULT, 0};
    g_GT[g_gnt++] = c;
}
/* 점 pi 의 세션을 만들고(주변장치 ECB-128 상태에서) 잴 구성 표 g_GT 를 채운다. 초기화 성공 여부가 점 표의 cfg 비트와 같으면 true.
 * 부르기 전에 ff1c_arena_mark(), 점이 끝나면 ff1c_arena_release() 로 GMP 작업 공간을 되돌린다 */
static bool grid_setup(uint32_t pi)
{
    const ff1c_grid_pt *P = &FF1C_GRID[pi];
    const uint32_t r = P->radix, n = P->n, t = 8u;
    g_gr = r; g_gn = n; g_gpt = pi; g_gnt = 0;
    aes_hw_load_ecb(KEY, 16u);
    bool ok = true;
    uint32_t have = 0;
    ok &= ff1_mpws_init(&G_ws, r, n) == FF1C_OK;
    ok &= ff1_Y_init_sw(&G_Ysw, &G_ws, &g_aes_sw, r, n, t) == FF1C_OK;
    ok &= ff1_Y_init_hw(&G_Yhw, &G_ws, &g_aes_hw, r, n, t) == FF1C_OK;
    int es, eh;
    es = ff1_D_init_sw(&G_Dsw, &g_aes_sw, r, n, t); eh = ff1_D_init_hw(&G_Dhw, &g_aes_hw, r, n, t);
    ok &= (es == 0) == (eh == 0); if (!es && !eh) have |= 1u;
    es = ff1_D32_init_sw(&G_D32sw, &g_aes_sw, r, n, t); eh = ff1_D32_init_hw(&G_D32hw, &g_aes_hw, r, n, t);
    ok &= (es == 0) == (eh == 0); if (!es && !eh) have |= 2u;
    if (r == 2u) {
        es = ff1_Dbit_init_sw(&G_Dbsw, &g_aes_sw, n, t); eh = ff1_Dbit_init_hw(&G_Dbhw, &g_aes_hw, n, t);
        ok &= (es == 0) == (eh == 0); if (!es && !eh) have |= 4u;
        es = ff1_Dbit64_init_sw(&G_Db64sw, &g_aes_sw, n, t); eh = ff1_Dbit64_init_hw(&G_Db64hw, &g_aes_hw, n, t);
        ok &= (es == 0) == (eh == 0); if (!es && !eh) have |= 8u;
    }
    if (P->cfg & 16u) {   /* C 는 법 > 2^56 의 점에서만 잰다(점 표가 정함) */
        ok &= ff1_C_init_sw(&G_Csw, &G_ws, &g_aes_sw, r, n, t) == FF1C_OK;
        ok &= ff1_C_init_hw(&G_Chw, &G_ws, &g_aes_hw, r, n, t) == FF1C_OK;
        have |= 16u;
    }
    ok &= have == P->cfg;
#ifdef FF1C_YK
    if (g_ykmode) {
        ok &= ff1_Yk_init_sw(&G_Yksw, &G_ws, &g_aes_sw, r, n, t) == FF1C_OK;
        ok &= ff1_Yk_init_hw(&G_Ykhw, &G_ws, &g_aes_hw, r, n, t) == FF1C_OK;
        gt_add("Y", K_GD, 0, f_GY_sw); gt_add("Y", K_GD, 1, f_GY_hw);
        gt_add("Yk", K_GD, 0, f_GYk_sw); gt_add("Yk", K_GD, 1, f_GYk_hw);
        if (have & 1u) { gt_add("D", K_GD, 0, f_GD_sw); gt_add("D", K_GD, 1, f_GD_hw); }
        return ok;
    }
#endif
    gt_add("Y", K_GD, 0, f_GY_sw); gt_add("Y", K_GD, 1, f_GY_hw);
    if (have & 1u) { gt_add("D", K_GD, 0, f_GD_sw); gt_add("D", K_GD, 1, f_GD_hw); }
    if (have & 2u) { gt_add("D32", K_GD, 0, f_GD32_sw); gt_add("D32", K_GD, 1, f_GD32_hw); }
    if (have & 4u) { gt_add("Dbit", K_GB, 0, f_GDb_sw); gt_add("Dbit", K_GB, 1, f_GDb_hw); }
    if (have & 8u) { gt_add("Dbit64", K_GB64, 0, f_GDb64_sw); gt_add("Dbit64", K_GB64, 1, f_GDb64_hw); }
    if (have & 16u) { gt_add("C", K_GD, 0, f_GC_sw); gt_add("C", K_GD, 1, f_GC_hw); }
    return ok;
}
/* GRID 게이트(gate() 뒤에): 모든 점에서 초기화와, 구성마다 k < 16 요약값이 x86 값과 같은지 */
static bool gate_grid(void)
{
    bool all = true;
    char what[64], *p;
    for (uint32_t pi = 0; pi < FF1C_GRID_NPT; ++pi) {
        const size_t mark = ff1c_arena_mark();
        const bool ok = grid_setup(pi);
        p = put_str(what, "grid r");
        p = put_dec(p, g_gr);
        p = put_str(p, " n");
        p = put_dec(p, g_gn);
        put_str(p, " init");
        all = gate_item(what, ok) && all;
        for (uint32_t c = 0; ok && c < g_gnt; ++c) {
            const cfg_t *cf = &g_GT[c];
            hw_prepare(cf);
            uint64_t chk = 0;
            for (uint32_t k = 0; k < 16u; ++k) { set_input(k, cf->kind); cf->fn(); chk += out_digest(k, cf); }
            p = put_str(what, "grid ");
            p = put_str(p, cf->name);
            p = put_str(p, " ");
            put_str(p, aes_name(cf));
            all = gate_item(what, chk == FF1C_GRID[pi].chk16) && all;
        }
        ff1c_arena_release(mark);
    }
    aes_hw_load_ecb(KEY, 16u);
    return all;
}
static void do_grid(uint32_t r, uint32_t divisor)
{
    char *p;
    g_run = r;
    g_mismatch = 0;
    g_rtt0 = rtt_read();
    p = put_str(g_line, "BEGIN");
    p = kv(p, "run", r);
    p = kv(p, "divisor", divisor);
    p = kv(p, "ncfg", FF1C_GRID_NPT);
#ifdef FF1C_YK
    put_str(p, g_ykmode ? " set=YK opt=" BUILD_OPT "\n" : " set=GRID opt=" BUILD_OPT "\n");
#else
    put_str(p, " set=GRID opt=" BUILD_OPT "\n");
#endif
    say(g_line);
    bool gok = gate();
    gok = gate_grid() && gok;
    if (!gok) {
        g_mismatch++;
        say("END gate=FAIL\n");
        oled_clear(); oled_text(0, "FF1 BENCH  GATE FAIL"); oled_flush();
        return;
    }
    calibrate();
    for (uint32_t pi = 0; pi < FF1C_GRID_NPT; ++pi) {
        const size_t mark = ff1c_arena_mark();
        if (!grid_setup(pi)) { g_mismatch++; ff1c_arena_release(mark); continue; }   /* 게이트를 지났으면 일어나지 않는다 */
        uint32_t order[GT_MAX];
        for (uint32_t i = 0; i < g_gnt; ++i) order[i] = i;
        uint32_t st = 0x9E3779B9u ^ (r * 2654435761u) ^ (pi * 0x85EBCA6Bu);
        if (!st) st = 1;
        for (uint32_t i = g_gnt - 1; i > 0; --i) {   /* Fisher–Yates */
            uint32_t j = xs32(&st) % (i + 1u);
            uint32_t t = order[i]; order[i] = order[j]; order[j] = t;
        }
        for (uint32_t i = 0; i < g_gnt; ++i) run_cfg(&g_GT[order[i]], order[i], i, g_gnt, divisor);
        ff1c_arena_release(mark);
    }
    aes_hw_load_ecb(KEY, 16u);
    p = put_str(g_line, "END");
    p = kv(p, "run", r);
    p = kv(p, "mismatch", g_mismatch);
    p = kv(p, "elapsed_s", elapsed_s());
    put_str(p, "\n");
    say(g_line);
}

/* ---------------- 2^27 전수 (D·D32·Dbit) ---------------- */
static void do_sweep(const char *cfg, bool hw, uint32_t tw)
{
    void (*fn)(void) = 0;
    uint8_t kind = K_DIG;
    for (uint32_t i = 0; i < NCFG; ++i)
        if (!strcmp(CFGS[i].name, cfg) && CFGS[i].hw == hw && CFGS[i].tw == tw && !CFGS[i].cold) { fn = CFGS[i].fn; kind = CFGS[i].kind; }
    if (!fn || kind == K_PAY || (strcmp(cfg, "D") && strcmp(cfg, "D32") && strcmp(cfg, "Dbit"))) { say("SWEEP unsupported cfg\n"); return; }
    static const uint8_t TWFIX[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    memcpy(g_tw, TWFIX, 8);
    aes_hw_load_ecb(KEY, 16u);   /* SWEEP 은 기존 표(ECB-128)만 쓴다 */
    g_rtt0 = rtt_read();
    uint64_t digest = 0;
    uint32_t mx = 0, mx_x = 0, cwmx = 0, cwmx_x = 0, cwn[5] = {0, 0, 0, 0, 0};
    char *p;
    for (uint32_t x = 0; x < (1u << 27); ++x) {
        g_x = x;
        if (kind == K_DIG) ff1c_bits_to_digits(x, 27, g_X);
        __disable_irq();
        uint32_t v = time_one(fn, false) - g_ovh;
        __enable_irq();
        uint32_t y = kind == K_BIT ? g_y : ff1c_digits_to_bits(g_Y, 27);
        digest += ff1c_splitmix64(((uint64_t)x << 27) | y);
        if (v > mx) { mx = v; mx_x = x; }
        uint32_t apid = x >> 16;
        if (apid != 0u && apid != 2047u) {        /* 유효한 평문만 cycle-walking */
            uint32_t calls = 1, tot = v;
            while ((y >> 16) == 0u || (y >> 16) == 2047u) {
                g_x = y;
                if (kind == K_DIG) ff1c_bits_to_digits(y, 27, g_X);
                __disable_irq();
                tot += time_one(fn, false) - g_ovh;
                __enable_irq();
                y = kind == K_BIT ? g_y : ff1c_digits_to_bits(g_Y, 27);
                ++calls;
            }
            cwn[calls < 5 ? calls - 1 : 4]++;
            if (tot > cwmx) { cwmx = tot; cwmx_x = x; }
        }
        if ((x & 0xFFFFFu) == 0xFFFFFu) {
            p = put_str(g_line, "SWEEP_PROGRESS");
            p = kv(p, "done", x + 1u);
            p = kv(p, "max", mx);
            p = kv(p, "elapsed_s", elapsed_s());
            put_str(p, "\n");
            say(g_line);
        }
    }
    p = put_str(g_line, "SWEEP_DONE cfg=");
    p = put_str(p, cfg);
    p = put_str(p, hw ? " aes=hw" : " aes=sw");
    p = kv(p, "tw", tw);
    p = put_str(p, " digest=0x");
    p = put_hex(p, (uint32_t)(digest >> 32), 8);
    p = put_hex(p, (uint32_t)digest, 8);
    uint64_t want = tw ? FF1C_FULL_TWFIX : FF1C_FULL_TW0;
    p = put_str(p, digest == want ? " digest_ok=1" : " digest_ok=0");
    p = kv(p, "max_first", mx); p = kv(p, "max_first_x", mx_x);
    p = kv(p, "cw_max_total", cwmx); p = kv(p, "cw_max_x", cwmx_x);
    p = kv(p, "cw1", cwn[0]); p = kv(p, "cw2", cwn[1]); p = kv(p, "cw3", cwn[2]); p = kv(p, "cw4", cwn[3]); p = kv(p, "cw5plus", cwn[4]);
    p = kv(p, "elapsed_s", elapsed_s());
    put_str(p, "\n");
    say(g_line);
}

/* ---------------- 전류 측정용 반복 (2026-12-02, 결정 8 패킷당 에너지, WP1_DESIGN.md) ----------------
 * LOOP <cfg> <aes> <secs>: CFGX 의 데운 구성 하나(FF1 은 트윅 8 B)를 secs 초 동안 끝없이 돌린다.
 *   입력은 FF1 이면 radix 2 벡터 16 개, CTR·GCM 이면 페이로드 k = 0..15 를 미리 만들어 두고 호출마다 전역 입력으로 복사한다.
 *   반복 뒤 16 개 출력을 기대값과 대조해 chk 를 낸다.
 * LOOP idle spin <secs>: 빈 함수 호출 반복(CPU 동작, 기준 1).  LOOP idle wfi <secs>: SysTick 1 ms 로 깨는 WFI 수면(기준 2).
 * 반복 중에는 인터럽트를 끄고 약 10 ms 배치 사이에만 RTT 로 경과 시간을 본다.
 * 반복 전에 LED 를 끄고, OLED 를 검은 화면으로 두고, UART 송신을 비운다(측정 중 다른 활동의 전류를 같게). */
#define RING 16u
static uint32_t r_X[RING][27], r_x[RING], r_y[RING], r_k[RING];
static uint8_t r_tw[RING][8], r_pl[RING][PAY];

static inline void ring_load(uint32_t i, uint8_t kind)
{
    g_k = r_k[i];
    if (kind == K_PAY) { memcpy(g_pl, r_pl[i], PAY); return; }
    memcpy(g_tw, r_tw[i], 8);
    if (kind == K_DIG) memcpy(g_X, r_X[i], sizeof g_X);
    else g_x = r_x[i];
}

static void do_loop(const char *cfg, const char *aes, uint32_t secs)
{
    const bool idle = !strcmp(cfg, "idle");
    const bool wfi = idle && !strcmp(aes, "wfi");
    const cfg_t *c = 0;
    if (!idle)
        for (uint32_t i = 0; i < NCFGX; ++i) {
            const cfg_t *t = &CFGX[i];
            if (!t->cold && !strcmp(t->name, cfg) && !strcmp(aes_name(t), aes) && (t->kind == K_PAY || t->tw == 8)) { c = t; break; }
        }
    if ((!idle && !c) || (idle && !wfi && strcmp(aes, "spin")) || secs < 1u || secs > 3600u) {
        say("ERR LOOP usage: LOOP <cfg> <aes> <secs 1..3600> | LOOP idle <spin|wfi> <secs>\n");
        return;
    }
    void (*fn)(void) = f_empty;
    uint8_t kind = K_BIT;
    if (c) {
        fn = c->fn;
        kind = c->kind;
        hw_prepare(c);   /* 주변장치 모드·키 */
        const uint32_t (*V)[3] = c->kb256 ? ff1c_vec256_tw8 : ff1c_vec_tw8;
        for (uint32_t i = 0; i < RING; ++i) {
            if (kind == K_PAY) { r_k[i] = i; ff1c_payload(i, PAY, r_pl[i]); continue; }
            r_k[i] = V[i][0];
            ff1c_tweak8(V[i][0], r_tw[i]);
            r_x[i] = V[i][1];
            r_y[i] = V[i][2];
            ff1c_bits_to_digits(V[i][1], 27, r_X[i]);
        }
    }
    /* 배치 크기: 약 10 ms (DWT 는 32 비트라 배치 하나가 14 s 를 넘으면 안 된다) */
    uint32_t per = 1, batch = 1;
    if (!wfi) {
        __disable_irq();
        const uint32_t t0 = DWT->CYCCNT;
        for (uint32_t j = 0; j < 64u; ++j) { if (c) ring_load(j & (RING - 1u), kind); fn(); }
        per = (DWT->CYCCNT - t0) / 64u;
        __enable_irq();
        if (!per) per = 1;
        batch = g_cps / 100u / per;
        if (!batch) batch = 1;
    }
    char *p = put_str(g_line, "LOOP_BEGIN cfg=");
    p = put_str(p, cfg);
    p = put_str(p, " aes=");
    p = put_str(p, aes);
    p = kv(p, "tw", (c && c->kind != K_PAY) ? 8u : 0u);
    p = kv(p, "secs", secs);
    p = kv(p, "batch", batch);
    p = kv(p, "cycles_per_call_est", per);
    put_str(p, " opt=" BUILD_OPT " src=" SRC_HASH "\n");
    say(g_line);
    leds_set(false, false);
    oled_clear();
    oled_flush();
    uart_flush();

    const uint32_t r0 = rtt_read(), lim = secs * 1024u;
    uint64_t cyc = 0, iters = 0;
    uint32_t idx = 0;
    if (wfi) {
        SysTick->LOAD = CPU_HZ / 1000u - 1u;
        SysTick->VAL = 0;
        __disable_irq();   /* 처리기는 돌리지 않고 대기 상태로만 깨운다 */
        SysTick->CTRL = SysTick_CTRL_CLKSOURCE_Msk | SysTick_CTRL_TICKINT_Msk | SysTick_CTRL_ENABLE_Msk;
        while (rtt_read() - r0 < lim) {
            __DSB();
            __WFI();
            SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
            ++iters;
        }
        SysTick->CTRL = 0;
        SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
        __enable_irq();
    } else {
        while (rtt_read() - r0 < lim) {
            __disable_irq();
            const uint32_t t0 = DWT->CYCCNT;
            if (c)
                for (uint32_t j = 0; j < batch; ++j) { ring_load(idx, kind); idx = (idx + 1u) & (RING - 1u); fn(); }
            else
                for (uint32_t j = 0; j < batch; ++j) fn();
            cyc += DWT->CYCCNT - t0;
            __enable_irq();
            iters += batch;
        }
    }
    const uint32_t rt = rtt_read() - r0;

    /* 출력 대조(측정 뒤) */
    const char *chk = "na";
    if (c) {
        uint32_t bad = 0;
        if (kind == K_PAY) {
            const bool g = c->name[0] == 'g';
            uint64_t h = 0;
            for (uint32_t i = 0; i < RING; ++i) { ring_load(i, kind); fn(); h += ff1c_splitmix64(fnv64(g_O, pay_out_len(c)) ^ i); }
            bad = h != (is_cmac(c) ? cmac_want(c, RING) : g ? (c->kb256 ? FF1C_CHK_GCM256 : FF1C_CHK_GCM128) : (c->kb256 ? FF1C_CHK_CTR256 : FF1C_CHK_CTR128));
        } else {
            for (uint32_t i = 0; i < RING; ++i) {
                ring_load(i, kind);
                memset(g_Y, 0xFF, sizeof g_Y);
                g_y = 0xFFFFFFFFu;
                fn();
                bad += (kind == K_BIT ? g_y : ff1c_digits_to_bits(g_Y, 27)) != r_y[i];
            }
        }
        chk = bad ? "BAD" : "ok";
        aes_hw_load_ecb(KEY, 16u);   /* 기존 상태로 */
    }
    p = put_str(g_line, "LOOP_DONE cfg=");
    p = put_str(p, cfg);
    p = put_str(p, " aes=");
    p = put_str(p, aes);
    p = kv(p, "tw", (c && c->kind != K_PAY) ? 8u : 0u);
    p = kv(p, "secs", secs);
    p = kv(p, "iters", iters);
    p = kv(p, "cycles", cyc);
    p = kv(p, "rtt_ticks", rt);
    p = put_str(p, " us_per_call=");
    p = (!wfi && iters) ? put_fix(p, cyc * 1000000ull / g_cps, iters, 4) : put_str(p, "na");
    p = put_str(p, " chk=");
    p = put_str(p, chk);
    put_str(p, "\n");
    say(g_line);
}

/* ---------------- 시작 ---------------- */
static void env_print(void)
{
    char *p;
    say("ENV fw=fw_bench build=" BUILD_DATE " opt=" BUILD_OPT " src=" SRC_HASH " gcc=" __VERSION__ " gmp=");
    say(gmp_version);
    say("\n");
    uint32_t cidr = CHIPID_REGS->CHIPID_CIDR, cpuid = SCB->CPUID;
    p = put_str(g_line, "ENV cidr=0x");
    p = put_hex(p, cidr, 8);
    p = put_str(p, " exid=0x");
    p = put_hex(p, CHIPID_REGS->CHIPID_EXID, 8);
    p = put_str(p, " cpuid=0x");
    p = put_hex(p, cpuid, 8);
    p = put_str(p, (cidr == EXPECT_CIDR && cpuid == EXPECT_CPUID) ? " chip=ATSAMV71Q21B_r1p1" : " chip=UNEXPECTED");
    p = put_str(p, " pllar=0x");
    p = put_hex(p, PMC_REGS->CKGR_PLLAR, 8);
    p = put_str(p, " mckr=0x");
    p = put_hex(p, PMC_REGS->PMC_MCKR, 8);
    p = put_str(p, " fmr=0x");
    p = put_hex(p, EFC_REGS->EEFC_FMR, 8);
    p = put_str(p, " ccr=0x");
    p = put_hex(p, SCB->CCR, 8);
    put_str(p, "\n");
    say(g_line);
    bool x32 = false;
    g_cps = measure_cycles_per_s(&x32);
    p = put_str(g_line, "ENV");
    p = kv(p, "cps", g_cps);
    p = put_str(p, x32 ? " ref=xtal32k" : " ref=slowRC");
    p = kv(p, "N_warm", N_WARM); p = kv(p, "N_cold", N_COLD); p = kv(p, "warmup", WARMUP);
    p = kv(p, "gmp_arena_bytes", ff1c_alloc_bytes);
    p = kv(p, "gmp_ws_bits", g_ws.bits);
    p = kv(p, "sizeof_D", sizeof(ff1_D)); p = kv(p, "sizeof_D32", sizeof(ff1_D32)); p = kv(p, "sizeof_Dbit", sizeof(ff1_Dbit));
    p = kv(p, "sizeof_mpsess", sizeof(ff1_mpsess)); p = kv(p, "sizeof_mpws", sizeof(ff1_mpws));
    p = kv(p, "sizeof_aes_sw", sizeof(aes128_sw));
    p = kv(p, "sizeof_aes_sw256", sizeof(aes256_sw));
    put_str(p, "\n");
    say(g_line);
}

static bool engines_init(void)
{
    ff1c_alloc_install();
    aes128_sw_init(&g_aes_sw, KEY);
    aes128_hw_init(&g_aes_hw, KEY);
    int e = 0;
    e |= ff1_mpws_init(&g_ws, 2, 27);
    e |= ff1_mpws_init(&g_ws_kat, 36, 32);
    for (int i = 0; i < 2; ++i) {
        uint32_t t = i ? 8u : 0u;
        e |= ff1_D_init_sw(&Dsw[i], &g_aes_sw, 2, 27, t);
        e |= ff1_D_init_hw(&Dhw[i], &g_aes_hw, 2, 27, t);
        e |= ff1_D32_init_sw(&D32sw[i], &g_aes_sw, 2, 27, t);
        e |= ff1_D32_init_hw(&D32hw[i], &g_aes_hw, 2, 27, t);
        e |= ff1_Dbit_init_sw(&Dbsw[i], &g_aes_sw, 27, t);
        e |= ff1_Dbit_init_hw(&Dbhw[i], &g_aes_hw, 27, t);
        e |= ff1_C_init_sw(&Csw[i], &g_ws, &g_aes_sw, 2, 27, t);
        e |= ff1_C_init_hw(&Chw[i], &g_ws, &g_aes_hw, 2, 27, t);
        e |= ff1_Y_init_sw(&Ysw[i], &g_ws, &g_aes_sw, 2, 27, t);
        e |= ff1_Y_init_hw(&Yhw[i], &g_ws, &g_aes_hw, 2, 27, t);
    }
    aes_cmac_init_sw(&g_cm_sw, &g_aes_sw);
    aes_cmac_init_hw(&g_cm_hw, &g_aes_hw);   /* 주변장치는 아직 ECB-128(측정 키) */
    /* AES-256: 주변장치를 ECB-256 으로 바꾼 뒤 hw256 세션을 만든다(state_P 를 그 키로 계산) */
    aes256_sw_init(&g_aes_sw256, KEY256);
    aes256_hw_init(&g_aes_hw256, KEY256);
    for (int i = 0; i < 2; ++i) {
        uint32_t t = i ? 8u : 0u;
        e |= ff1_D_init_sw256(&Dsw256[i], &g_aes_sw256, 2, 27, t);
        e |= ff1_D_init_hw256(&Dhw256[i], &g_aes_hw256, 2, 27, t);
        e |= ff1_D32_init_sw256(&D32sw256[i], &g_aes_sw256, 2, 27, t);
        e |= ff1_D32_init_hw256(&D32hw256[i], &g_aes_hw256, 2, 27, t);
        e |= ff1_Dbit_init_sw256(&Dbsw256[i], &g_aes_sw256, 27, t);
        e |= ff1_Dbit_init_hw256(&Dbhw256[i], &g_aes_hw256, 27, t);
        e |= ff1_C_init_sw256(&Csw256[i], &g_ws, &g_aes_sw256, 2, 27, t);
        e |= ff1_C_init_hw256(&Chw256[i], &g_ws, &g_aes_hw256, 2, 27, t);
        e |= ff1_Y_init_sw256(&Ysw256[i], &g_ws, &g_aes_sw256, 2, 27, t);
        e |= ff1_Y_init_hw256(&Yhw256[i], &g_ws, &g_aes_hw256, 2, 27, t);
    }
    aes_cmac_init_sw256(&g_cm_sw256, &g_aes_sw256);
    aes_cmac_init_hw256(&g_cm_hw256, &g_aes_hw256);   /* 주변장치는 ECB-256(KEY256) */
    aes_gcm_hwk_init(&g_gcmk128, KEY, 16u);
    aes_gcm_hwk_init(&g_gcmk256, KEY256, 32u);
    aes_hw_load_ecb(KEY, 16u);   /* 기존 구성이 기대하는 상태(ECB-128) */
    /* WIDE 세션(2026-12-06): 주변장치가 ECB-128(측정 키)인 지금 만든다 */
    e |= ff1_mpws_init(&g_wsw[0], 2, 41);
    e |= ff1_mpws_init(&g_wsw[1], 2, 57);
    static const uint32_t WN[3] = {27u, 41u, 57u};
    for (int a = 0; a < 3; ++a)
        for (int b = 0; b < 2; ++b) {
            e |= ff1_Dbit64_init_sw(&W_Db64sw[a][b], &g_aes_sw, WN[a], b ? 8u : 4u);
            e |= ff1_Dbit64_init_hw(&W_Db64hw[a][b], &g_aes_hw, WN[a], b ? 8u : 4u);
        }
    for (int a = 0; a < 2; ++a) {
        e |= ff1_D_init_sw(&W_Dsw[a], &g_aes_sw, 2, WN[a + 1], 8u);
        e |= ff1_D_init_hw(&W_Dhw[a], &g_aes_hw, 2, WN[a + 1], 8u);
        e |= ff1_Y_init_sw(&W_Ysw[a], &g_wsw[a], &g_aes_sw, 2, WN[a + 1], 8u);
        e |= ff1_Y_init_hw(&W_Yhw[a], &g_wsw[a], &g_aes_hw, 2, WN[a + 1], 8u);
    }
    e |= ff1_D32_init_sw(&W_D32sw, &g_aes_sw, 2, 41u, 8u);
    e |= ff1_D32_init_hw(&W_D32hw, &g_aes_hw, 2, 41u, 8u);
    return e == 0;
}

int main(void)
{
    uart_init(RC_HZ);
    uart_puts("\n[boot] fw_bench " BUILD_DATE " " BUILD_OPT ", reset clock RC 12 MHz\n");
    uart_flush();
    const char *err = clock_init();
    if (err) {
        uart_init(RC_HZ);
        uart_puts("[clock] FAILED: ");
        uart_puts(err);
        uart_puts("\n");
        uart_flush();
        fault_blink();
    }
    uart_init(MCK_HZ);
    SCB_EnableICache();
    SCB_EnableDCache();
    dwt_init();
    leds_init();
    uint8_t oled = oled_init(MCK_HZ);
    oled_clear();
    oled_text(0, "FF1 BENCH   SAMV71-B");
    oled_text(1, "opt " BUILD_OPT);
    oled_text(3, "waiting for command");
    oled_text(4, "RUN EXT SWEEP LOOP");
    if (oled) oled_flush();
    if (!engines_init()) {
        say("[init] FAILED\n");
        fault_blink();
    }
    env_print();
    calibrate();
    say("READY\n");
    for (;;) {
        int n = uart_getline(g_line, sizeof g_line, 3600000u);
        if (n <= 0) continue;
        char cmd[16] = {0}, a1[16] = {0}, a2[16] = {0}, a3[16] = {0};
        char *fields[4] = {cmd, a1, a2, a3};
        int f = 0, j = 0;
        for (int i = 0; i <= n && f < 4; ++i) {
            char ch = g_line[i];
            if (ch == ' ' || ch == 0) { if (j) { fields[f][j] = 0; ++f; j = 0; } }
            else if (j < 15) fields[f][j++] = ch;
        }
        uint32_t v = 0, v3 = 0;
        for (const char *q = a1; *q >= '0' && *q <= '9'; ++q) v = v * 10u + (uint32_t)(*q - '0');
        for (const char *q = a3; *q >= '0' && *q <= '9'; ++q) v3 = v3 * 10u + (uint32_t)(*q - '0');
        if (!strcmp(cmd, "RUN")) do_run(v, 1, CFGS, (uint32_t)NCFG, 0);
        else if (!strcmp(cmd, "QUICK")) do_run(v, 50, CFGS, (uint32_t)NCFG, 0);
        else if (!strcmp(cmd, "EXT")) do_run(v, 1, CFGX, (uint32_t)NCFGX, 1);
        else if (!strcmp(cmd, "QUICKX")) do_run(v, 50, CFGX, (uint32_t)NCFGX, 1);
        else if (!strcmp(cmd, "WIDE")) do_run(v, 1, CFGW, (uint32_t)NCFGW, 2);
        else if (!strcmp(cmd, "QUICKW")) do_run(v, 50, CFGW, (uint32_t)NCFGW, 2);
#ifdef FF1C_YK
        else if (!strcmp(cmd, "GRID")) { g_ykmode = false; do_grid(v, 1); }
        else if (!strcmp(cmd, "QUICKG")) { g_ykmode = false; do_grid(v, 50); }
        else if (!strcmp(cmd, "YK")) { g_ykmode = true; do_grid(v, 1); g_ykmode = false; }
        else if (!strcmp(cmd, "QUICKYK")) { g_ykmode = true; do_grid(v, 50); g_ykmode = false; }
#else
        else if (!strcmp(cmd, "GRID")) do_grid(v, 1);
        else if (!strcmp(cmd, "QUICKG")) do_grid(v, 50);
#endif
        else if (!strcmp(cmd, "SWEEP")) do_sweep(a1, !strcmp(a2, "hw"), (uint32_t)(a3[0] == '8' ? 8 : 0));
        else if (!strcmp(cmd, "LOOP")) do_loop(a1, a2, v3);
        else say("ERR unknown command\n");
        say("READY\n");
    }
}
