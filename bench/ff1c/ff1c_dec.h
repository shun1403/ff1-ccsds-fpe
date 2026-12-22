/* ff1c_dec.h — 고정폭 경로의 FF1 복호화(NIST SP 800-38G Alg. 8)와 APID cycle-walking (2026-12-22 추가).
 *
 * 측정에 쓴 암호화 코드(ff1_fast.inc, ff1c_sw.c 등)는 건드리지 않으려고 따로 둔 모듈이다. 세션 구조체는 ff1c.h 의 것을 그대로 쓴다
 * (같은 세션으로 암호화·복호화한다; FF1 은 같은 키·트윅에서 복호화가 암호화의 역이다).
 *
 * cycle-walking (원고 V-B1): 블록의 상위 11비트가 APID 이고, 제외 집합(기본 APID 0 = 시각 패킷, 2047 = Idle Packet)에 든
 * 출력은 다시 암호화한다. 입력 APID 가 제외 집합에 들면 거부한다(정의역 = 치역 = 허용 입력). 송신 쪽은 호출 수를 kmax 로
 * 묶고, 넘으면 FF1C_E_CW_CAP 를 돌려준다(원고 정책: 그 패킷은 버리고 사건을 센다). 수신 쪽 역 cycle-walking 은 같은 걸음을
 * 거꾸로 하므로 상한이 필요 없지만, 안전을 위해 결정적 상한 2^17 + 1 걸음(제외 점 수 + 1)에서 멈춘다. */
#ifndef FF1C_DEC_H
#define FF1C_DEC_H
#include "ff1c.h"
#ifdef __cplusplus
extern "C" {
#endif

enum {
    FF1C_E_CW_INPUT = -10,   /* 입력 APID 가 제외 집합에 있음 */
    FF1C_E_CW_CAP = -11,     /* 송신: kmax 번 안에 허용 출력이 없음(패킷을 버림) */
    FF1C_E_CW_WALK = -12     /* 수신: 결정적 상한 안에 허용 값이 없음(입력이 이 키·트윅의 암호문이 아님) */
};

/* 제외 APID 비트맵(2048비트)과 송신 상한 */
typedef struct {
    uint32_t excl[64];
    uint32_t kmax;
} ff1c_cw;

void ff1c_cw_init(ff1c_cw *cw, uint32_t kmax);          /* 제외 집합 = {0, 2047} */
void ff1c_cw_exclude(ff1c_cw *cw, uint32_t apid);       /* 평문으로 같은 가상 채널을 쓰는 APID 등을 더한다 */
int ff1c_cw_is_excluded(const ff1c_cw *cw, uint32_t apid);

/* ---- 소프트웨어 AES 백엔드 ---- */
void ff1_D_decrypt_sw(const ff1_D *s, const uint8_t *tw, const uint32_t *Y, uint32_t *X);
void ff1_D32_decrypt_sw(const ff1_D32 *s, const uint8_t *tw, const uint32_t *Y, uint32_t *X);
uint32_t ff1_Dbit_decrypt_sw(const ff1_Dbit *s, const uint8_t *tw, uint32_t y);
uint64_t ff1_Dbit64_decrypt_sw(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t y);

/* cycle-walking: n 비트 블록(Dbit: n ≤ 32, Dbit64: n ≤ 64)의 상위 11비트가 APID. calls 에 FF1 호출 수를 돌려준다(NULL 가능). */
int ff1c_cw_encrypt_dbit_sw(const ff1_Dbit *s, const ff1c_cw *cw, const uint8_t *tw, uint32_t x, uint32_t *y, uint32_t *calls);
int ff1c_cw_decrypt_dbit_sw(const ff1_Dbit *s, const ff1c_cw *cw, const uint8_t *tw, uint32_t y, uint32_t *x, uint32_t *calls);
int ff1c_cw_encrypt_dbit64_sw(const ff1_Dbit64 *s, const ff1c_cw *cw, const uint8_t *tw, uint64_t x, uint64_t *y, uint32_t *calls);
int ff1c_cw_decrypt_dbit64_sw(const ff1_Dbit64 *s, const ff1c_cw *cw, const uint8_t *tw, uint64_t y, uint64_t *x, uint32_t *calls);

#ifdef __cplusplus
}
#endif
#endif
