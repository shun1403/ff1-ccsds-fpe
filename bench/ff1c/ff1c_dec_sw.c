/* ff1c_dec_sw.c — 소프트웨어 AES 백엔드의 복호화와 APID cycle-walking (2026-12-22, ff1c_dec.h).
 * 암호화 모듈(ff1c_sw.c)과 따로 컴파일한다: 측정한 암호화 함수의 기계어는 바뀌지 않는다. */
#include <string.h>
#include "ff1c_dec.h"
#include "ff1c_util.h"

void ff1c_cw_init(ff1c_cw *cw, uint32_t kmax)
{
    memset(cw->excl, 0, sizeof cw->excl);
    cw->kmax = kmax ? kmax : 1u;
    ff1c_cw_exclude(cw, 0);       /* 시각 패킷 (ECSS-E-ST-70-41C) */
    ff1c_cw_exclude(cw, 2047);    /* Idle Packet (CCSDS 133.0-B-2) */
}
void ff1c_cw_exclude(ff1c_cw *cw, uint32_t apid)
{
    apid &= 2047u;
    cw->excl[apid >> 5] |= 1u << (apid & 31u);
}
int ff1c_cw_is_excluded(const ff1c_cw *cw, uint32_t apid)
{
    apid &= 2047u;
    return (cw->excl[apid >> 5] >> (apid & 31u)) & 1u;
}

#define AES_T aes128_sw
#define AES_ENC(ctx, in, out) aes128_sw_enc((const aes128_sw *)(ctx), (in), (out))
#define SFX(name) name##_sw
#include "ff1_dec.inc"
#undef SFX
#undef AES_ENC
#undef AES_T
