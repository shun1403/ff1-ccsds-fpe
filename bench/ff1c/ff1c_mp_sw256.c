/* ff1c_mp_sw256.c — 소프트웨어 AES-256 백엔드로 GMP 구성 A·C·Y 를 만든다(접미사 _sw256). */
#include "ff1c_mp_util.h"

#define AES_T aes256_sw
#define AES_ENC(ctx, in, out) aes256_sw_enc((const aes256_sw *)(ctx), (in), (out))
#define SFX(name) name##_sw256
#include "ff1_mp.inc"
#undef SFX
#undef AES_ENC
#undef AES_T
