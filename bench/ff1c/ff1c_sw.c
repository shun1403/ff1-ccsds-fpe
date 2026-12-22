/* ff1c_sw.c — 소프트웨어 AES 백엔드로 B·D·D32·Dbit·CTR·GCM 을 만든다(접미사 _sw). */
#include "ff1c.h"
#include "ff1c_util.h"

#define AES_T aes128_sw
#define AES_ENC(ctx, in, out) aes128_sw_enc((const aes128_sw *)(ctx), (in), (out))
#define SFX(name) name##_sw
#include "ff1_fast.inc"
#include "aead.inc"
#undef SFX
#undef AES_ENC
#undef AES_T
