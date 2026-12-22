/* ff1c_sw256.c — 소프트웨어 AES-256 백엔드로 B·D·D32·Dbit·CTR·GCM 을 만든다(접미사 _sw256).
 * 절차는 ff1c_sw.c(AES-128)와 같고 AES 만 다르다(CCSDS 352.0-B-2 의 256비트 키, 심사 대응 AES-256 표). */
#include "ff1c.h"
#include "ff1c_util.h"

#define AES_T aes256_sw
#define AES_ENC(ctx, in, out) aes256_sw_enc((const aes256_sw *)(ctx), (in), (out))
#define SFX(name) name##_sw256
#include "ff1_fast.inc"
#include "aead.inc"
#undef SFX
#undef AES_ENC
#undef AES_T
