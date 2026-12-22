/* ff1c_hw256.c — AES 주변장치(AES-256 키) 백엔드로 FF1 구성(B·D·D32·Dbit, A·C·Y)과 CTR·GCM 을 만든다(접미사 _hw256).
 * ff1c_hw.c 와 같은 소스(.inc)이고 AES 문맥 타입만 다르다. 주변장치에 AES-256 키가 들어 있어야 한다(aes_hw_load_ecb(key, 32)). */
#include "aes_hw.h"
#include "ff1c.h"
#include "ff1c_hw.h"
#include "ff1c_mp_util.h"
#include "ff1c_util.h"

#define AES_T aes256_hw
#define AES_ENC(ctx, in, out) aes256_hw_enc((const aes256_hw *)(ctx), (in), (out))
#define SFX(name) name##_hw256
#include "ff1_fast.inc"
#include "aead.inc"
#include "ff1_mp.inc"
#undef SFX
#undef AES_ENC
#undef AES_T
