/* ff1c_hw.c — AES 주변장치 백엔드로 FF1 구성(B·D·D32·Dbit, A·C·Y)과 CTR·GCM 을 만든다(접미사 _hw).
 * 절차는 소프트웨어 백엔드와 같은 소스(bench/ff1c 의 .inc 파일)다. CTR·GCM 은 블록마다 주변장치 ECB 를 부르고 GHASH 는 소프트웨어. */
#include "aes_hw.h"
#include "ff1c.h"
#include "ff1c_hw.h"
#include "ff1c_mp_util.h"
#include "ff1c_util.h"

#define AES_T aes128_hw
#define AES_ENC(ctx, in, out) aes128_hw_enc((const aes128_hw *)(ctx), (in), (out))
#define SFX(name) name##_hw
#include "ff1_fast.inc"
#include "aead.inc"
#include "ff1_mp.inc"
#undef SFX
#undef AES_ENC
#undef AES_T
