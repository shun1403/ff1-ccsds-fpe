/* ff1c_vectors_wide.h — xcheck vectorswide 가 만든다(손으로 고치지 말 것). 보드 WIDE 명령의 출력 요약값.
 * 키 2B7E…3C, radix 2, 입력은 fw_bench set_input 의 K_B64·K_DW, 트윅 = ff1c_tweak8(k) 의 앞 t 바이트.
 * 요약 = Σ_k splitmix64(splitmix64(k) ^ y). Dbit64 로 계산, D(모든 k)·Ff1EncryptDigits(k < 2,000)와 같음을 확인한 뒤 출력. */
#ifndef FF1C_VECTORS_WIDE_H
#define FF1C_VECTORS_WIDE_H
#define FF1C_WCHK_27_T4_16   0x85b01cf17dbdb198ull
#define FF1C_WCHK_27_T4_10K  0x01f3dfcfb377b09bull
#define FF1C_WCHK_27_T4_100K 0x91b6a46ae449c89dull
#define FF1C_WCHK_27_T8_16   0x0c3a44a3c06c45e4ull
#define FF1C_WCHK_27_T8_10K  0xc9eb04bcb5944048ull
#define FF1C_WCHK_27_T8_100K 0x41f54ad73c5c027full
#define FF1C_WCHK_41_T4_16   0x9871457b346dcedeull
#define FF1C_WCHK_41_T4_10K  0x27cf24c9391642d2ull
#define FF1C_WCHK_41_T4_100K 0xe21a32be34fb7ac5ull
#define FF1C_WCHK_41_T8_16   0xc39bed55e5e3561aull
#define FF1C_WCHK_41_T8_10K  0x62ba19b5f08e51ffull
#define FF1C_WCHK_41_T8_100K 0x7d497705f0af93a3ull
#define FF1C_WCHK_57_T4_16   0xf884ea476a19cd18ull
#define FF1C_WCHK_57_T4_10K  0xaca19d763f8542ffull
#define FF1C_WCHK_57_T4_100K 0x5cdef93f42cc99f8ull
#define FF1C_WCHK_57_T8_16   0x1ae69fc77cffc9e8ull
#define FF1C_WCHK_57_T8_10K  0x702feea31ca8dd74ull
#define FF1C_WCHK_57_T8_100K 0xeca2ffe22e07c0f2ull
#endif
