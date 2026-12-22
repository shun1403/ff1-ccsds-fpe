/* aead.inc — AES-128-CTR / GCM (128 B 페이로드 기준선), AES-CMAC (2026-12-05). AES 백엔드마다 한 번씩 포함한다(AES_T, AES_ENC, SFX).
 * CTR·GCM 절차는 bench/final/final_bench.cc 의 sb::CryptCtr / sb::EncryptGcm, fair::gctr 와 같다.
 * CMAC 은 NIST SP 800-38B (= RFC 4493): 서브키는 키당 한 번(aes_cmac_init), 패킷 경로는 CBC-MAC + 마지막 블록 K1/K2. */

static inline void SFX(ctr0_)(uint32_t seq, uint8_t ctr[16])    /* aesctr::make_ctr0 */
{
    memset(ctr, 0, 16);
    ctr[12] = (uint8_t)(seq >> 24); ctr[13] = (uint8_t)(seq >> 16); ctr[14] = (uint8_t)(seq >> 8); ctr[15] = (uint8_t)seq;
}
static inline void SFX(inc128_)(uint8_t ctr[16]) { for (int i = 15; i >= 0; i--) if (++ctr[i] != 0) break; }
static inline void SFX(inc32_)(uint8_t b[16]) { for (int i = 15; i >= 12; i--) if (++b[i] != 0) break; }

void SFX(aes_ctr)(const AES_T *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out)
{
    uint8_t CTR[16];
    SFX(ctr0_)(seq, CTR);
    size_t offset = 0;
    while (offset < len) {
        uint8_t ks[16];
        AES_ENC(aes, CTR, ks);
        size_t block = (len - offset >= 16) ? 16u : (len - offset);
        for (size_t i = 0; i < block; i++) out[offset + i] = in[offset + i] ^ ks[i];
        offset += block;
        if (offset < len) SFX(inc128_)(CTR);
    }
}

static void SFX(gctr_)(const AES_T *aes, const uint8_t ICB[16], const uint8_t *X, size_t xlen, uint8_t *Y)
{
    if (xlen == 0) return;
    uint8_t CB[16];
    memcpy(CB, ICB, 16);
    size_t offset = 0;
    while (offset < xlen) {
        uint8_t E[16];
        AES_ENC(aes, CB, E);
        size_t block = (xlen - offset >= 16) ? 16u : (xlen - offset);
        for (size_t i = 0; i < block; i++) Y[offset + i] = X[offset + i] ^ E[i];
        offset += block;
        if (offset < xlen) SFX(inc32_)(CB);
    }
}

void SFX(aes_gcm_enc)(const AES_T *aes, const uint8_t *in, size_t len, uint32_t seq, uint8_t *out)
{
    uint8_t iv[12];                                         /* aesgcm::make_iv: 0^64 ‖ seq */
    memset(iv, 0, 12);
    iv[8] = (uint8_t)(seq >> 24); iv[9] = (uint8_t)(seq >> 16); iv[10] = (uint8_t)(seq >> 8); iv[11] = (uint8_t)seq;
    uint8_t H[16] = {0};
    { uint8_t zero[16] = {0}; AES_ENC(aes, zero, H); }
    uint8_t J0[16] = {0};
    memcpy(J0, iv, 12);
    J0[15] = 0x01u;
    uint8_t ICB[16];
    memcpy(ICB, J0, 16);
    SFX(inc32_)(ICB);
    SFX(gctr_)(aes, ICB, in, len, out);
    uint8_t S[16] = {0};
    ghash_update(H, out, len, S);
    uint8_t len_block[16] = {0};
    uint64_t ct_bits = (uint64_t)len * 8;
    for (int i = 15; i >= 8; i--) { len_block[i] = (uint8_t)(ct_bits & 0xFFu); ct_bits >>= 8; }
    for (int j = 0; j < 16; j++) S[j] ^= len_block[j];
    { uint8_t tmp[16]; gf128_mul(S, H, tmp); memcpy(S, tmp, 16); }
    SFX(gctr_)(aes, J0, S, 16, out + len);
}

/* ---- AES-CMAC (SP 800-38B 6.1 서브키, 6.2 MAC 생성). 태그 16 B 전체를 낸다(잘라 쓰는 길이는 비용과 무관) ---- */
static inline void SFX(cmac_dbl_)(const uint8_t in[16], uint8_t out[16])   /* GF(2^128) 에서 x 곱: 왼쪽 1비트 밀고, 넘치면 R_128 = 0x87 */
{
    const uint8_t msb = (uint8_t)(in[0] >> 7);
    for (int i = 0; i < 15; i++) out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[15] = (uint8_t)((in[15] << 1) ^ (msb ? 0x87u : 0u));
}

void SFX(aes_cmac_init)(ff1c_cmac_sub *s, const AES_T *aes)
{
    const uint8_t zero[16] = {0};
    uint8_t L[16];
    AES_ENC(aes, zero, L);
    SFX(cmac_dbl_)(L, s->K1);
    SFX(cmac_dbl_)(s->K1, s->K2);
}

void SFX(aes_cmac)(const AES_T *aes, const ff1c_cmac_sub *s, const uint8_t *in, size_t len, uint8_t tag[16])
{
    size_t nb = (len + 15u) / 16u;                 /* 블록 수 (빈 메시지는 1 블록) */
    if (nb == 0) nb = 1;
    const size_t last = 16u * (nb - 1u);           /* 마지막 블록의 시작 */
    const size_t r = len - last;                   /* 마지막 블록의 바이트 수 (0..16) */
    uint8_t C[16] = {0}, Y[16];
    for (size_t b = 0; b < last; b += 16u) {       /* 마지막 블록 앞까지 CBC */
        for (int j = 0; j < 16; j++) Y[j] = (uint8_t)(C[j] ^ in[b + (size_t)j]);
        AES_ENC(aes, Y, C);
    }
    if (r == 16u) {                                /* 꽉 찬 마지막 블록: M_n ⊕ K1 */
        for (int j = 0; j < 16; j++) Y[j] = (uint8_t)(C[j] ^ in[last + (size_t)j] ^ s->K1[j]);
    } else {                                       /* 10* 패딩 뒤 ⊕ K2 */
        for (size_t j = 0; j < 16u; j++) {
            const uint8_t m = j < r ? in[last + j] : (j == r ? 0x80u : 0u);
            Y[j] = (uint8_t)(C[j] ^ m ^ s->K2[j]);
        }
    }
    AES_ENC(aes, Y, tag);
}
