/* ff1_dec.inc — 고정폭 경로 D·D32·Dbit·Dbit64 의 FF1 복호화 (NIST SP 800-38G Rev. 1, Algorithm FF1.Decrypt) (2026-12-22).
 * 포함하기 전에 정의할 것: AES_T, AES_ENC(ctx, in16, out16), SFX(name).
 * 암호화(ff1_fast.inc)와 같은 Q 구성·CBC-MAC·S 생성을 쓰고, 라운드를 i = 9 … 0 으로 돌며
 *   Q 에 NUM(A) 를 넣고, c = (NUM(B) − y) mod radix^m, (A, B) ← (C, A)
 * 로 바꾼 것만 다르다(m = u (i 짝수), v (i 홀수)). 측정한 암호화 기계어를 바꾸지 않으려고 도우미는 이 파일 안에 따로 둔다. */

static inline void SFX(dec_cbc_)(const AES_T *aes, const uint8_t stateP[16], const uint8_t *Q, uint32_t ql, uint8_t st[16])
{
    uint8_t blk[16];
    memcpy(st, stateP, 16);
    for (uint32_t off = 0; off < ql; off += 16) {
        for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
        AES_ENC(aes, blk, st);
    }
}

/* y = NUM(S[0..d-1]) mod M,  S = R ‖ CIPH(R⊕[1]) ‖ … (Alg. 7 step 6.iv–vi; ff1_fast.inc 의 sample_u64_ 와 같다) */
static inline uint64_t SFX(dec_sample_u64_)(const AES_T *aes, const uint8_t R[16], uint32_t d, uint64_t M)
{
    uint64_t acc = 0;
    uint8_t blk[16];
    for (uint32_t idx = 0; idx < d; ++idx) {
        uint32_t j = idx / 16, k = idx % 16;
        uint8_t byte;
        if (j == 0) {
            byte = R[k];
        } else {
            if (k == 0) {
                uint8_t inp[16];
                memcpy(inp, R, 16);
                uint32_t jv = j;
                for (int q = 15; q >= 0 && jv > 0; q--) { inp[q] ^= (uint8_t)(jv & 0xff); jv >>= 8; }
                AES_ENC(aes, inp, blk);
            }
            byte = blk[k];
        }
        acc = (acc * 256u + byte) % M;
    }
    return acc;
}

static inline void SFX(dec_build_Q_)(uint8_t *Q, uint32_t ql, uint32_t b, const uint8_t *tw, uint32_t t, uint32_t i)
{
    memset(Q, 0, ql);
    if (t) memcpy(Q, tw, t);
    Q[ql - b - 1] = (uint8_t)i;
}

/* ───── D (uint64) ───── */
void SFX(ff1_D_decrypt)(const ff1_D *s, const uint8_t *tw, const uint32_t *Y, uint32_t *X)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint64_t a = 0, b = 0;
    for (uint32_t k = 0; k < s->u; ++k) a = a * s->radix + Y[k];
    for (uint32_t k = 0; k < s->v; ++k) b = b * s->radix + Y[s->u + k];
    for (int i = 9; i >= 0; --i) {
        const uint64_t M = (i % 2 == 0) ? s->Mu : s->Mv;
        uint8_t Q[FF1C_QMAX], st[16];
        SFX(dec_build_Q_)(Q, s->ql, s->b, tw, s->t, (uint32_t)i);
        ff1c_put_be64(Q + s->ql - s->b, a, s->b);          /* 복호화: Q 에 NUM(A) */
        SFX(dec_cbc_)(aes, s->stateP, Q, s->ql, st);
        const uint64_t y = SFX(dec_sample_u64_)(aes, st, s->d, M);
        const uint64_t c = (b >= y) ? b - y : b + M - y;  /* b < M, y < M */
        b = a; a = c;
    }
    for (uint32_t k = 0; k < s->u; ++k) { X[s->u - 1 - k] = (uint32_t)(a % s->radix); a /= s->radix; }
    for (uint32_t k = 0; k < s->v; ++k) { X[s->u + s->v - 1 - k] = (uint32_t)(b % s->radix); b /= s->radix; }
}

/* ───── D32 (uint32, M ≤ 2^24): y 는 uint64 로 줄여도 값이 같다(y < M) ───── */
void SFX(ff1_D32_decrypt)(const ff1_D32 *s, const uint8_t *tw, const uint32_t *Y, uint32_t *X)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint32_t a = 0, b = 0;
    for (uint32_t k = 0; k < s->u; ++k) a = a * s->radix + Y[k];
    for (uint32_t k = 0; k < s->v; ++k) b = b * s->radix + Y[s->u + k];
    for (int i = 9; i >= 0; --i) {
        const uint32_t M = (i % 2 == 0) ? s->Mu : s->Mv;
        uint8_t Q[FF1C_QMAX], st[16];
        SFX(dec_build_Q_)(Q, s->ql, s->b, tw, s->t, (uint32_t)i);
        ff1c_put_be32(Q + s->ql - s->b, a, s->b);
        SFX(dec_cbc_)(aes, s->stateP, Q, s->ql, st);
        const uint32_t y = (uint32_t)SFX(dec_sample_u64_)(aes, st, s->d, M);
        const uint32_t c = (b >= y) ? b - y : b + M - y;
        b = a; a = c;
    }
    for (uint32_t k = 0; k < s->u; ++k) { X[s->u - 1 - k] = a % s->radix; a /= s->radix; }
    for (uint32_t k = 0; k < s->v; ++k) { X[s->u + s->v - 1 - k] = b % s->radix; b /= s->radix; }
}

/* ───── Dbit (radix 2, 20 ≤ n ≤ 32): y = R[6..7] 의 하위 m 비트 ───── */
uint32_t SFX(ff1_Dbit_decrypt)(const ff1_Dbit *s, const uint8_t *tw, uint32_t y_in)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint32_t A = y_in >> s->v, B = y_in & s->mask_v;
    for (int i = 9; i >= 0; --i) {
        const uint32_t mask = (i % 2 == 0) ? s->mask_u : s->mask_v;
        uint8_t Q[FF1C_QMAX], st[16];
        SFX(dec_build_Q_)(Q, s->ql, s->b, tw, s->t, (uint32_t)i);
        ff1c_put_be32(Q + s->ql - s->b, A, s->b);
        SFX(dec_cbc_)(aes, s->stateP, Q, s->ql, st);
        const uint32_t y = (((uint32_t)st[6] << 8) | st[7]) & mask;
        const uint32_t c = (B - y) & mask;
        B = A;
        A = c;
    }
    return (A << s->v) | B;
}

/* ───── Dbit64 (radix 2, 20 ≤ n ≤ 64): y = R[4..7] 의 하위 m 비트 ───── */
uint64_t SFX(ff1_Dbit64_decrypt)(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t y_in)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint32_t A = (uint32_t)(y_in >> s->v), B = (uint32_t)y_in & s->mask_v;
    for (int i = 9; i >= 0; --i) {
        const uint32_t mask = (i % 2 == 0) ? s->mask_u : s->mask_v;
        uint8_t Q[FF1C_QMAX], st[16];
        SFX(dec_build_Q_)(Q, s->ql, s->b, tw, s->t, (uint32_t)i);
        ff1c_put_be32(Q + s->ql - s->b, A, s->b);
        SFX(dec_cbc_)(aes, s->stateP, Q, s->ql, st);
        const uint32_t y = (((uint32_t)st[4] << 24) | ((uint32_t)st[5] << 16) | ((uint32_t)st[6] << 8) | st[7]) & mask;
        const uint32_t c = (B - y) & mask;
        B = A;
        A = c;
    }
    return ((uint64_t)A << s->v) | B;
}

/* ───── APID cycle-walking (원고 V-B1). APID = n 비트 블록의 상위 11비트 ───── */
#define FF1C_CW_WALK_LIMIT ((1u << 17) + 1u)   /* 제외 APID 두 개가 덮는 2·2^16 점 + 1 (결정적 상한) */

int SFX(ff1c_cw_encrypt_dbit)(const ff1_Dbit *s, const ff1c_cw *cw, const uint8_t *tw, uint32_t x, uint32_t *y, uint32_t *calls)
{
    const uint32_t sh = s->n - 11;
    if (ff1c_cw_is_excluded(cw, x >> sh)) return FF1C_E_CW_INPUT;
    uint32_t c = x, k = 0;
    do {
        c = SFX(ff1_Dbit_encrypt)(s, tw, c);
        ++k;
    } while (ff1c_cw_is_excluded(cw, c >> sh) && k < cw->kmax);
    if (calls) *calls = k;
    if (ff1c_cw_is_excluded(cw, c >> sh)) return FF1C_E_CW_CAP;
    *y = c;
    return FF1C_OK;
}

int SFX(ff1c_cw_decrypt_dbit)(const ff1_Dbit *s, const ff1c_cw *cw, const uint8_t *tw, uint32_t y, uint32_t *x, uint32_t *calls)
{
    const uint32_t sh = s->n - 11;
    if (ff1c_cw_is_excluded(cw, y >> sh)) return FF1C_E_CW_INPUT;
    uint32_t c = y, k = 0;
    do {
        c = SFX(ff1_Dbit_decrypt)(s, tw, c);
        ++k;
    } while (ff1c_cw_is_excluded(cw, c >> sh) && k < FF1C_CW_WALK_LIMIT);
    if (calls) *calls = k;
    if (ff1c_cw_is_excluded(cw, c >> sh)) return FF1C_E_CW_WALK;
    *x = c;
    return FF1C_OK;
}

int SFX(ff1c_cw_encrypt_dbit64)(const ff1_Dbit64 *s, const ff1c_cw *cw, const uint8_t *tw, uint64_t x, uint64_t *y, uint32_t *calls)
{
    const uint32_t sh = s->n - 11;
    if (ff1c_cw_is_excluded(cw, (uint32_t)(x >> sh))) return FF1C_E_CW_INPUT;
    uint64_t c = x;
    uint32_t k = 0;
    do {
        c = SFX(ff1_Dbit64_encrypt)(s, tw, c);
        ++k;
    } while (ff1c_cw_is_excluded(cw, (uint32_t)(c >> sh)) && k < cw->kmax);
    if (calls) *calls = k;
    if (ff1c_cw_is_excluded(cw, (uint32_t)(c >> sh))) return FF1C_E_CW_CAP;
    *y = c;
    return FF1C_OK;
}

int SFX(ff1c_cw_decrypt_dbit64)(const ff1_Dbit64 *s, const ff1c_cw *cw, const uint8_t *tw, uint64_t y, uint64_t *x, uint32_t *calls)
{
    const uint32_t sh = s->n - 11;
    if (ff1c_cw_is_excluded(cw, (uint32_t)(y >> sh))) return FF1C_E_CW_INPUT;
    uint64_t c = y;
    uint32_t k = 0;
    do {
        c = SFX(ff1_Dbit64_decrypt)(s, tw, c);
        ++k;
    } while (ff1c_cw_is_excluded(cw, (uint32_t)(c >> sh)) && k < FF1C_CW_WALK_LIMIT);
    if (calls) *calls = k;
    if (ff1c_cw_is_excluded(cw, (uint32_t)(c >> sh))) return FF1C_E_CW_WALK;
    *x = c;
    return FF1C_OK;
}
