/* ff1_mp.inc — GMP 구성 A·C·Y. AES 백엔드마다 한 번씩 포함한다(AES_T, AES_ENC, SFX).
 * 절차는 bench/review_v3/ff1_stack.h 의 vs::A·vs::C, bench/final/ff1_yang_stack.h 의 vs::Y 와 같고,
 * 자체 큰 정수(Big) 연산만 GMP mpz 로 바꿨다. */

static inline void SFX(mp_cbc_)(const AES_T *aes, const uint8_t *start16, const uint8_t *Q, uint32_t ql, uint8_t st[16])
{
    uint8_t blk[16];
    if (start16) memcpy(st, start16, 16);
    for (uint32_t off = 0; off < ql; off += 16) {
        for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
        AES_ENC(aes, blk, st);
    }
}
/* S = R ‖ CIPH(R⊕[1]) ‖ … 의 앞 d 바이트 */
static inline void SFX(mp_expand_)(const AES_T *aes, const uint8_t R[16], uint32_t d, uint8_t *S)
{
    uint32_t need = d < 16 ? d : 16;
    memcpy(S, R, need);
    for (uint32_t j = 1; j < (d + 15) / 16; ++j) {
        uint8_t inp[16], blk[16];
        memcpy(inp, R, 16);
        uint32_t jv = j;
        for (int k = 15; k >= 0 && jv > 0; --k) { inp[k] ^= (uint8_t)(jv & 0xff); jv >>= 8; }
        AES_ENC(aes, inp, blk);
        uint32_t take = (d - need) < 16 ? (d - need) : 16;
        memcpy(S + need, blk, take);
        need += take;
    }
}
static inline uint32_t SFX(mp_build_Q_)(uint8_t Q[FF1C_QMAX], const uint8_t *tw, uint32_t t, uint32_t b, uint32_t i, const uint8_t *nb)
{
    const uint32_t ql = ff1c_q_len(t, b);
    memset(Q, 0, ql);
    if (t) memcpy(Q, tw, t);
    Q[ql - b - 1] = (uint8_t)i;
    memcpy(Q + ql - b, nb, b);
    return ql;
}

/* ───── A: 사전연산 없음, GMP (vs::A) ───── */
int SFX(ff1_A_encrypt)(ff1_mpws *w, uint32_t radix, const AES_T *aes, const uint8_t *tw, uint32_t t,
                       const uint32_t *X, uint32_t n, uint32_t *Y)
{
    int e = ff1c_check_domain(radix, n);
    if (e) return e;
    if (n > FF1C_NMAX) return FF1C_E_N;
    const uint32_t u = n / 2, v = n - u;
    mpz_ui_pow_ui(w->Mu, radix, u);
    mpz_ui_pow_ui(w->Mv, radix, v);
    mpz_sub_ui(w->tmp, w->Mv, 1);
    const uint32_t b = (uint32_t)((ff1c_mp_bitlen(w->tmp) + 7) / 8);
    const uint32_t d = 4 * ((b + 3) / 4) + 4;
    if (b > FF1C_MP_BMAX || d > FF1C_MP_DMAX || ff1c_q_len(t, b) > FF1C_QMAX) return FF1C_E_TWEAK;
    uint8_t P[16];
    ff1c_make_P(P, radix, u, n, t);
    uint32_t b0[FF1C_NMAX], b1[FF1C_NMAX], b2[FF1C_NMAX];
    uint32_t *Ap = b0, *Bp = b1, *Cp = b2, la = u, lb = v;
    memcpy(Ap, X, u * 4);
    memcpy(Bp, X + u, v * 4);
    static const uint8_t Z0[16] = {0};
    uint8_t nb[FF1C_MP_BMAX], Q[FF1C_QMAX], R[16], S[FF1C_MP_DMAX];
    for (uint32_t i = 0; i < 10; ++i) {
        const uint32_t m = (i % 2 == 0) ? u : v;
        mpz_srcptr M = (i % 2 == 0) ? w->Mu : w->Mv;
        ff1c_mp_num(w->tmp, Bp, lb, radix);
        ff1c_mp_bytes(w->tmp, b, nb);
        uint32_t ql = SFX(mp_build_Q_)(Q, tw, t, b, i, nb);
        SFX(mp_cbc_)(aes, Z0, P, 16, R);       /* CBC-MAC(P ‖ Q), IV = 0 */
        SFX(mp_cbc_)(aes, 0, Q, ql, R);
        SFX(mp_expand_)(aes, R, d, S);
        mpz_import(w->y, d, 1, 1, 1, 0, S);
        mpz_tdiv_r(w->y, w->y, M);
        ff1c_mp_num(w->c, Ap, la, radix);
        mpz_add(w->c, w->c, w->y);
        if (mpz_cmp(w->c, M) >= 0) mpz_sub(w->c, w->c, M);
        ff1c_mp_str(w->c, radix, m, Cp);
        uint32_t *tmp = Ap; Ap = Bp; Bp = Cp; Cp = tmp;
        la = lb; lb = m;
    }
    memcpy(Y, Ap, la * 4);
    memcpy(Y + la, Bp, lb * 4);
    return FF1C_OK;
}

static int SFX(mp_sess_init_)(ff1_mpsess *s, ff1_mpws *w, const AES_T *aes, uint32_t radix, uint32_t n, uint32_t t)
{
    int e = ff1c_check_domain(radix, n);
    if (e) return e;
    if (n > FF1C_NMAX) return FF1C_E_N;
    s->aes = aes; s->ws = w; s->radix = radix; s->n = n;
    s->u = n / 2; s->v = n - s->u;
    mpz_ui_pow_ui(w->Mu, radix, s->u);
    mpz_ui_pow_ui(w->Mv, radix, s->v);
    mpz_sub_ui(w->tmp, w->Mv, 1);
    s->b = (uint32_t)((ff1c_mp_bitlen(w->tmp) + 7) / 8);
    s->d = 4 * ((s->b + 3) / 4) + 4;
    s->t = t;
    s->ql = ff1c_q_len(t, s->b);
    if (s->b > FF1C_MP_BMAX || s->d > FF1C_MP_DMAX || s->ql > FF1C_QMAX) return FF1C_E_TWEAK;
    uint8_t P[16];
    ff1c_make_P(P, radix, s->u, n, t);
    AES_ENC(aes, P, s->stateP);
    return FF1C_OK;
}

/* ───── C: P-블록 사전연산, GMP (vs::C) ───── */
int SFX(ff1_C_init)(ff1_mpsess *s, ff1_mpws *w, const AES_T *aes, uint32_t radix, uint32_t n, uint32_t t)
{
    return SFX(mp_sess_init_)(s, w, aes, radix, n, t);
}
void SFX(ff1_C_encrypt)(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y)
{
    const AES_T *aes = (const AES_T *)s->aes;
    ff1_mpws *w = s->ws;
    uint32_t b0[FF1C_NMAX], b1[FF1C_NMAX], b2[FF1C_NMAX];
    uint32_t *Ap = b0, *Bp = b1, *Cp = b2, la = s->u, lb = s->v;
    memcpy(Ap, X, s->u * 4);
    memcpy(Bp, X + s->u, s->v * 4);
    uint8_t nb[FF1C_MP_BMAX], Q[FF1C_QMAX], R[16], S[FF1C_MP_DMAX];
    for (uint32_t i = 0; i < 10; ++i) {
        const uint32_t m = (i % 2 == 0) ? s->u : s->v;
        mpz_srcptr M = (i % 2 == 0) ? w->Mu : w->Mv;
        ff1c_mp_num(w->tmp, Bp, lb, s->radix);
        ff1c_mp_bytes(w->tmp, s->b, nb);
        uint32_t ql = SFX(mp_build_Q_)(Q, tw, s->t, s->b, i, nb);
        SFX(mp_cbc_)(aes, s->stateP, Q, ql, R);
        SFX(mp_expand_)(aes, R, s->d, S);
        mpz_import(w->y, s->d, 1, 1, 1, 0, S);
        mpz_tdiv_r(w->y, w->y, M);
        ff1c_mp_num(w->c, Ap, la, s->radix);
        mpz_add(w->c, w->c, w->y);
        if (mpz_cmp(w->c, M) >= 0) mpz_sub(w->c, w->c, M);
        ff1c_mp_str(w->c, s->radix, m, Cp);
        uint32_t *tmp = Ap; Ap = Bp; Bp = Cp; Cp = tmp;
        la = lb; lb = m;
    }
    memcpy(Y, Ap, la * 4);
    memcpy(Y + la, Bp, lb * 4);
}

/* ───── Y: Yang et al. 2024 (vs::Y) ───── */
int SFX(ff1_Y_init)(ff1_mpsess *s, ff1_mpws *w, const AES_T *aes, uint32_t radix, uint32_t n, uint32_t t)
{
    return SFX(mp_sess_init_)(s, w, aes, radix, n, t);
}
void SFX(ff1_Y_encrypt)(const ff1_mpsess *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y)
{
    const AES_T *aes = (const AES_T *)s->aes;
    ff1_mpws *w = s->ws;
    ff1c_mp_num_chunked(w->a, X, s->u, s->radix);
    ff1c_mp_num_chunked(w->bb, X + s->u, s->v, s->radix);
    uint8_t nb[FF1C_MP_BMAX], Q[FF1C_QMAX], R[16], S[FF1C_MP_DMAX];
    for (uint32_t i = 0; i < 10; ++i) {
        mpz_srcptr M = (i % 2 == 0) ? w->Mu : w->Mv;
        ff1c_mp_bytes(w->bb, s->b, nb);
        uint32_t ql = SFX(mp_build_Q_)(Q, tw, s->t, s->b, i, nb);
        SFX(mp_cbc_)(aes, s->stateP, Q, ql, R);
        SFX(mp_expand_)(aes, R, s->d, S);
        mpz_import(w->y, s->d, 1, 1, 1, 0, S);
        mpz_tdiv_r(w->y, w->y, M);
        mpz_add(w->c, w->a, w->y);
        if (mpz_cmp(w->c, M) >= 0) mpz_sub(w->c, w->c, M);
        mpz_swap(w->a, w->bb);                  /* a ← b */
        mpz_swap(w->bb, w->c);                  /* b ← c */
    }
    ff1c_mp_str_chunked(w->a, s->radix, s->u, Y);
    ff1c_mp_str_chunked(w->bb, s->radix, s->v, Y + s->u);
}

#ifdef FF1C_YK
/* ───── Yk: Y 와 같되 청크 상수를 세션에서 한 번 계산 (2026-12-18, 차이 측정용) ───── */
int SFX(ff1_Yk_init)(ff1_yksess *k, ff1_mpws *w, const AES_T *aes, uint32_t radix, uint32_t n, uint32_t t)
{
    int e = SFX(mp_sess_init_)(&k->s, w, aes, radix, n, t);
    if (e) return e;
    k->c = ff1c_chunk_c(radix);
    k->pw[0] = 1;
    for (uint32_t i = 1; i <= k->c; ++i) k->pw[i] = k->pw[i - 1] * radix;
    return FF1C_OK;
}
void SFX(ff1_Yk_encrypt)(const ff1_yksess *k, const uint8_t *tw, const uint32_t *X, uint32_t *Y)
{
    const ff1_mpsess *s = &k->s;
    const AES_T *aes = (const AES_T *)s->aes;
    ff1_mpws *w = s->ws;
    ff1c_mp_num_chunked_k(w->a, X, s->u, s->radix, k->c, k->pw);
    ff1c_mp_num_chunked_k(w->bb, X + s->u, s->v, s->radix, k->c, k->pw);
    uint8_t nb[FF1C_MP_BMAX], Q[FF1C_QMAX], R[16], S[FF1C_MP_DMAX];
    for (uint32_t i = 0; i < 10; ++i) {
        mpz_srcptr M = (i % 2 == 0) ? w->Mu : w->Mv;
        ff1c_mp_bytes(w->bb, s->b, nb);
        uint32_t ql = SFX(mp_build_Q_)(Q, tw, s->t, s->b, i, nb);
        SFX(mp_cbc_)(aes, s->stateP, Q, ql, R);
        SFX(mp_expand_)(aes, R, s->d, S);
        mpz_import(w->y, s->d, 1, 1, 1, 0, S);
        mpz_tdiv_r(w->y, w->y, M);
        mpz_add(w->c, w->a, w->y);
        if (mpz_cmp(w->c, M) >= 0) mpz_sub(w->c, w->c, M);
        mpz_swap(w->a, w->bb);
        mpz_swap(w->bb, w->c);
    }
    ff1c_mp_str_chunked_k(w->a, s->radix, s->u, Y, k->c, k->pw);
    ff1c_mp_str_chunked_k(w->bb, s->radix, s->v, Y + s->u, k->c, k->pw);
}
#endif
