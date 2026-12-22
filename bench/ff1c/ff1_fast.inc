/* ff1_fast.inc — 고정폭 산술 FF1 구성 B·D·D32·Dbit. AES 백엔드마다 한 번씩 포함한다.
 * 포함하기 전에 정의할 것:  AES_T (문맥 타입), AES_ENC(ctx, in16, out16), SFX(name) (함수 이름 접미사)
 * 절차는 bench/review_v3/ff1_stack.h (vs::B), ff1_all.h (v3::AccelZ) 와 줄 단위로 같게 옮겼다.
 * 2026-12-09: B·D·D32 는 반쪽 A·B 를 정수로 두고 라운드를 돈다(원고 표 3, 알고리즘 1; Yang 재구현 Y 와 같은 방식).
 *   자릿수 ↔ 정수 변환은 입력과 출력에서 한 번씩이고, 출력은 이전 판과 같다(xcheck). 라운드마다 변환하던 이전 판은
 *   bench/ff1c_snapshot_20261207/ 에 있고, 2026-12-07 까지의 캠페인 값은 그 판으로 잰 것이다. */

static inline void SFX(cbc_)(const AES_T *aes, const uint8_t *start16, const uint8_t *Q, uint32_t ql, uint8_t st[16])
{
    uint8_t blk[16];
    if (start16) memcpy(st, start16, 16);
    for (uint32_t off = 0; off < ql; off += 16) {
        for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
        AES_ENC(aes, blk, st);
    }
}

/* y = NUM(S[0..d-1]) mod M,  S = R ‖ CIPH(R⊕[1]) ‖ …  (NIST Alg.7 step 6.iv–vi) — gen::sample_u64 */
static inline uint64_t SFX(sample_u64_)(const AES_T *aes, const uint8_t R[16], uint32_t d, uint64_t M)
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
        acc = (acc * 256 + byte) % M;
    }
    return acc;
}
static inline uint32_t SFX(sample_u32_)(const AES_T *aes, const uint8_t R[16], uint32_t d, uint32_t M)
{
    uint32_t acc = 0;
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

/* ───── B: 사전연산 없음, uint64 (vs::B) ───── */
int SFX(ff1_B_encrypt)(uint32_t radix, const AES_T *aes, const uint8_t *tw, uint32_t t,
                       const uint32_t *X, uint32_t n, uint32_t *Y)
{
    int e = ff1c_check_domain(radix, n);
    if (e) return e;
    if (n > FF1C_NMAX) return FF1C_E_N;
    const uint32_t u = n / 2, v = n - u;
    uint64_t Mu, Mv;
    if (!ff1c_pow_below_u64(radix, u, FF1C_U64_LIMIT, &Mu) || !ff1c_pow_below_u64(radix, v, FF1C_U64_LIMIT, &Mv))
        return FF1C_E_FAST;
    const uint32_t b = (ff1c_bitlen_u64(Mv - 1) + 7) / 8, d = 4 * ((b + 3) / 4) + 4;
    const uint32_t ql = ff1c_q_len(t, b);
    if (ql > FF1C_QMAX) return FF1C_E_TWEAK;
    uint8_t P[16];
    ff1c_make_P(P, radix, u, n, t);
    uint64_t a = 0, bv = 0;                     /* 반쪽 A·B 를 정수로 (변환은 입력에서 한 번) */
    for (uint32_t k = 0; k < u; ++k) a = a * radix + X[k];
    for (uint32_t k = 0; k < v; ++k) bv = bv * radix + X[u + k];
    static const uint8_t Z0[16] = {0};
    uint8_t nb[8], Q[FF1C_QMAX], R[16];
    for (uint32_t i = 0; i < 10; ++i) {
        const uint64_t M = (i % 2 == 0) ? Mu : Mv;
        ff1c_put_be64(nb, bv, b);
        memset(Q, 0, ql);                       /* vs::build_Q */
        if (t) memcpy(Q, tw, t);
        Q[ql - b - 1] = (uint8_t)i;
        memcpy(Q + ql - b, nb, b);
        SFX(cbc_)(aes, Z0, P, 16, R);           /* CBC-MAC(P ‖ Q), IV = 0 */
        SFX(cbc_)(aes, 0, Q, ql, R);
        uint64_t c = a + SFX(sample_u64_)(aes, R, d, M);   /* a < M, y < M */
        if (c >= M) c -= M;
        a = bv; bv = c;
    }
    for (uint32_t k = 0; k < u; ++k) { Y[u - 1 - k] = (uint32_t)(a % radix); a /= radix; }      /* 출력에서 한 번 */
    for (uint32_t k = 0; k < v; ++k) { Y[u + v - 1 - k] = (uint32_t)(bv % radix); bv /= radix; }
    return FF1C_OK;
}

/* ───── D: P-블록 사전연산, uint64 = Accelerated FF1 (v3::AccelZ) ───── */
int SFX(ff1_D_init)(ff1_D *s, const AES_T *aes, uint32_t radix, uint32_t n, uint32_t t)
{
    int e = ff1c_check_domain(radix, n);
    if (e) return e;
    if (n > FF1C_NMAX) return FF1C_E_N;
    s->aes = aes; s->radix = radix; s->n = n;
    s->u = n / 2; s->v = n - s->u;
    if (!ff1c_pow_below_u64(radix, s->u, FF1C_U64_LIMIT, &s->Mu) || !ff1c_pow_below_u64(radix, s->v, FF1C_U64_LIMIT, &s->Mv))
        return FF1C_E_FAST;
    s->b = (ff1c_bitlen_u64(s->Mv - 1) + 7) / 8;
    s->d = 4 * ((s->b + 3) / 4) + 4;
    s->t = t;
    s->ql = ff1c_q_len(t, s->b);
    if (s->ql > FF1C_QMAX) return FF1C_E_TWEAK;
    uint8_t P[16];
    ff1c_make_P(P, radix, s->u, n, t);
    AES_ENC(aes, P, s->stateP);
    return FF1C_OK;
}

static inline uint64_t SFX(D_num_)(const ff1_D *s, const uint32_t *X, uint32_t len)
{
    uint64_t a = 0;
    for (uint32_t i = 0; i < len; ++i) a = a * s->radix + X[i];
    return a;
}
static inline void SFX(D_str_)(const ff1_D *s, uint64_t x, uint32_t m, uint32_t *out)
{
    const uint64_t r = s->radix;   /* 지역 변수로: out[] 에 쓴 뒤 s->radix 를 다시 읽지 않아 % 와 / 가 나눗셈 한 번이 된다 (2026-12-10) */
    for (uint32_t i = 0; i < m; ++i) { const uint64_t q = x / r; out[m - 1 - i] = (uint32_t)(x - q * r); x = q; }
}
static inline uint64_t SFX(D_round_y_)(const ff1_D *s, const uint8_t *tw, uint32_t i, uint64_t numX, uint64_t M)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint8_t Q[FF1C_QMAX];
    memset(Q, 0, s->ql);   /* 쓰는 ql 바이트만 0 으로 (B·GMP 구성과 같게; 보드 newlib-nano memset 은 바이트 반복, 2026-12-10) */
    if (s->t) memcpy(Q, tw, s->t);
    Q[s->ql - s->b - 1] = (uint8_t)i;
    ff1c_put_be64(Q + s->ql - s->b, numX, s->b);
    uint8_t st[16], blk[16];
    memcpy(st, s->stateP, 16);
    for (uint32_t off = 0; off < s->ql; off += 16) {
        for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
        AES_ENC(aes, blk, st);
    }
    return SFX(sample_u64_)(aes, st, s->d, M);
}
void SFX(ff1_D_encrypt)(const ff1_D *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y)
{
    uint64_t a = SFX(D_num_)(s, X, s->u), b = SFX(D_num_)(s, X + s->u, s->v);   /* 변환은 입력에서 한 번 */
    for (uint32_t i = 0; i < 10; ++i) {
        const uint64_t M = (i % 2 == 0) ? s->Mu : s->Mv;
        uint64_t c = a + SFX(D_round_y_)(s, tw, i, b, M);   /* a < M, y < M */
        if (c >= M) c -= M;
        a = b; b = c;
    }
    SFX(D_str_)(s, a, s->u, Y);                  /* 출력에서 한 번 */
    SFX(D_str_)(s, b, s->v, Y + s->u);
}

/* ───── D32: D 와 같은 절차, uint32 산술 (M ≤ 2^24) ───── */
int SFX(ff1_D32_init)(ff1_D32 *s, const AES_T *aes, uint32_t radix, uint32_t n, uint32_t t)
{
    int e = ff1c_check_domain(radix, n);
    if (e) return e;
    if (n > FF1C_NMAX) return FF1C_E_N;
    s->aes = aes; s->radix = radix; s->n = n;
    s->u = n / 2; s->v = n - s->u;
    uint64_t Mu, Mv;
    if (!ff1c_pow_below_u64(radix, s->u, FF1C_U32_LIMIT, &Mu) || !ff1c_pow_below_u64(radix, s->v, FF1C_U32_LIMIT, &Mv))
        return FF1C_E_FAST;
    s->Mu = (uint32_t)Mu; s->Mv = (uint32_t)Mv;
    s->b = (ff1c_bitlen_u64(Mv - 1) + 7) / 8;
    s->d = 4 * ((s->b + 3) / 4) + 4;
    s->t = t;
    s->ql = ff1c_q_len(t, s->b);
    if (s->ql > FF1C_QMAX) return FF1C_E_TWEAK;
    uint8_t P[16];
    ff1c_make_P(P, radix, s->u, n, t);
    AES_ENC(aes, P, s->stateP);
    return FF1C_OK;
}
static inline uint32_t SFX(D32_num_)(const ff1_D32 *s, const uint32_t *X, uint32_t len)
{
    uint32_t a = 0;
    for (uint32_t i = 0; i < len; ++i) a = a * s->radix + X[i];
    return a;
}
static inline void SFX(D32_str_)(const ff1_D32 *s, uint32_t x, uint32_t m, uint32_t *out)
{
    const uint32_t r = s->radix;   /* D_str_ 와 같은 까닭 (2026-12-10) */
    for (uint32_t i = 0; i < m; ++i) { const uint32_t q = x / r; out[m - 1 - i] = x - q * r; x = q; }
}
static inline uint32_t SFX(D32_round_y_)(const ff1_D32 *s, const uint8_t *tw, uint32_t i, uint32_t numX, uint32_t M)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint8_t Q[FF1C_QMAX];
    memset(Q, 0, s->ql);   /* 쓰는 ql 바이트만 0 으로 (B·GMP 구성과 같게; 보드 newlib-nano memset 은 바이트 반복, 2026-12-10) */
    if (s->t) memcpy(Q, tw, s->t);
    Q[s->ql - s->b - 1] = (uint8_t)i;
    ff1c_put_be32(Q + s->ql - s->b, numX, s->b);
    uint8_t st[16], blk[16];
    memcpy(st, s->stateP, 16);
    for (uint32_t off = 0; off < s->ql; off += 16) {
        for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
        AES_ENC(aes, blk, st);
    }
    return SFX(sample_u32_)(aes, st, s->d, M);
}
void SFX(ff1_D32_encrypt)(const ff1_D32 *s, const uint8_t *tw, const uint32_t *X, uint32_t *Y)
{
    uint32_t a = SFX(D32_num_)(s, X, s->u), b = SFX(D32_num_)(s, X + s->u, s->v);
    for (uint32_t i = 0; i < 10; ++i) {
        const uint32_t M = (i % 2 == 0) ? s->Mu : s->Mv;
        uint32_t c = a + SFX(D32_round_y_)(s, tw, i, b, M);   /* a < M ≤ 2^24, y < M */
        if (c >= M) c -= M;
        a = b; b = c;
    }
    SFX(D32_str_)(s, a, s->u, Y);
    SFX(D32_str_)(s, b, s->v, Y + s->u);
}

/* ───── Dbit: radix 2 비트 묶음 (20 ≤ n ≤ 32) ─────
 * 반쪽 A·B 를 정수(비트열)로 둔다. NUM_2(B) = B, b = ⌈v/8⌉ = 2, d = 8 이므로 S = R[0..7] 이고
 * y = NUM(S) mod 2^m = R[6..7] 의 하위 m 비트(m ≤ 16), c = (A + y) mod 2^m = 마스크. Q 구성과 CBC 는 D 와 같다. */
int SFX(ff1_Dbit_init)(ff1_Dbit *s, const AES_T *aes, uint32_t n, uint32_t t)
{
    if (n < 20 || n > 32) return FF1C_E_N;     /* 2^n ≥ 10^6 ⇔ n ≥ 20; 반쪽 ≤ 16 비트 */
    s->aes = aes; s->n = n;
    s->u = n / 2; s->v = n - s->u;
    s->b = (s->v + 7) / 8;                     /* = (bitlen(2^v − 1) + 7) / 8 */
    s->t = t;
    s->ql = ff1c_q_len(t, s->b);
    if (s->ql > FF1C_QMAX) return FF1C_E_TWEAK;
    s->mask_u = (1u << s->u) - 1u;
    s->mask_v = (1u << s->v) - 1u;
    uint8_t P[16];
    ff1c_make_P(P, 2, s->u, n, t);
    AES_ENC(aes, P, s->stateP);
    return FF1C_OK;
}
uint32_t SFX(ff1_Dbit_encrypt)(const ff1_Dbit *s, const uint8_t *tw, uint32_t x)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint32_t A = x >> s->v, B = x & s->mask_v;
    for (uint32_t i = 0; i < 10; ++i) {
        const uint32_t mask = (i % 2 == 0) ? s->mask_u : s->mask_v;
        uint8_t Q[FF1C_QMAX];
        memset(Q, 0, s->ql);   /* 쓰는 ql 바이트만 0 으로 (B·GMP 구성과 같게; 보드 newlib-nano memset 은 바이트 반복, 2026-12-10) */
        if (s->t) memcpy(Q, tw, s->t);
        Q[s->ql - s->b - 1] = (uint8_t)i;
        ff1c_put_be32(Q + s->ql - s->b, B, s->b);
        uint8_t st[16], blk[16];
        memcpy(st, s->stateP, 16);
        for (uint32_t off = 0; off < s->ql; off += 16) {
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
            AES_ENC(aes, blk, st);
        }
        const uint32_t y = (((uint32_t)st[6] << 8) | st[7]) & mask;
        const uint32_t c = (A + y) & mask;
        A = B;
        B = c;
    }
    return (A << s->v) | B;
}

/* ───── Dbit64: radix 2 비트 묶음 (20 ≤ n ≤ 64), 2026-12-06 추가 — 카운터 은닉 설계(41·57비트)용 ─────
 * Dbit 와 같은 절차를 반쪽 ≤ 32 비트로 넓혔다. v ≤ 32 → b = ⌈v/8⌉ ≤ 4, d = 4⌈b/4⌉ + 4 = 8 이므로 S = R[0..7] 그대로이고(추가 AES 없음)
 * y = NUM(S) mod 2^m = R[4..7](big-endian 32비트)의 하위 m 비트(m ≤ 32), c = (A + y) mod 2^m = uint32 덧셈(2^32 에서 감김) 뒤 마스크.
 * n ≤ 32 에서는 m ≤ 16 이라 R[4..5] 가 마스크로 지워지므로 Dbit 와 같은 값을 낸다.
 * 마스크는 1ull 로 만든다(m = 32 에서 1u << 32 는 정의되지 않은 동작). Q 구성과 CBC 는 Dbit 와 같다. */
int SFX(ff1_Dbit64_init)(ff1_Dbit64 *s, const AES_T *aes, uint32_t n, uint32_t t)
{
    if (n < 20 || n > 64) return FF1C_E_N;     /* 2^n ≥ 10^6 ⇔ n ≥ 20; 반쪽 ≤ 32 비트 */
    s->aes = aes; s->n = n;
    s->u = n / 2; s->v = n - s->u;
    s->b = (s->v + 7) / 8;                     /* = (bitlen(2^v − 1) + 7) / 8 ≤ 4 */
    s->t = t;
    s->ql = ff1c_q_len(t, s->b);
    if (s->ql > FF1C_QMAX) return FF1C_E_TWEAK;
    s->mask_u = (uint32_t)((1ull << s->u) - 1u);
    s->mask_v = (uint32_t)((1ull << s->v) - 1u);
    uint8_t P[16];
    ff1c_make_P(P, 2, s->u, n, t);
    AES_ENC(aes, P, s->stateP);
    return FF1C_OK;
}
uint64_t SFX(ff1_Dbit64_encrypt)(const ff1_Dbit64 *s, const uint8_t *tw, uint64_t x)
{
    const AES_T *aes = (const AES_T *)s->aes;
    uint32_t A = (uint32_t)(x >> s->v), B = (uint32_t)x & s->mask_v;
    for (uint32_t i = 0; i < 10; ++i) {
        const uint32_t mask = (i % 2 == 0) ? s->mask_u : s->mask_v;
        uint8_t Q[FF1C_QMAX];
        memset(Q, 0, s->ql);   /* 쓰는 ql 바이트만 0 으로 (B·GMP 구성과 같게; 보드 newlib-nano memset 은 바이트 반복, 2026-12-10) */
        if (s->t) memcpy(Q, tw, s->t);
        Q[s->ql - s->b - 1] = (uint8_t)i;
        ff1c_put_be32(Q + s->ql - s->b, B, s->b);
        uint8_t st[16], blk[16];
        memcpy(st, s->stateP, 16);
        for (uint32_t off = 0; off < s->ql; off += 16) {
            for (int k = 0; k < 16; ++k) blk[k] = Q[off + k] ^ st[k];
            AES_ENC(aes, blk, st);
        }
        const uint32_t y = (((uint32_t)st[4] << 24) | ((uint32_t)st[5] << 16) | ((uint32_t)st[6] << 8) | st[7]) & mask;
        const uint32_t c = (A + y) & mask;
        A = B;
        B = c;
    }
    return ((uint64_t)A << s->v) | B;
}
