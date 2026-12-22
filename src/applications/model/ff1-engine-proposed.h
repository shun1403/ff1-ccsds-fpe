// ff1-engine-proposed.h
// 저궤도(LEO) 위성 환경 특화 FF1 – 세션 사전 계산(Session Precomputation)
//
// 핵심 아이디어:
//   위성 패스(5~15분) 동안 Key+Tweak 고정 → 패킷마다 변하는 것은 B(페이로드)뿐
//   PRF 입력을 3계층으로 명시적 분리:
//     Block 1: P_block  = (radix, n, u, |T|)   ← 세션 전체 고정
//     Block 2: T_block  = (tweak, 라운드 i)    ← 세션 + 라운드별 고정
//     Block 3..: B_blocks = NUMradix(B)         ← 패킷마다 변함
//
//   세션 시작 시 state_P, state_PT[0..9] 사전 계산 (AES 11회)
//   패킷당 라운드당: B_blocks(ceil(b/16) AES) + Expand(t-1 AES)
//   → NIST(사전계산 없음) 대비 라운드당 1 AES 절감 = 패킷당 10 AES 절감(25% for n=128)
//
// NIST와의 구조적 차이:
//   NIST Q = tweak || 0^pad || [i]_1 || NUMradix(B)_b   ← [i]와 B가 같은 블록에 혼재
//   제안  T_block = tweak_compact || 0x00 || [i]        ← [i]를 B와 완전 분리 → 사전 계산 가능
//
#pragma once

#include <cstdint>
#include <vector>
#include <string>
#include <array>
#include <stdexcept>
#include <algorithm>
#include <cstring>
#include <memory>

namespace ff1proposed {

//======================== AES-128 (Encrypt-only) =========================
namespace aes128 {
    static const uint8_t sbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };
    static const uint8_t Rcon[11] = { 0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36 };

    inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
    inline void SubBytes(uint8_t* s) { for (int i = 0; i < 16; ++i) s[i] = sbox[s[i]]; }
    inline void ShiftRows(uint8_t* s) {
        uint8_t t[16];
        t[0]=s[0]; t[1]=s[5]; t[2]=s[10]; t[3]=s[15];
        t[4]=s[4]; t[5]=s[9]; t[6]=s[14]; t[7]=s[3];
        t[8]=s[8]; t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
        t[12]=s[12]; t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
        memcpy(s, t, 16);
    }
    inline void MixColumns(uint8_t* s) {
        for (int c = 0; c < 4; ++c) {
            uint8_t* a = s + 4*c;
            uint8_t a0=a[0], a1=a[1], a2=a[2], a3=a[3];
            a[0]=(uint8_t)(xtime(a0)^(xtime(a1)^a1)^a2^a3);
            a[1]=(uint8_t)(a0^xtime(a1)^(xtime(a2)^a2)^a3);
            a[2]=(uint8_t)(a0^a1^xtime(a2)^(xtime(a3)^a3));
            a[3]=(uint8_t)((xtime(a0)^a0)^a1^a2^xtime(a3));
        }
    }
    inline void AddRoundKey(uint8_t* s, const uint8_t* rk) { for (int i=0;i<16;++i) s[i]^=rk[i]; }

    inline void KeyExpansion(const uint8_t* key, uint8_t* rk) {
        memcpy(rk, key, 16);
        uint8_t t[4];
        for (int i=4, r=1; i<44; ++i) {
            memcpy(t, rk+4*(i-1), 4);
            if (i%4==0) {
                uint8_t x=t[0]; t[0]=t[1]; t[1]=t[2]; t[2]=t[3]; t[3]=x;
                t[0]=sbox[t[0]]; t[1]=sbox[t[1]]; t[2]=sbox[t[2]]; t[3]=sbox[t[3]];
                t[0]^=Rcon[r++];
            }
            for (int j=0;j<4;++j) rk[4*i+j]=rk[4*(i-4)+j]^t[j];
        }
    }

    struct AES {
        uint8_t rk[176];
        explicit AES(const std::array<uint8_t,16>& key) { KeyExpansion(key.data(), rk); }
        void enc_block(const uint8_t in[16], uint8_t out[16]) const {
            memcpy(out, in, 16);
            AddRoundKey(out, rk);
            for (int r=1; r<=9; ++r) { SubBytes(out); ShiftRows(out); MixColumns(out); AddRoundKey(out, rk+16*r); }
            SubBytes(out); ShiftRows(out); AddRoundKey(out, rk+160);
        }
    };
} // namespace aes128

//======================== Big Integer (base 2^32, big-endian) ============
struct Big {
    std::vector<uint32_t> v;
    Big() : v({0}) {}
    explicit Big(uint64_t x) {
        if (x==0) { v={0}; return; }
        std::vector<uint32_t> t;
        while (x) { t.push_back((uint32_t)(x&0xffffffffu)); x>>=32; }
        std::reverse(t.begin(), t.end());
        v=std::move(t);
    }
    void normalize() {
        size_t i=0;
        while (i+1<v.size() && v[i]==0) ++i;
        if (i) v.erase(v.begin(), v.begin()+i);
        if (v.empty()) v={0};
    }
};

static int cmp_big(const Big& a, const Big& b) {
    if (a.v.size()!=b.v.size()) return a.v.size()<b.v.size() ? -1 : 1;
    for (size_t i=0; i<a.v.size(); ++i) if (a.v[i]!=b.v[i]) return a.v[i]<b.v[i] ? -1 : 1;
    return 0;
}
static Big add_big(const Big& a, const Big& b) {
    auto A=a.v, B=b.v;
    if (A.size()<B.size()) A.insert(A.begin(), B.size()-A.size(), 0);
    if (B.size()<A.size()) B.insert(B.begin(), A.size()-B.size(), 0);
    std::vector<uint32_t> R(A.size());
    uint64_t c=0;
    for (int i=(int)A.size()-1; i>=0; --i) {
        uint64_t s=(uint64_t)A[i]+B[i]+c;
        R[i]=(uint32_t)(s&0xffffffffu); c=s>>32;
    }
    if (c) R.insert(R.begin(),(uint32_t)c);
    Big r; r.v=std::move(R); r.normalize(); return r;
}
static Big sub_big(const Big& a, const Big& b) {
    auto A=a.v, B=b.v;
    if (B.size()<A.size()) B.insert(B.begin(), A.size()-B.size(), 0);
    std::vector<uint32_t> R(A.size());
    int64_t br=0;
    for (int i=(int)A.size()-1; i>=0; --i) {
        int64_t d=(int64_t)A[i]-(int64_t)B[i]-br;
        if (d<0) { d+=((int64_t)1<<32); br=1; } else br=0;
        R[i]=(uint32_t)d;
    }
    Big r; r.v=std::move(R); r.normalize(); return r;
}
static Big mul_small(const Big& a, uint32_t k) {
    if (k==0) return Big(0);
    std::vector<uint32_t> R(a.v.size());
    uint64_t c=0;
    for (int i=(int)a.v.size()-1; i>=0; --i) {
        uint64_t p=(uint64_t)a.v[i]*k+c;
        R[i]=(uint32_t)(p&0xffffffffu); c=p>>32;
    }
    if (c) R.insert(R.begin(),(uint32_t)c);
    Big r; r.v=std::move(R); r.normalize(); return r;
}
static Big add_small(const Big& a, uint32_t k) {
    std::vector<uint32_t> R=a.v;
    uint64_t c=k;
    for (int i=(int)R.size()-1; i>=0&&c; --i) {
        uint64_t s=(uint64_t)R[i]+c;
        R[i]=(uint32_t)(s&0xffffffffu); c=s>>32;
    }
    if (c) R.insert(R.begin(),(uint32_t)c);
    Big r; r.v=std::move(R); r.normalize(); return r;
}
static Big divmod_small(const Big& a, uint32_t d, uint32_t& rem) {
    std::vector<uint32_t> R(a.v.size());
    uint64_t r=0;
    for (size_t i=0; i<a.v.size(); ++i) {
        r=(r<<32)|a.v[i];
        R[i]=(uint32_t)(r/d); r%=d;
    }
    Big out; out.v=std::move(R); out.normalize();
    rem=(uint32_t)r; return out;
}
static Big pow_radix(uint32_t radix, size_t m) {
    Big res(1);
    for (size_t i=0; i<m; ++i) res=mul_small(res, radix);
    return res;
}
static uint64_t bitlen_big(const Big& a) {
    if (a.v.size()==1&&a.v[0]==0) return 0;
    uint64_t bits=32ull*(a.v.size()-1);
    uint32_t w=a.v[0]; int msb=31;
    while (msb>=0&&((w>>msb)&1u)==0) --msb;
    return bits+(uint64_t)(msb+1);
}
static std::vector<uint8_t> big_to_bytes_be(const Big& a, size_t minBytes) {
    std::vector<uint8_t> out;
    out.reserve(a.v.size()*4);
    for (uint32_t w : a.v) {
        out.push_back((uint8_t)((w>>24)&0xFF));
        out.push_back((uint8_t)((w>>16)&0xFF));
        out.push_back((uint8_t)((w>>8)&0xFF));
        out.push_back((uint8_t)(w&0xFF));
    }
    size_t i=0;
    while (i+1<out.size()&&out[i]==0) ++i;
    std::vector<uint8_t> r(out.begin()+i, out.end());
    if (r.empty()) r.push_back(0);
    if (minBytes==0) return r;
    if (r.size()<minBytes) {
        std::vector<uint8_t> pad(minBytes-r.size(), 0);
        pad.insert(pad.end(), r.begin(), r.end());
        return pad;
    }
    if (r.size()>minBytes) return std::vector<uint8_t>(r.end()-(ptrdiff_t)minBytes, r.end());
    return r;
}
static bool big_to_u64_if_fits(const Big& a, uint64_t& out) {
    if (a.v.size()>2) return false;
    uint64_t x=0;
    for (size_t i=0; i<a.v.size(); ++i) x=(x<<32)|(uint64_t)a.v[i];
    out=x; return true;
}

//======================== uint64_t 빠른 경로 (Big 없는 산술) =============
// Mu, Mv 모두 uint64_t에 들어갈 때 사용 (n=9, radix=10 → 10^9 < 2^64 ✓)
static inline uint64_t NUMradix_u64(const std::vector<uint32_t>& X, uint32_t radix) {
    uint64_t acc = 0;
    for (uint32_t d : X) acc = acc * radix + d;
    return acc;
}
static inline std::vector<uint32_t> STRm_u64(uint64_t x, uint32_t radix, size_t m) {
    std::vector<uint32_t> out(m, 0);
    for (size_t i = 0; i < m; ++i) {
        out[m-1-i] = (uint32_t)(x % radix);
        x /= radix;
    }
    return out;
}

//======================== NUMradix / STRm_radix =========================
static Big NUMradix(const std::vector<uint32_t>& X, uint32_t radix) {
    Big acc(0);
    for (uint32_t d : X) { acc=mul_small(acc, radix); acc=add_small(acc, d); }
    acc.normalize(); return acc;
}
static std::vector<uint32_t> STRm_radix(Big x, uint32_t radix, size_t m) {
    std::vector<uint32_t> out(m, 0);
    for (size_t i=0; i<m; ++i) {
        uint32_t r; x=divmod_small(x, radix, r); out[m-1-i]=r;
    }
    return out;
}

//======================== 스트리밍 mod =================================
struct StreamMod {
    bool use_u64=false;
    uint64_t M64=0, r64=0;
    Big M, r;

    void init(const Big& modm) {
        uint64_t tmp;
        if (big_to_u64_if_fits(modm, tmp) && tmp!=0) {
            use_u64=true; M64=tmp; r64=0;
        } else {
            use_u64=false; M=modm; r=Big(0);
        }
    }
    inline void push_byte(uint8_t byte) {
        if (use_u64) {
            uint64_t hi=(r64>>56);
            uint64_t lo=(r64<<8)|(uint64_t)byte;
            unsigned __int128 x=((unsigned __int128)hi<<64)|(unsigned __int128)lo;
            r64=(uint64_t)(x%(unsigned __int128)M64);
            return;
        }
        r=mul_small(r, 256);
        r=add_small(r, (uint32_t)byte);
        if (cmp_big(r, M)<0) return;
        uint32_t lo=1, hi=256, best=1;
        while (lo<=hi) {
            uint32_t mid=(lo+hi)/2;
            Big midM=mul_small(M, mid);
            int c=cmp_big(midM, r);
            if (c<=0) { best=mid; lo=mid+1; } else hi=mid-1;
        }
        r=sub_big(r, mul_small(M, best));
    }
    Big finish() const {
        if (use_u64) return Big(r64);
        return r;
    }
};

//======================== FF1 제안 방식: 세션 사전 계산 ====================
//
// 세션 구조 (key, radix, n, tweak 고정 시):
//
//   state_P      = AES_K(P_block)              ← 1 AES, 세션당 1회
//   state_PT[i]  = AES_K(state_P ⊕ T_block[i]) ← 10 AES, 세션당 10회
//
// 패킷당 라운드 i:
//   state_PTB    = CBC-MAC(state_PT[i], B_blocks)  ← ceil(b/16) AES
//   S_0          = state_PTB                        ← 0 AES (무료)
//   S_j          = AES_K(state_PTB ⊕ [j])          ← (t-1) AES
//   y            = StreamMod(S_0 ‖ ... ‖ S_{t-1}) mod M
//
// NIST(사전계산 없음) vs 제안(사전계산):
//   NIST  : 1(P) + ceil(Q/16)(Q) + (t-1)(Expand) = 2+ceil(b/16)+(t-1) AES/라운드
//   제안  : 0(P,T 사전) + ceil(b/16)(B) + (t-1)(Expand) = ceil(b/16)+(t-1) AES/라운드
//   절감  : 패킷당 10 AES (n=128: 25% 절감)
//
struct FF1Proposed {
    // ── 세션 고정 파라미터 ────────────────────────────────────────────────
    uint32_t radix;
    uint32_t n, u, v;
    uint32_t b;        // NUMradix(B) 인코딩 바이트 수 (= ceil(bitlen(Mv-1)/8))
    uint32_t b_padded; // 16 배수로 올림: ceil(b/16)*16
    uint32_t tu, tv;   // 라운드별 키스트림 블록 수

    Big Mu, Mv;        // 법(modulus): radix^u, radix^v

    // ── uint64_t 빠른 경로 (Mu, Mv 모두 uint64_t에 들어갈 때) ─────────────
    bool     m_fast  = false;
    uint64_t m_Mu64  = 0;
    uint64_t m_Mv64  = 0;

    // ── AES 엔진 ─────────────────────────────────────────────────────────
    aes128::AES aes;

    // ── 세션 사전 계산 상태 ───────────────────────────────────────────────
    std::array<uint8_t,16> state_P;                      // P_block 처리 후 상태
    std::array<std::array<uint8_t,16>,10> state_PT;      // T_block[i] 처리 후 상태

    // ── 생성자: 세션 초기화 (11 AES calls) ───────────────────────────────
    FF1Proposed(const std::array<uint8_t,16>& key,
                uint32_t radix_,
                uint32_t n_,
                const std::vector<uint8_t>& tweak)
        : radix(radix_), n(n_), aes(key)
    {
        if (!(2<=radix && radix<=65536))
            throw std::runtime_error("radix out of range [2..65536]");
        if (n < 2)
            throw std::runtime_error("n must be >= 2");

        u = n/2;  v = n - u;
        Mu = pow_radix(radix, u);
        Mv = pow_radix(radix, v);

        // b = ceil(bitlen(Mv-1) / 8)
        Big mv1 = sub_big(Mv, Big(1));
        b = (uint32_t)((bitlen_big(mv1) + 7) / 8);
        if (b == 0) b = 1;
        b_padded = ((b + 15) / 16) * 16;

        // t = ceil(bitlen(M-1) / 128)
        Big mu1 = sub_big(Mu, Big(1));
        tu = (uint32_t)((bitlen_big(mu1) + 127) / 128);
        tv = (uint32_t)((bitlen_big(mv1) + 127) / 128);
        if (tu == 0) tu = 1;
        if (tv == 0) tv = 1;

        // 보안 요건: radix^n >= 1,000,000
        Big rn = pow_radix(radix, n);
        if (cmp_big(rn, Big(1000000ull)) < 0)
            throw std::runtime_error("security requirement: radix^n >= 1,000,000");

        // uint64_t 빠른 경로 감지: Mu, Mv 모두 uint64_t에 들어가면 fast path 활성화
        // n=9, radix=10 → Mu=10^4=10000, Mv=10^5=100000 → 모두 uint32_t도 충분
        {
            uint64_t mu_tmp, mv_tmp;
            // 2026-09-28 수정: uint64 에 들어가기만 하면(≤ 2^64−1) 고속 경로로 가던 조건 → max(Mu, Mv) ≤ 2^56 으로 제한.
            //   M > 2^63 이면 (numA + y) 가 64비트를 넘쳐 출력이 틀렸음 (radix=10, n=38 에서 228/2000 불일치,
            //   results/review_v2/fastpath_before_fix.csv). n=27, radix=2 (M = 2^14) 의 동작은 바뀌지 않음.
            m_fast = big_to_u64_if_fits(Mu, mu_tmp) && big_to_u64_if_fits(Mv, mv_tmp)
                     && mu_tmp <= (1ull << 56) && mv_tmp <= (1ull << 56);
            if (m_fast) { m_Mu64 = mu_tmp; m_Mv64 = mv_tmp; }
        }

        // P_block (16 bytes):
        //   [0x01][0x02][0x01][radix 3B][0x0A][u 1B][n 4B][|T| 4B]
        //   NIST SP 800-38G §3 Table 1 compliant (method=1, addition=2, radix, 10, u, n, |T|)
        std::array<uint8_t,16> P_block{};
        P_block[0] = 0x01; P_block[1] = 0x02; P_block[2] = 0x01; // NIST SP 800-38G compliant
        P_block[3] = (radix>>16)&0xFF;
        P_block[4] = (radix>>8)&0xFF;
        P_block[5] = radix&0xFF;
        P_block[6] = 0x0A;
        P_block[7] = (uint8_t)(u & 0xFF);
        P_block[8]  = (n>>24)&0xFF; P_block[9]  = (n>>16)&0xFF;
        P_block[10] = (n>>8)&0xFF;  P_block[11] = n&0xFF;
        uint32_t tlen = (uint32_t)tweak.size();
        P_block[12] = (tlen>>24)&0xFF; P_block[13] = (tlen>>16)&0xFF;
        P_block[14] = (tlen>>8)&0xFF;  P_block[15] = tlen&0xFF;

        // state_P = AES_K(P_block)  [1 AES]
        {
            uint8_t out[16];
            aes.enc_block(P_block.data(), out);
            memcpy(state_P.data(), out, 16);
        }

        // T_block[i] (16 bytes):
        //   bytes 0..13 : tweak XOR-폴딩 (14바이트, 위성 환경 트윅은 통상 ≤14B)
        //   byte  14    : 0x00 (구분자)
        //   byte  15    : 라운드 인덱스 i
        //
        // state_PT[i] = AES_K(state_P ⊕ T_block[i])  [10 AES]
        for (uint32_t i = 0; i < 10; ++i) {
            auto Tblk = make_T_block(tweak, i);
            uint8_t inp[16], out[16];
            for (int k = 0; k < 16; ++k) inp[k] = state_P[k] ^ Tblk[k];
            aes.enc_block(inp, out);
            memcpy(state_PT[i].data(), out, 16);
        }
    }

    // ── T_block 생성 ──────────────────────────────────────────────────────
    static std::array<uint8_t,16> make_T_block(
        const std::vector<uint8_t>& tweak, uint32_t i)
    {
        std::array<uint8_t,16> T{};
        // tweak XOR-fold into bytes 0..13 (14 bytes)
        // 위성 환경에서 tweak은 통상 세션 ID (0~14바이트) → 충돌 없음
        for (size_t k = 0; k < tweak.size(); ++k)
            T[k % 14] ^= tweak[k];
        T[14] = 0x00;
        T[15] = (uint8_t)(i & 0xFF);
        return T;
    }

    // ── 카운터 블록 ──────────────────────────────────────────────────────
    static std::array<uint8_t,16> ctr_block(uint32_t ctr) {
        std::array<uint8_t,16> c{};
        c[12]=(ctr>>24)&0xFF; c[13]=(ctr>>16)&0xFF;
        c[14]=(ctr>>8)&0xFF;  c[15]=ctr&0xFF;
        return c;
    }

    // ── B 데이터 처리: state_PT[i] → state_PTB ───────────────────────────
    // ceil(b/16) AES calls (패킷마다 실행, 사전 계산 불가)
    std::array<uint8_t,16> process_B(
        const std::array<uint8_t,16>& base_state,
        const Big& numB_val) const
    {
        // NUMradix(B)를 b 바이트 big-endian으로 인코딩 후 16바이트 단위로 패딩
        auto Bb = big_to_bytes_be(numB_val, b);
        Bb.resize(b_padded, 0x00);

        std::array<uint8_t,16> state = base_state;
        uint8_t out[16];
        for (size_t off = 0; off < b_padded; off += 16) {
            uint8_t blk[16];
            memcpy(blk, Bb.data() + off, 16);
            for (int k = 0; k < 16; ++k) blk[k] ^= state[k];
            aes.enc_block(blk, out);
            memcpy(state.data(), out, 16);
        }
        return state;
    }

    // ── process_B 빠른 경로: b ≤ 8 (m_fast=true 시 항상 성립) ────────────
    // Big integer 없이 uint64_t numB를 b바이트 big-endian으로 직접 인코딩
    std::array<uint8_t,16> process_B_fast(
        const std::array<uint8_t,16>& base_state,
        uint64_t numB_val) const
    {
        uint8_t blk[16] = {};
        // b바이트 big-endian 인코딩 (b ≤ 8이므로 uint64_t 범위 내)
        uint64_t tmp = numB_val;
        for (int k = (int)b - 1; k >= 0; --k) {
            blk[k] = (uint8_t)(tmp & 0xFF);
            tmp >>= 8;
        }
        // XOR with base_state, AES encrypt
        for (int k = 0; k < 16; ++k) blk[k] ^= base_state[k];
        std::array<uint8_t,16> out;
        aes.enc_block(blk, out.data());
        return out;
    }

    // ── expand_and_sample 빠른 경로: uint64_t modulus ────────────────────
    // t=1 (n=9, radix=10에서 항상 성립) → S_0=state_ptb, 추가 AES 없음
    // t>1 에도 정확히 동작 (j=1..t-1 추가 AES 호출)
    uint64_t expand_and_sample_u64(
        const std::array<uint8_t,16>& state_ptb,
        uint64_t M, uint32_t t) const
    {
        // __uint128_t 스트리밍 mod (나눗셈 없는 iterative 방식)
        unsigned __int128 acc = 0;
        for (int k = 0; k < 16; ++k) { acc = (acc << 8) | state_ptb[k]; }
        acc %= (unsigned __int128)M;

        uint8_t out[16];
        for (uint32_t j = 1; j < t; ++j) {
            auto ctr = ctr_block(j);
            uint8_t inp[16];
            for (int k = 0; k < 16; ++k) inp[k] = state_ptb[k] ^ ctr[k];
            aes.enc_block(inp, out);
            for (int k = 0; k < 16; ++k) { acc = (acc << 8) | out[k]; }
            acc %= (unsigned __int128)M;
        }
        return (uint64_t)acc;
    }

    // ── Expand + StreamMod: state_PTB → y mod M ──────────────────────────
    // S_0 = state_ptb 직접 사용 (0 AES, NIST Expand와 동일 원리)
    // S_j = AES_K(state_ptb ⊕ [j])  for j=1..t-1   (t-1 AES)
    Big expand_and_sample(
        const std::array<uint8_t,16>& state_ptb,
        const Big& M, uint32_t t) const
    {
        StreamMod sm;
        sm.init(M);

        // S_0: state_ptb 직접 스트리밍 (AES 호출 없음)
        for (int k = 0; k < 16; ++k) sm.push_byte(state_ptb[k]);

        // S_j (j=1..t-1): AES_K(state_ptb ⊕ [j])
        uint8_t out[16];
        for (uint32_t j = 1; j < t; ++j) {
            auto ctr = ctr_block(j);
            uint8_t inp[16];
            for (int k = 0; k < 16; ++k) inp[k] = state_ptb[k] ^ ctr[k];
            aes.enc_block(inp, out);
            for (int k = 0; k < 16; ++k) sm.push_byte(out[k]);
        }
        return sm.finish();
    }

    // ── Feistel 암호화 빠른 경로 (uint64_t, Big integer 없음) ────────────
    std::vector<uint32_t> encrypt_fast(const std::vector<uint32_t>& X)
    {
        std::vector<uint32_t> A(X.begin(), X.begin()+u);
        std::vector<uint32_t> B(X.begin()+u, X.end());

        for (uint32_t i = 0; i < 10; ++i) {
            uint64_t Mval = (i%2==0) ? m_Mu64 : m_Mv64;
            uint32_t m    = (i%2==0) ? u : v;
            uint32_t t    = (i%2==0) ? tu : tv;

            uint64_t numB     = NUMradix_u64(B, radix);
            auto     state_pb = process_B_fast(state_PT[i], numB);
            uint64_t y        = expand_and_sample_u64(state_pb, Mval, t);

            uint64_t numA = NUMradix_u64(A, radix);
            uint64_t suma = (numA + y) % Mval;

            auto C = STRm_u64(suma, radix, m);
            A.swap(B);
            B.swap(C);
        }

        std::vector<uint32_t> Y(A);
        Y.insert(Y.end(), B.begin(), B.end());
        return Y;
    }

    // ── Feistel 복호화 빠른 경로 ─────────────────────────────────────────
    std::vector<uint32_t> decrypt_fast(const std::vector<uint32_t>& X)
    {
        std::vector<uint32_t> A(X.begin(), X.begin()+u);
        std::vector<uint32_t> B(X.begin()+u, X.end());

        for (int32_t i = 9; i >= 0; --i) {
            uint64_t Mval = ((uint32_t)i%2==0) ? m_Mu64 : m_Mv64;
            uint32_t m    = ((uint32_t)i%2==0) ? u : v;
            uint32_t t    = ((uint32_t)i%2==0) ? tu : tv;

            uint64_t numA     = NUMradix_u64(A, radix);
            auto     state_pb = process_B_fast(state_PT[i], numA);
            uint64_t y        = expand_and_sample_u64(state_pb, Mval, t);

            uint64_t numB = NUMradix_u64(B, radix);
            uint64_t diff = (numB >= y) ? (numB - y) : (numB + Mval - y);

            auto C = STRm_u64(diff, radix, m);
            B.swap(A);
            A.swap(C);
        }

        std::vector<uint32_t> Y(A);
        Y.insert(Y.end(), B.begin(), B.end());
        return Y;
    }

    // ── Feistel 암호화 (세션 상태 재사용) ────────────────────────────────
    std::vector<uint32_t> encrypt(const std::vector<uint32_t>& X)
    {
        if ((uint32_t)X.size() != n)
            throw std::runtime_error("input length must equal session n");
        if (m_fast) return encrypt_fast(X);

        std::vector<uint32_t> A(X.begin(), X.begin()+u);
        std::vector<uint32_t> B(X.begin()+u, X.end());

        for (uint32_t i = 0; i < 10; ++i) {
            uint32_t m;
            const Big* Mptr;
            uint32_t t;
            if (i%2==0) { m=u; Mptr=&Mu; t=tu; }
            else        { m=v; Mptr=&Mv; t=tv; }

            // 사전 계산된 state_PT[i]를 출발점으로 B 처리
            Big numB = NUMradix(B, radix);
            auto state_ptb = process_B(state_PT[i], numB);

            // 키스트림 생성 + mod M
            Big y = expand_and_sample(state_ptb, *Mptr, t);

            // Feistel 스텝: c = (NUMradix(A) + y) mod M
            Big numA = NUMradix(A, radix);
            Big suma = add_big(numA, y);
            if (cmp_big(suma, *Mptr) >= 0) suma = sub_big(suma, *Mptr);

            std::vector<uint32_t> C = STRm_radix(suma, radix, m);
            A.swap(B);
            B.swap(C);
        }

        std::vector<uint32_t> Y;
        Y.insert(Y.end(), A.begin(), A.end());
        Y.insert(Y.end(), B.begin(), B.end());
        return Y;
    }

    // ── Feistel 복호화 (세션 상태 재사용) ────────────────────────────────
    // encrypt의 역순: 라운드 9→0, process_B에 A 사용, 뺄셈 mod M
    std::vector<uint32_t> decrypt(const std::vector<uint32_t>& X)
    {
        if ((uint32_t)X.size() != n)
            throw std::runtime_error("input length must equal session n");
        if (m_fast) return decrypt_fast(X);

        std::vector<uint32_t> A(X.begin(), X.begin()+u);
        std::vector<uint32_t> B(X.begin()+u, X.end());

        for (int32_t i = 9; i >= 0; --i) {
            uint32_t m;
            const Big* Mptr;
            uint32_t t;
            if ((uint32_t)i%2==0) { m=u; Mptr=&Mu; t=tu; }
            else                   { m=v; Mptr=&Mv; t=tv; }

            // 사전 계산된 state_PT[i]를 출발점으로 A 처리 (decrypt 차이점: A 사용)
            Big numA = NUMradix(A, radix);
            auto state_ptb = process_B(state_PT[i], numA);

            // 키스트림 생성 + mod M (암호화와 동일)
            Big y = expand_and_sample(state_ptb, *Mptr, t);

            // Feistel 역스텝: c = (NUMradix(B) - y) mod M
            Big numB = NUMradix(B, radix);
            Big diff;
            if (cmp_big(numB, y) >= 0)
                diff = sub_big(numB, y);
            else
                diff = sub_big(add_big(numB, *Mptr), y);

            std::vector<uint32_t> C = STRm_radix(diff, radix, m);
            // B = A; A = C (역방향 스왑)
            B.swap(A);
            A.swap(C);
        }

        std::vector<uint32_t> Y;
        Y.insert(Y.end(), A.begin(), A.end());
        Y.insert(Y.end(), B.begin(), B.end());
        return Y;
    }
};

//======================== 유틸 ==========================================
static std::array<uint8_t,16> parse_key_hex(const std::string& s) {
    std::array<uint8_t,16> key{};
    if (s.size()!=32) throw std::runtime_error("AES-128 key must be 32 hex chars");
    for (size_t i=0; i<16; ++i) {
        auto hv=[](char c)->int{
            if ('0'<=c&&c<='9') return c-'0';
            if ('a'<=c&&c<='f') return c-'a'+10;
            if ('A'<=c&&c<='F') return c-'A'+10;
            return -1;
        };
        int hi=hv(s[2*i]), lo=hv(s[2*i+1]);
        if (hi<0||lo<0) throw std::runtime_error("invalid hex in key");
        key[i]=(uint8_t)((hi<<4)|lo);
    }
    return key;
}

static uint32_t calc_minlen(uint32_t radix) __attribute__((unused));
static uint32_t calc_minlen(uint32_t radix) {
    uint64_t p=1; uint32_t m=0;
    while (p<1000000ULL) { p*=radix; ++m; }
    return m;
}

//======================== NS-3 통합 API =================================
// (1) 세션 기반 API: FF1Proposed 객체를 생성해 재사용 (권장)
//     FF1Proposed session(key, radix, n, tweak);
//     session.encrypt(digits);  ← 패킷마다 호출
//
// (2) 호환 API: 패킷마다 새 객체 생성 (하위 호환, 사전 계산 효과 없음)
inline void EncryptAsciiDigitBytesInPlace(
    std::vector<uint8_t>& payload,
    uint32_t radix,
    const std::string& keyHex,
    const std::vector<uint8_t>& tweakBytes)
{
    auto key = parse_key_hex(keyHex);
    uint32_t n = (uint32_t)payload.size();

    std::vector<uint32_t> digits;
    digits.reserve(n);
    for (uint8_t b : payload) {
        uint32_t d = (uint32_t)(b - '0');
        if (d >= radix) throw std::runtime_error("payload digit out of radix range");
        digits.push_back(d);
    }

    FF1Proposed session(key, radix, n, tweakBytes);
    auto result = session.encrypt(digits);

    for (size_t i = 0; i < payload.size(); ++i)
        payload[i] = (uint8_t)('0' + result[i]);
}

inline void DecryptAsciiDigitBytesInPlace(
    std::vector<uint8_t>& payload,
    uint32_t radix,
    const std::string& keyHex,
    const std::vector<uint8_t>& tweakBytes)
{
    auto key = parse_key_hex(keyHex);
    uint32_t n = (uint32_t)payload.size();

    std::vector<uint32_t> digits;
    digits.reserve(n);
    for (uint8_t b : payload) {
        uint32_t d = (uint32_t)(b - '0');
        if (d >= radix) throw std::runtime_error("payload digit out of radix range");
        digits.push_back(d);
    }

    FF1Proposed session(key, radix, n, tweakBytes);
    auto result = session.decrypt(digits);

    for (size_t i = 0; i < payload.size(); ++i)
        payload[i] = (uint8_t)('0' + result[i]);
}

} // namespace ff1proposed
