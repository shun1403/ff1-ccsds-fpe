// ff1-engine-aesgcm.h
// AES-128-GCM following NIST SP 800-38D
//
// Key size  : 128 bits (16 bytes)
// IV/Nonce  : 96 bits (12 bytes) – deterministic construction per §8.2.1
//             IV = 0x00000000 (4 bytes, fixed field) || seq_num (8 bytes, big-endian)
// Tag size  : 128 bits (16 bytes)
// AAD       : none (empty) in this simulation scenario
//
// Length overhead vs FF1-FPE:
//   FF1-FPE  → ciphertext length == plaintext length  (0 byte overhead)
//   AES-GCM  → ciphertext length == plaintext length + 16 (GCM tag overhead)
//
// This is the key motivation for FPE in bandwidth-constrained LEO links.
//
#pragma once

#include "ff1-engine-proposed.h"  // reuse ff1proposed::aes128::AES + parse_key_hex

#include <cstdint>
#include <cstring>
#include <vector>
#include <array>
#include <string>

namespace aesgcm {

// ── internal helpers ────────────────────────────────────────────────────────

// Wrap AES-128 enc_block with a stateless call
static inline void aes_enc(const std::array<uint8_t,16>& key,
                            const uint8_t in[16], uint8_t out[16])
{
    ff1proposed::aes128::AES aes(key);
    aes.enc_block(in, out);
}

// GF(2^128) multiplication per NIST SP 800-38D Algorithm 1
// Polynomial: x^128 + x^7 + x^2 + x + 1
// Bit convention: leftmost bit = coefficient of x^127
static void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16])
{
    uint8_t V[16];
    memset(Z, 0, 16);
    memcpy(V, Y, 16);

    for (int i = 0; i < 128; i++)
    {
        // Check i-th bit of X (MSB first: X[0] bit7 = x^127)
        if (X[i / 8] & (0x80u >> (i % 8)))
        {
            for (int j = 0; j < 16; j++) Z[j] ^= V[j];
        }
        // V = rightshift(V) in GF(2^128)
        bool lsb = V[15] & 0x01u;
        for (int j = 15; j > 0; j--)
            V[j] = (uint8_t)((V[j] >> 1) | (V[j-1] << 7));
        V[0] >>= 1;
        // If lsb was 1, reduce: V ^= R = 0xE1 || 0^120
        if (lsb) V[0] ^= 0xE1u;
    }
}

// Accumulate one GHASH pass over data of given length into state Y
// Processes ceil(len/16) blocks; last block is zero-padded (NIST §6.4)
static void ghash_update(const uint8_t H[16],
                         const uint8_t* data, size_t len,
                         uint8_t Y[16])
{
    for (size_t i = 0; i < len; i += 16)
    {
        uint8_t Xi[16] = {};
        size_t blen = (len - i >= 16) ? 16u : (len - i);
        memcpy(Xi, data + i, blen);
        for (int j = 0; j < 16; j++) Y[j] ^= Xi[j];
        uint8_t tmp[16];
        gf128_mul(Y, H, tmp);
        memcpy(Y, tmp, 16);
    }
}

// Increment the rightmost 32 bits of block (big-endian counter per NIST §6.2)
static inline void inc32(uint8_t block[16])
{
    for (int i = 15; i >= 12; i--)
    {
        if (++block[i] != 0) break;
    }
}

// GCTR function (NIST SP 800-38D §6.5)
// Encrypts/decrypts X starting from counter ICB; result written to Y
static void gctr(const std::array<uint8_t,16>& key,
                 const uint8_t ICB[16],
                 const uint8_t* X, size_t xlen,
                 uint8_t* Y)
{
    if (xlen == 0) return;
    uint8_t CB[16];
    memcpy(CB, ICB, 16);
    size_t offset = 0;
    while (offset < xlen)
    {
        uint8_t E[16];
        aes_enc(key, CB, E);
        size_t block = (xlen - offset >= 16) ? 16u : (xlen - offset);
        for (size_t i = 0; i < block; i++)
            Y[offset + i] = X[offset + i] ^ E[i];
        offset += block;
        if (offset < xlen) inc32(CB);
    }
}

// ── public API ──────────────────────────────────────────────────────────────

// Construct deterministic 12-byte IV from 32-bit sequence number
// Format per NIST SP 800-38D §8.2.1:
//   fixed_field (4 bytes, all zeros) || invocation_field (8 bytes)
//   invocation_field = 0x00000000 || seq (4 bytes, big-endian)
static inline void make_iv(uint32_t seq, uint8_t iv[12])
{
    memset(iv, 0, 12);
    iv[8]  = (uint8_t)(seq >> 24);
    iv[9]  = (uint8_t)(seq >> 16);
    iv[10] = (uint8_t)(seq >>  8);
    iv[11] = (uint8_t)(seq);
}

// AES-128-GCM encrypt (NIST SP 800-38D Algorithm 4)
// Returns: ciphertext (same length as plaintext) || 16-byte GCM tag
// Total output length = plaintext.size() + 16
inline std::vector<uint8_t> EncryptGcm(const std::vector<uint8_t>& plaintext,
                                  uint32_t seq,
                                  const std::string& keyHex)
{
    auto key = ff1proposed::parse_key_hex(keyHex);

    uint8_t iv[12];
    make_iv(seq, iv);

    // Step 1: H = AES_K(0^128)
    uint8_t H[16] = {};
    {
        uint8_t zero[16] = {};
        aes_enc(key, zero, H);
    }

    // Step 2: J0 = IV || 0^31 || 1  (since IV is exactly 96 bits)
    uint8_t J0[16] = {};
    memcpy(J0, iv, 12);
    J0[15] = 0x01u;

    // Step 3: C = GCTR(K, inc32(J0), P)
    uint8_t ICB[16];
    memcpy(ICB, J0, 16);
    inc32(ICB);

    std::vector<uint8_t> ciphertext(plaintext.size());
    gctr(key, ICB, plaintext.data(), plaintext.size(), ciphertext.data());

    // Step 4: S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
    // AAD is empty → len(A) = 0
    uint8_t S[16] = {};
    // No AAD block to process
    ghash_update(H, ciphertext.data(), ciphertext.size(), S);

    // Length block: [len(A)]_64 || [len(C)]_64  (bits, big-endian)
    uint8_t len_block[16] = {};
    uint64_t ct_bits = (uint64_t)ciphertext.size() * 8;
    for (int i = 15; i >= 8; i--)
    {
        len_block[i] = (uint8_t)(ct_bits & 0xFFu);
        ct_bits >>= 8;
    }
    for (int j = 0; j < 16; j++) S[j] ^= len_block[j];
    {
        uint8_t tmp[16];
        gf128_mul(S, H, tmp);
        memcpy(S, tmp, 16);
    }

    // Step 5: T = MSB_128(GCTR(K, J0, S))
    uint8_t tag[16];
    gctr(key, J0, S, 16, tag);

    // Output: ciphertext || tag
    std::vector<uint8_t> out;
    out.reserve(ciphertext.size() + 16);
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag, tag + 16);
    return out;
}

// AES-128-GCM decrypt + verify (NIST SP 800-38D Algorithm 5)
// input = ciphertext || 16-byte tag
// Returns plaintext if tag valid, empty vector if authentication fails
inline std::vector<uint8_t> DecryptGcm(const std::vector<uint8_t>& ct_with_tag,
                                  uint32_t seq,
                                  const std::string& keyHex)
{
    if (ct_with_tag.size() < 16) return {};

    auto key = ff1proposed::parse_key_hex(keyHex);

    uint8_t iv[12];
    make_iv(seq, iv);

    size_t ct_len = ct_with_tag.size() - 16;
    const uint8_t* ct  = ct_with_tag.data();
    const uint8_t* tag_in = ct_with_tag.data() + ct_len;

    // Step 1: H = AES_K(0^128)
    uint8_t H[16] = {};
    {
        uint8_t zero[16] = {};
        aes_enc(key, zero, H);
    }

    // Step 2: J0
    uint8_t J0[16] = {};
    memcpy(J0, iv, 12);
    J0[15] = 0x01u;

    // Step 3: P = GCTR(K, inc32(J0), C)
    uint8_t ICB[16];
    memcpy(ICB, J0, 16);
    inc32(ICB);
    std::vector<uint8_t> plaintext(ct_len);
    gctr(key, ICB, ct, ct_len, plaintext.data());

    // Step 4: Compute expected tag
    uint8_t S[16] = {};
    ghash_update(H, ct, ct_len, S);

    uint8_t len_block[16] = {};
    uint64_t ct_bits = (uint64_t)ct_len * 8;
    for (int i = 15; i >= 8; i--)
    {
        len_block[i] = (uint8_t)(ct_bits & 0xFFu);
        ct_bits >>= 8;
    }
    for (int j = 0; j < 16; j++) S[j] ^= len_block[j];
    {
        uint8_t tmp[16];
        gf128_mul(S, H, tmp);
        memcpy(S, tmp, 16);
    }

    uint8_t tag_expected[16];
    gctr(key, J0, S, 16, tag_expected);

    // Constant-time tag comparison
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (tag_expected[i] ^ tag_in[i]);
    if (diff != 0) return {};  // Authentication failed

    return plaintext;
}

} // namespace aesgcm

// ============================================================================
// AES-128-CTR  (NIST SP 800-38A, Section 6.5)
// ============================================================================
// Key size  : 128 bits (16 bytes)
// Counter   : 128 bits — initial value derived deterministically from seq_num
//             CTR0 = 0x00000000_00000000 || seq_num (big-endian, 8 bytes)
//             Note: full 128-bit counter (inc128, not inc32) for simplicity;
//             NIST SP 800-38A allows any standard incrementing function.
// Overhead  : 0 bytes — ciphertext length == plaintext length
//             (same as FF1-FPE, unlike AES-GCM which adds 16-byte tag)
// No auth   : CTR provides confidentiality only; no integrity/authenticity.
//             This is intentional for the overhead comparison with FF1-FPE.
// ============================================================================
namespace aesctr {

// Construct 16-byte initial counter block from sequence number
// Format: 0^64 || seq_num (64-bit big-endian)
static inline void make_ctr0(uint32_t seq, uint8_t ctr[16])
{
    memset(ctr, 0, 16);
    // Store seq in bytes 12-15 (big-endian) within the invocation field
    ctr[12] = (uint8_t)(seq >> 24);
    ctr[13] = (uint8_t)(seq >> 16);
    ctr[14] = (uint8_t)(seq >>  8);
    ctr[15] = (uint8_t)(seq);
}

// Increment full 128-bit counter (big-endian) per NIST SP 800-38A
static inline void inc128(uint8_t ctr[16])
{
    for (int i = 15; i >= 0; i--)
    {
        if (++ctr[i] != 0) break;
    }
}

// AES-128-CTR encrypt/decrypt (symmetric operation)
// Returns ciphertext of same length as plaintext — zero length overhead
inline std::vector<uint8_t> CryptCtr(const std::vector<uint8_t>& input,
                                uint32_t seq,
                                const std::string& keyHex)
{
    auto key = ff1proposed::parse_key_hex(keyHex);

    uint8_t CTR[16];
    make_ctr0(seq, CTR);

    std::vector<uint8_t> output(input.size());
    size_t offset = 0;

    while (offset < input.size())
    {
        // Encrypt counter block
        uint8_t keystream[16];
        ff1proposed::aes128::AES aes(key);
        aes.enc_block(CTR, keystream);

        size_t block = (input.size() - offset >= 16) ? 16u : (input.size() - offset);
        for (size_t i = 0; i < block; i++)
            output[offset + i] = input[offset + i] ^ keystream[i];

        offset += block;
        if (offset < input.size()) inc128(CTR);
    }

    return output;
}

} // namespace aesctr
