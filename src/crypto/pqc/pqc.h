// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef THOUGHT_CRYPTO_PQC_PQC_H
#define THOUGHT_CRYPTO_PQC_PQC_H

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace pqc {

static const uint8_t SCHEME_ML_DSA_65 = 0x01;
static const uint8_t SCHEME_SLH_DSA_SHA2_128S = 0x02;
static const uint8_t SCHEME_DEFAULT = SCHEME_SLH_DSA_SHA2_128S;

static const size_t ML_DSA_65_PK_LEN = 1952;
static const size_t ML_DSA_65_SK_LEN = 4032;
static const size_t ML_DSA_65_SIG_LEN = 3309;
static const size_t ML_DSA_65_SEED_LEN = 32;

static const size_t SLH_DSA_128S_PK_LEN = 32;
static const size_t SLH_DSA_128S_SK_LEN = 64;
static const size_t SLH_DSA_128S_SIG_LEN = 7856;
static const size_t SLH_DSA_128S_SEED_LEN = 48;

static const size_t MASTER_SEED_LEN = 32;
static const size_t P2PQH_HASH_LEN = 32;
static const size_t MAX_PQ_SIG_LEN = SLH_DSA_128S_SIG_LEN;
static const size_t MAX_PQ_PK_LEN = ML_DSA_65_PK_LEN;

bool IsValidScheme(uint8_t scheme_id);
size_t PubKeySize(uint8_t scheme_id);
size_t SecretKeySize(uint8_t scheme_id);
size_t SigSize(uint8_t scheme_id);
size_t SeedSize(uint8_t scheme_id);
const char* SchemeName(uint8_t scheme_id);
bool SchemeFromName(const std::string& name, uint8_t& scheme_out);

/**
 * Canonical 32-byte P2PQH account ID: SHA256(u8(scheme_id) || pk_bytes).
 * Byte-identical to nuance_crypto::account_id_p2pqh_raw().
 */
bool ComputeP2PQHHash(uint8_t scheme_id, const unsigned char* pk, size_t pk_len, unsigned char hash_out[P2PQH_HASH_LEN]);

/**
 * RFC 5869 HKDF-SHA256 deterministic key seed derivation:
 *   PRK = HMAC-SHA256("thought-nuance-pqc-v1", master_seed[32])
 *   info = "key" || u8(scheme_id) || u32_be(account) || u8(change) || u32_be(index)
 *   OKM = HKDF-Expand(PRK, info, SeedSize(scheme_id))
 */
bool DeriveKeySeed(const unsigned char* master_seed, size_t master_len,
                   uint8_t scheme_id, uint32_t account, uint8_t change, uint32_t index,
                   unsigned char* seed_out, size_t seed_out_len);

/**
 * RFC 5869 HKDF-SHA256 optional Level-2 claim secret derivation:
 *   claim_info = "claim" || u8(scheme_id) || u32_be(account) || u8(change) || u32_be(index)
 */
bool DeriveClaimSecret(const unsigned char* master_seed, size_t master_len,
                       uint8_t scheme_id, uint32_t account, uint8_t change, uint32_t index,
                       unsigned char claim_out[32]);

/**
 * Deterministic keypair generation from seed (32B for ML-DSA-65, 48B for SLH-DSA-SHA2-128s).
 */
bool KeypairFromSeed(uint8_t scheme_id, const unsigned char* seed, size_t seed_len,
                     std::vector<unsigned char>& pk_out, std::vector<unsigned char>& sk_out);

/**
 * Deterministic final FIPS 204 / FIPS 205 pure-mode signature (empty context ctx = "").
 */
bool Sign(uint8_t scheme_id, const unsigned char* sk, size_t sk_len,
          const unsigned char* msg, size_t msg_len,
          std::vector<unsigned char>& sig_out);

/**
 * Final FIPS 204 / FIPS 205 pure-mode signature verification (empty context ctx = "").
 */
bool Verify(uint8_t scheme_id, const unsigned char* pk, size_t pk_len,
            const unsigned char* msg, size_t msg_len,
            const unsigned char* sig, size_t sig_len);

/**
 * RFC 9162 binary Merkle root over SHA-256 matching nuance_crypto::merkle_root_rfc9162().
 */
void ComputeRFC9162MerkleRoot(const std::vector<std::vector<unsigned char> >& leaves, unsigned char root_out[32]);

} // namespace pqc

#endif // THOUGHT_CRYPTO_PQC_PQC_H
