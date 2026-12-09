// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/pqc/pqc.h"

#include "crypto/hmac_sha256.h"
#include "crypto/sha256.h"
#include "crypto/pqc/mldsa/mldsa_native.h"
#include "crypto/pqc/slhdsa/slh_dsa.h"

#include <string.h>

namespace pqc {

namespace {

static const unsigned char HKDF_SALT[] = "thought-pqc-v1";
static const size_t HKDF_SALT_LEN = sizeof(HKDF_SALT) - 1; // 14 bytes

static void WriteBE32Local(unsigned char* p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

static void ZeroizeBuf(void* ptr, size_t len)
{
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static bool HkdfSha256(const unsigned char* salt, size_t salt_len,
                       const unsigned char* ikm, size_t ikm_len,
                       const unsigned char* info, size_t info_len,
                       unsigned char* okm, size_t okm_len)
{
    if (!ikm || ikm_len == 0 || !okm || okm_len == 0 || okm_len > 255 * 32) {
        return false;
    }

    unsigned char prk[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256(salt, salt_len).Write(ikm, ikm_len).Finalize(prk);

    unsigned char t[CHMAC_SHA256::OUTPUT_SIZE];
    size_t t_len = 0;
    size_t produced = 0;
    uint8_t counter = 1;

    while (produced < okm_len) {
        CHMAC_SHA256 hmac(prk, sizeof(prk));
        if (t_len > 0) {
            hmac.Write(t, t_len);
        }
        if (info && info_len > 0) {
            hmac.Write(info, info_len);
        }
        hmac.Write(&counter, 1);
        hmac.Finalize(t);
        t_len = sizeof(t);

        size_t take = okm_len - produced;
        if (take > sizeof(t)) {
            take = sizeof(t);
        }
        memcpy(okm + produced, t, take);
        produced += take;
        ++counter;
    }

    ZeroizeBuf(prk, sizeof(prk));
    ZeroizeBuf(t, sizeof(t));
    return true;
}

static void HashWithDomain(const char* domain, const unsigned char* data, size_t data_len, unsigned char out[32])
{
    size_t dlen = strlen(domain);
    uint8_t tag_len = (dlen > 255) ? 255 : (uint8_t)dlen;
    CSHA256 hasher;
    hasher.Write(&tag_len, 1);
    hasher.Write((const unsigned char*)domain, dlen);
    if (data && data_len > 0) {
        hasher.Write(data, data_len);
    }
    hasher.Finalize(out);
}

static size_t LargestPowerOfTwoLessThan(size_t n)
{
    size_t k = 1;
    while ((k << 1) < n) {
        k <<= 1;
    }
    return k;
}

static void ComputeMerkleRange(const std::vector<std::vector<unsigned char> >& leaves,
                               size_t start, size_t count,
                               unsigned char out[32])
{
    if (count == 0) {
        HashWithDomain("thought/pqc/merkle/empty", NULL, 0, out);
        return;
    }
    if (count == 1) {
        const std::vector<unsigned char>& leaf = leaves[start];
        HashWithDomain("thought/pqc/merkle/leaf", leaf.empty() ? NULL : &leaf[0], leaf.size(), out);
        return;
    }
    size_t k = LargestPowerOfTwoLessThan(count);
    unsigned char buf[64];
    ComputeMerkleRange(leaves, start, k, buf);
    ComputeMerkleRange(leaves, start + k, count - k, buf + 32);
    HashWithDomain("thought/pqc/merkle/node", buf, sizeof(buf), out);
}

} // namespace

bool IsValidScheme(uint8_t scheme_id)
{
    return scheme_id == SCHEME_ML_DSA_65 || scheme_id == SCHEME_SLH_DSA_SHA2_128S;
}

size_t PubKeySize(uint8_t scheme_id)
{
    switch (scheme_id) {
    case SCHEME_ML_DSA_65: return ML_DSA_65_PK_LEN;
    case SCHEME_SLH_DSA_SHA2_128S: return SLH_DSA_128S_PK_LEN;
    default: return 0;
    }
}

size_t SecretKeySize(uint8_t scheme_id)
{
    switch (scheme_id) {
    case SCHEME_ML_DSA_65: return ML_DSA_65_SK_LEN;
    case SCHEME_SLH_DSA_SHA2_128S: return SLH_DSA_128S_SK_LEN;
    default: return 0;
    }
}

size_t SigSize(uint8_t scheme_id)
{
    switch (scheme_id) {
    case SCHEME_ML_DSA_65: return ML_DSA_65_SIG_LEN;
    case SCHEME_SLH_DSA_SHA2_128S: return SLH_DSA_128S_SIG_LEN;
    default: return 0;
    }
}

size_t SeedSize(uint8_t scheme_id)
{
    switch (scheme_id) {
    case SCHEME_ML_DSA_65: return ML_DSA_65_SEED_LEN;
    case SCHEME_SLH_DSA_SHA2_128S: return SLH_DSA_128S_SEED_LEN;
    default: return 0;
    }
}

const char* SchemeName(uint8_t scheme_id)
{
    switch (scheme_id) {
    case SCHEME_ML_DSA_65: return "ml-dsa-65";
    case SCHEME_SLH_DSA_SHA2_128S: return "slh-dsa-sha2-128s";
    default: return "unknown";
    }
}

bool SchemeFromName(const std::string& name, uint8_t& scheme_out)
{
    if (name == "ml-dsa-65" || name == "mldsa65" || name == "0x01" || name == "1") {
        scheme_out = SCHEME_ML_DSA_65;
        return true;
    }
    if (name == "slh-dsa-sha2-128s" || name == "slhdsa128s" || name == "slh-dsa" || name == "0x02" || name == "2") {
        scheme_out = SCHEME_SLH_DSA_SHA2_128S;
        return true;
    }
    return false;
}

bool ComputeP2PQHHash(uint8_t scheme_id, const unsigned char* pk, size_t pk_len, unsigned char hash_out[P2PQH_HASH_LEN])
{
    if (!IsValidScheme(scheme_id) || !pk || pk_len != PubKeySize(scheme_id) || !hash_out) {
        return false;
    }
    CSHA256 hasher;
    hasher.Write(&scheme_id, 1);
    hasher.Write(pk, pk_len);
    hasher.Finalize(hash_out);
    return true;
}

bool DeriveKeySeed(const unsigned char* master_seed, size_t master_len,
                   uint8_t scheme_id, uint32_t account, uint8_t change, uint32_t index,
                   unsigned char* seed_out, size_t seed_out_len)
{
    if (!master_seed || master_len != MASTER_SEED_LEN || !IsValidScheme(scheme_id)) {
        return false;
    }
    if (!seed_out || seed_out_len != SeedSize(scheme_id)) {
        return false;
    }
    unsigned char info[13];
    info[0] = 'k';
    info[1] = 'e';
    info[2] = 'y';
    info[3] = scheme_id;
    WriteBE32Local(info + 4, account);
    info[8] = change;
    WriteBE32Local(info + 9, index);

    bool ok = HkdfSha256(HKDF_SALT, HKDF_SALT_LEN, master_seed, master_len, info, sizeof(info), seed_out, seed_out_len);
    ZeroizeBuf(info, sizeof(info));
    return ok;
}

bool DeriveClaimSecret(const unsigned char* master_seed, size_t master_len,
                       uint8_t scheme_id, uint32_t account, uint8_t change, uint32_t index,
                       unsigned char claim_out[32])
{
    if (!master_seed || master_len != MASTER_SEED_LEN || !IsValidScheme(scheme_id) || !claim_out) {
        return false;
    }
    unsigned char info[15];
    info[0] = 'c';
    info[1] = 'l';
    info[2] = 'a';
    info[3] = 'i';
    info[4] = 'm';
    info[5] = scheme_id;
    WriteBE32Local(info + 6, account);
    info[10] = change;
    WriteBE32Local(info + 11, index);

    bool ok = HkdfSha256(HKDF_SALT, HKDF_SALT_LEN, master_seed, master_len, info, sizeof(info), claim_out, 32);
    ZeroizeBuf(info, sizeof(info));
    return ok;
}

bool KeypairFromSeed(uint8_t scheme_id, const unsigned char* seed, size_t seed_len,
                     std::vector<unsigned char>& pk_out, std::vector<unsigned char>& sk_out)
{
    if (!seed || !IsValidScheme(scheme_id) || seed_len != SeedSize(scheme_id)) {
        return false;
    }

    if (scheme_id == SCHEME_ML_DSA_65) {
        pk_out.resize(ML_DSA_65_PK_LEN);
        sk_out.resize(ML_DSA_65_SK_LEN);
        if (thought_mldsa65_keypair_internal(&pk_out[0], &sk_out[0], seed) != 0) {
            ZeroizeBuf(&sk_out[0], sk_out.size());
            pk_out.clear();
            sk_out.clear();
            return false;
        }
        return true;
    }

    if (scheme_id == SCHEME_SLH_DSA_SHA2_128S) {
        pk_out.resize(SLH_DSA_128S_PK_LEN);
        sk_out.resize(SLH_DSA_128S_SK_LEN);
        if (slh_keygen_internal(&sk_out[0], &pk_out[0], seed, seed + 16, seed + 32, &slh_dsa_sha2_128s) != 0) {
            ZeroizeBuf(&sk_out[0], sk_out.size());
            pk_out.clear();
            sk_out.clear();
            return false;
        }
        return true;
    }

    return false;
}

bool Sign(uint8_t scheme_id, const unsigned char* sk, size_t sk_len,
          const unsigned char* msg, size_t msg_len,
          std::vector<unsigned char>& sig_out)
{
    if (!sk || !IsValidScheme(scheme_id) || sk_len != SecretKeySize(scheme_id)) {
        return false;
    }
    if (!msg && msg_len > 0) {
        return false;
    }

    if (scheme_id == SCHEME_ML_DSA_65) {
        sig_out.resize(ML_DSA_65_SIG_LEN);
        // Final FIPS 204 pure-mode with empty context: prefix = 0x00 || 0x00, deterministic rnd = 0^32
        static const uint8_t pre[2] = {0x00, 0x00};
        static const uint8_t rnd[MLDSA_RNDBYTES] = {0};
        if (thought_mldsa65_signature_internal(&sig_out[0], msg, msg_len, pre, sizeof(pre), rnd, sk, 0) != 0) {
            sig_out.clear();
            return false;
        }
        return true;
    }

    if (scheme_id == SCHEME_SLH_DSA_SHA2_128S) {
        sig_out.resize(SLH_DSA_128S_SIG_LEN);
        // Final FIPS 205 pure-mode with empty context, deterministic (addrnd = NULL)
        size_t sig_sz = slh_sign(&sig_out[0], msg, msg_len, NULL, 0, sk, NULL, &slh_dsa_sha2_128s);
        if (sig_sz != SLH_DSA_128S_SIG_LEN) {
            sig_out.clear();
            return false;
        }
        return true;
    }

    return false;
}

bool Verify(uint8_t scheme_id, const unsigned char* pk, size_t pk_len,
            const unsigned char* msg, size_t msg_len,
            const unsigned char* sig, size_t sig_len)
{
    if (!pk || !sig || !IsValidScheme(scheme_id)) {
        return false;
    }
    if (pk_len != PubKeySize(scheme_id) || sig_len != SigSize(scheme_id)) {
        return false;
    }
    if (!msg && msg_len > 0) {
        return false;
    }

    if (scheme_id == SCHEME_ML_DSA_65) {
        return thought_mldsa65_verify(sig, msg, msg_len, NULL, 0, pk) == 0;
    }

    if (scheme_id == SCHEME_SLH_DSA_SHA2_128S) {
        return slh_verify(msg, msg_len, sig, sig_len, NULL, 0, pk, &slh_dsa_sha2_128s) == 1;
    }

    return false;
}

void ComputeRFC9162MerkleRoot(const std::vector<std::vector<unsigned char> >& leaves, unsigned char root_out[32])
{
    ComputeMerkleRange(leaves, 0, leaves.size(), root_out);
}

} // namespace pqc
