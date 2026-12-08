// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef THOUGHT_PQCHAIN_H
#define THOUGHT_PQCHAIN_H

#include "crypto/pqc/pqc.h"
#include "hash.h"
#include "script/standard.h"
#include "serialize.h"
#include "support/allocators/secure.h"
#include "uint256.h"

#include <stdint.h>
#include <string.h>
#include <vector>

/**
 * Single 32-byte master seed for deterministic Thought v0.18.5 / Nuance PQC key derivation
 * (RFC 5869 HKDF-SHA256, docs/PQC_SPEC.md Section 3).
 * Stored in BDB under "pqseed" (plaintext) or "cpqseed" (AES-256-CBC encrypted using wallet vMasterKey).
 */
class CPQMasterSeed
{
public:
    static const int CURRENT_VERSION = 1;

    int nVersion;
    uint256 id; // Hash(plaintext_seed), serves as IV seed + decryption integrity check
    bool fCrypted;
    SecureVector vchSeed; // 32B plaintext if !fCrypted, or encrypted bytes if fCrypted
    uint32_t nExternalMLDSA;
    uint32_t nInternalMLDSA;
    uint32_t nExternalSLHDSA;
    uint32_t nInternalSLHDSA;
    int64_t nCreateTime;

    CPQMasterSeed() { SetNull(); }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(this->nVersion);
        READWRITE(id);
        READWRITE(fCrypted);
        READWRITE(vchSeed);
        READWRITE(nExternalMLDSA);
        READWRITE(nInternalMLDSA);
        READWRITE(nExternalSLHDSA);
        READWRITE(nInternalSLHDSA);
        READWRITE(nCreateTime);
    }

    void SetNull()
    {
        nVersion = CURRENT_VERSION;
        id.SetNull();
        fCrypted = false;
        vchSeed.clear();
        nExternalMLDSA = 0;
        nInternalMLDSA = 0;
        nExternalSLHDSA = 0;
        nInternalSLHDSA = 0;
        nCreateTime = 0;
    }

    bool IsNull() const
    {
        return vchSeed.empty() || id.IsNull();
    }

    bool IsCrypted() const
    {
        return fCrypted;
    }

    uint256 GetSeedHash() const
    {
        return Hash(vchSeed.begin(), vchSeed.end());
    }
};

/**
 * Per-address PQC derivation metadata and public key stored in BDB under ("pqmeta", scheme_id, pk_hash).
 * Secret keys are NEVER stored in BDB; they are re-derived on-demand from CPQMasterSeed when signing.
 */
class CPQKeyMeta
{
public:
    static const int CURRENT_VERSION = 1;

    int nVersion;
    uint8_t nScheme;
    uint32_t nAccount;
    uint8_t nChange;
    uint32_t nIndex;
    std::vector<unsigned char> vchPubKey;
    int64_t nCreateTime;

    CPQKeyMeta()
        : nVersion(CURRENT_VERSION), nScheme(0), nAccount(0), nChange(0), nIndex(0), nCreateTime(0) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(this->nVersion);
        READWRITE(nScheme);
        READWRITE(nAccount);
        READWRITE(nChange);
        READWRITE(nIndex);
        READWRITE(vchPubKey);
        READWRITE(nCreateTime);
    }

    bool GetPQKeyID(CPQKeyID& idOut) const
    {
        unsigned char pkHash[pqc::P2PQH_HASH_LEN];
        if (!pqc::ComputeP2PQHHash(nScheme, vchPubKey.empty() ? NULL : &vchPubKey[0], vchPubKey.size(), pkHash))
            return false;
        uint256 h;
        memcpy(h.begin(), pkHash, pqc::P2PQH_HASH_LEN);
        idOut = CPQKeyID(nScheme, h);
        return true;
    }
};

#endif // THOUGHT_PQCHAIN_H
