// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "keystore.h"

#include "key.h"
#include "pubkey.h"
#include "util.h"

#include <boost/foreach.hpp>

bool CKeyStore::AddKey(const CKey &key) {
    return AddKeyPubKey(key, key.GetPubKey());
}

bool CBasicKeyStore::GetPubKey(const CKeyID &address, CPubKey &vchPubKeyOut) const
{
    CKey key;
    if (!GetKey(address, key)) {
        LOCK(cs_KeyStore);
        WatchKeyMap::const_iterator it = mapWatchKeys.find(address);
        if (it != mapWatchKeys.end()) {
            vchPubKeyOut = it->second;
            return true;
        }
        return false;
    }
    vchPubKeyOut = key.GetPubKey();
    return true;
}

bool CBasicKeyStore::AddKeyPubKey(const CKey& key, const CPubKey &pubkey)
{
    LOCK(cs_KeyStore);
    mapKeys[pubkey.GetID()] = key;
    return true;
}

bool CBasicKeyStore::AddCScript(const CScript& redeemScript)
{
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
        return error("CBasicKeyStore::AddCScript(): redeemScripts > %i bytes are invalid", MAX_SCRIPT_ELEMENT_SIZE);

    LOCK(cs_KeyStore);
    mapScripts[CScriptID(redeemScript)] = redeemScript;
    return true;
}

bool CBasicKeyStore::HaveCScript(const CScriptID& hash) const
{
    LOCK(cs_KeyStore);
    return mapScripts.count(hash) > 0;
}

bool CBasicKeyStore::GetCScript(const CScriptID &hash, CScript& redeemScriptOut) const
{
    LOCK(cs_KeyStore);
    ScriptMap::const_iterator mi = mapScripts.find(hash);
    if (mi != mapScripts.end())
    {
        redeemScriptOut = (*mi).second;
        return true;
    }
    return false;
}

static bool ExtractPubKey(const CScript &dest, CPubKey& pubKeyOut)
{
    //TODO: Use Solver to extract this?
    CScript::const_iterator pc = dest.begin();
    opcodetype opcode;
    std::vector<unsigned char> vch;
    if (!dest.GetOp(pc, opcode, vch) || vch.size() < 33 || vch.size() > 65)
        return false;
    pubKeyOut = CPubKey(vch);
    if (!pubKeyOut.IsFullyValid())
        return false;
    if (!dest.GetOp(pc, opcode, vch) || opcode != OP_CHECKSIG || dest.GetOp(pc, opcode, vch))
        return false;
    return true;
}

bool CBasicKeyStore::AddWatchOnly(const CScript &dest)
{
    LOCK(cs_KeyStore);
    setWatchOnly.insert(dest);
    CPubKey pubKey;
    if (ExtractPubKey(dest, pubKey))
        mapWatchKeys[pubKey.GetID()] = pubKey;
    return true;
}

bool CBasicKeyStore::RemoveWatchOnly(const CScript &dest)
{
    LOCK(cs_KeyStore);
    setWatchOnly.erase(dest);
    CPubKey pubKey;
    if (ExtractPubKey(dest, pubKey))
        mapWatchKeys.erase(pubKey.GetID());
    return true;
}

bool CBasicKeyStore::HaveWatchOnly(const CScript &dest) const
{
    LOCK(cs_KeyStore);
    return setWatchOnly.count(dest) > 0;
}

bool CBasicKeyStore::HaveWatchOnly() const
{
    LOCK(cs_KeyStore);
    return (!setWatchOnly.empty());
}

bool CBasicKeyStore::GetHDChain(CHDChain& hdChainRet) const
{
    hdChainRet = hdChain;
    return !hdChain.IsNull();
}

bool CBasicKeyStore::SetPQMasterSeed(const CPQMasterSeed& seed)
{
    LOCK(cs_KeyStore);
    if (seed.IsCrypted())
        return false;
    pqMasterSeed = seed;
    return true;
}

bool CBasicKeyStore::GetPQMasterSeed(CPQMasterSeed& seedOut) const
{
    LOCK(cs_KeyStore);
    seedOut = pqMasterSeed;
    return !pqMasterSeed.IsNull();
}

bool CBasicKeyStore::AddPQKeyMeta(const CPQKeyID& id, const CPQKeyMeta& meta)
{
    CPQKeyID computed;
    if (!id.IsValid() || !meta.GetPQKeyID(computed) || computed != id)
        return false;
    LOCK(cs_KeyStore);
    mapPQKeys[id] = meta;
    return true;
}

bool CBasicKeyStore::HavePQKey(const CPQKeyID& id) const
{
    LOCK(cs_KeyStore);
    return mapPQKeys.count(id) > 0;
}

bool CBasicKeyStore::GetPQKeyMeta(const CPQKeyID& id, CPQKeyMeta& metaOut) const
{
    LOCK(cs_KeyStore);
    PQKeyMetaMap::const_iterator mi = mapPQKeys.find(id);
    if (mi == mapPQKeys.end())
        return false;
    metaOut = mi->second;
    return true;
}

bool CBasicKeyStore::GetPQPubKey(const CPQKeyID& id, std::vector<unsigned char>& pkOut) const
{
    LOCK(cs_KeyStore);
    PQKeyMetaMap::const_iterator mi = mapPQKeys.find(id);
    if (mi == mapPQKeys.end())
        return false;
    pkOut = mi->second.vchPubKey;
    return true;
}

bool CBasicKeyStore::SignPQWithSeed(const CPQMasterSeed& plainSeed, const CPQKeyMeta& meta, const uint256& sighash, std::vector<unsigned char>& sigOut) const
{
    if (plainSeed.IsNull() || plainSeed.IsCrypted() || plainSeed.vchSeed.size() != pqc::MASTER_SEED_LEN)
        return false;
    if (!pqc::IsValidScheme(meta.nScheme))
        return false;

    size_t keySeedLen = pqc::SeedSize(meta.nScheme);
    std::vector<unsigned char> keySeed(keySeedLen);
    if (!pqc::DeriveKeySeed(&plainSeed.vchSeed[0], plainSeed.vchSeed.size(),
                            meta.nScheme, meta.nAccount, meta.nChange, meta.nIndex,
                            &keySeed[0], keySeed.size())) {
        memory_cleanse(&keySeed[0], keySeed.size());
        return false;
    }

    std::vector<unsigned char> pk, sk;
    bool ok = pqc::KeypairFromSeed(meta.nScheme, &keySeed[0], keySeed.size(), pk, sk);
    memory_cleanse(&keySeed[0], keySeed.size());
    if (!ok) {
        if (!sk.empty()) memory_cleanse(&sk[0], sk.size());
        return false;
    }

    if (pk != meta.vchPubKey) {
        memory_cleanse(&sk[0], sk.size());
        return false;
    }

    ok = pqc::Sign(meta.nScheme, &sk[0], sk.size(), sighash.begin(), 32, sigOut);
    memory_cleanse(&sk[0], sk.size());
    return ok;
}

bool CBasicKeyStore::SignPQ(const CPQKeyID& id, const uint256& sighash, std::vector<unsigned char>& sigOut) const
{
    CPQMasterSeed seedCopy;
    CPQKeyMeta meta;
    {
        LOCK(cs_KeyStore);
        PQKeyMetaMap::const_iterator mi = mapPQKeys.find(id);
        if (mi == mapPQKeys.end() || pqMasterSeed.IsNull() || pqMasterSeed.IsCrypted())
            return false;
        seedCopy = pqMasterSeed;
        meta = mi->second;
    }
    return SignPQWithSeed(seedCopy, meta, sighash, sigOut);
}
