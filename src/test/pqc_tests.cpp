// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "base58.h"
#include "bech32.h"
#include "chainparams.h"
#include "crypto/pqc/pqc.h"
#include "crypto/sha256.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "test/test_thought.h"
#include "txmempool.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <string.h>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pqc_tests, BasicTestingSetup)

static std::string Sha256Hex(const std::vector<unsigned char>& data)
{
    unsigned char out[32];
    CSHA256().Write(data.empty() ? NULL : &data[0], data.size()).Finalize(out);
    return HexStr(out, out + 32);
}

BOOST_AUTO_TEST_CASE(pqc_scheme_metadata)
{
    BOOST_CHECK(pqc::IsValidScheme(pqc::SCHEME_ML_DSA_65));
    BOOST_CHECK(pqc::IsValidScheme(pqc::SCHEME_SLH_DSA_SHA2_128S));
    BOOST_CHECK_EQUAL(pqc::SCHEME_DEFAULT, pqc::SCHEME_SLH_DSA_SHA2_128S);

    BOOST_CHECK(!pqc::IsValidScheme(0x00));
    BOOST_CHECK(!pqc::IsValidScheme(0x03));
    BOOST_CHECK(!pqc::IsValidScheme(0x10));
    BOOST_CHECK(!pqc::IsValidScheme(0x11));
    BOOST_CHECK(!pqc::IsValidScheme(0xff));

    BOOST_CHECK_EQUAL(pqc::PubKeySize(pqc::SCHEME_ML_DSA_65), 1952U);
    BOOST_CHECK_EQUAL(pqc::SecretKeySize(pqc::SCHEME_ML_DSA_65), 4032U);
    BOOST_CHECK_EQUAL(pqc::SigSize(pqc::SCHEME_ML_DSA_65), 3309U);
    BOOST_CHECK_EQUAL(pqc::SeedSize(pqc::SCHEME_ML_DSA_65), 32U);

    BOOST_CHECK_EQUAL(pqc::PubKeySize(pqc::SCHEME_SLH_DSA_SHA2_128S), 32U);
    BOOST_CHECK_EQUAL(pqc::SecretKeySize(pqc::SCHEME_SLH_DSA_SHA2_128S), 64U);
    BOOST_CHECK_EQUAL(pqc::SigSize(pqc::SCHEME_SLH_DSA_SHA2_128S), 7856U);
    BOOST_CHECK_EQUAL(pqc::SeedSize(pqc::SCHEME_SLH_DSA_SHA2_128S), 48U);

    uint8_t s = 0;
    BOOST_CHECK(pqc::SchemeFromName("ml-dsa-65", s) && s == pqc::SCHEME_ML_DSA_65);
    BOOST_CHECK(pqc::SchemeFromName("slh-dsa-sha2-128s", s) && s == pqc::SCHEME_SLH_DSA_SHA2_128S);
    BOOST_CHECK(!pqc::SchemeFromName("ed25519", s));
}

BOOST_AUTO_TEST_CASE(pqc_mldsa65_deterministic_vectors)
{
    unsigned char seed[32];
    for (int i = 0; i < 32; ++i) seed[i] = (unsigned char)i;

    std::vector<unsigned char> pk, sk, sig;
    BOOST_REQUIRE(pqc::KeypairFromSeed(pqc::SCHEME_ML_DSA_65, seed, sizeof(seed), pk, sk));
    BOOST_CHECK_EQUAL(pk.size(), pqc::ML_DSA_65_PK_LEN);
    BOOST_CHECK_EQUAL(sk.size(), pqc::ML_DSA_65_SK_LEN);
    BOOST_CHECK_EQUAL(Sha256Hex(pk), "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9");

    const char* msg = "thought185-pqc-cross-check-v1";
    const size_t mlen = strlen(msg);
    BOOST_REQUIRE(pqc::Sign(pqc::SCHEME_ML_DSA_65, &sk[0], sk.size(), (const unsigned char*)msg, mlen, sig));
    BOOST_CHECK_EQUAL(sig.size(), pqc::ML_DSA_65_SIG_LEN);
    BOOST_CHECK_EQUAL(Sha256Hex(sig), "1b1c716cd29aa7739c182b322bb63ef672ad7c460b2a9dd1d48a760fc9144527");

    BOOST_CHECK(pqc::Verify(pqc::SCHEME_ML_DSA_65, &pk[0], pk.size(), (const unsigned char*)msg, mlen, &sig[0], sig.size()));

    // Tampered signature must fail
    sig[0] ^= 0x01;
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_ML_DSA_65, &pk[0], pk.size(), (const unsigned char*)msg, mlen, &sig[0], sig.size()));
    sig[0] ^= 0x01;

    // Tampered message must fail
    const char* bad_msg = "thought185-pqc-cross-check-v2";
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_ML_DSA_65, &pk[0], pk.size(), (const unsigned char*)bad_msg, strlen(bad_msg), &sig[0], sig.size()));

    // Wrong length must fail
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_ML_DSA_65, &pk[0], pk.size() - 1, (const unsigned char*)msg, mlen, &sig[0], sig.size()));
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_ML_DSA_65, &pk[0], pk.size(), (const unsigned char*)msg, mlen, &sig[0], sig.size() - 1));
}

BOOST_AUTO_TEST_CASE(pqc_slhdsa_sha2_128s_deterministic_vectors)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)i;

    std::vector<unsigned char> pk, sk, sig;
    BOOST_REQUIRE(pqc::KeypairFromSeed(pqc::SCHEME_SLH_DSA_SHA2_128S, seed, sizeof(seed), pk, sk));
    BOOST_CHECK_EQUAL(pk.size(), pqc::SLH_DSA_128S_PK_LEN);
    BOOST_CHECK_EQUAL(sk.size(), pqc::SLH_DSA_128S_SK_LEN);
    BOOST_CHECK_EQUAL(HexStr(pk), "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c");

    const char* msg = "thought185-pqc-cross-check-v1";
    const size_t mlen = strlen(msg);
    BOOST_REQUIRE(pqc::Sign(pqc::SCHEME_SLH_DSA_SHA2_128S, &sk[0], sk.size(), (const unsigned char*)msg, mlen, sig));
    BOOST_CHECK_EQUAL(sig.size(), pqc::SLH_DSA_128S_SIG_LEN);
    BOOST_CHECK_EQUAL(Sha256Hex(sig), "0ac5372e61c89694f9fa1575f377c20be59e4fd73059a7ea5093996be20354f8");

    BOOST_CHECK(pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &pk[0], pk.size(), (const unsigned char*)msg, mlen, &sig[0], sig.size()));

    // Tampered signature must fail
    sig[0] ^= 0x01;
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &pk[0], pk.size(), (const unsigned char*)msg, mlen, &sig[0], sig.size()));
    sig[0] ^= 0x01;

    // Tampered message must fail
    const char* bad_msg = "thought185-pqc-cross-check-v2";
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &pk[0], pk.size(), (const unsigned char*)bad_msg, strlen(bad_msg), &sig[0], sig.size()));
}

BOOST_AUTO_TEST_CASE(pqc_account_id_canonical_hash)
{
    // Canonical P2PQH hash = SHA256(u8(scheme_id) || pk_bytes)
    unsigned char pk[32];
    for (int i = 0; i < 32; ++i) pk[i] = (unsigned char)i;

    unsigned char acct[32];
    BOOST_REQUIRE(pqc::ComputeP2PQHHash(pqc::SCHEME_SLH_DSA_SHA2_128S, pk, sizeof(pk), acct));

    unsigned char expected[32];
    unsigned char scheme = 0x02;
    CSHA256().Write(&scheme, 1).Write(pk, sizeof(pk)).Finalize(expected);
    BOOST_CHECK(memcmp(acct, expected, 32) == 0);
}

BOOST_AUTO_TEST_CASE(pqc_hkdf_derivation_and_rfc9162_merkle)
{
    unsigned char master[32];
    for (int i = 0; i < 32; ++i) master[i] = (unsigned char)(0xa0 + i);

    unsigned char seed_mld0[32], seed_mld1[32], seed_slh0[48], seed_slh0_chg[48];
    BOOST_REQUIRE(pqc::DeriveKeySeed(master, sizeof(master), pqc::SCHEME_ML_DSA_65, 0, 0, 0, seed_mld0, sizeof(seed_mld0)));
    BOOST_REQUIRE(pqc::DeriveKeySeed(master, sizeof(master), pqc::SCHEME_ML_DSA_65, 0, 0, 1, seed_mld1, sizeof(seed_mld1)));
    BOOST_REQUIRE(pqc::DeriveKeySeed(master, sizeof(master), pqc::SCHEME_SLH_DSA_SHA2_128S, 0, 0, 0, seed_slh0, sizeof(seed_slh0)));
    BOOST_REQUIRE(pqc::DeriveKeySeed(master, sizeof(master), pqc::SCHEME_SLH_DSA_SHA2_128S, 0, 1, 0, seed_slh0_chg, sizeof(seed_slh0_chg)));

    BOOST_CHECK(memcmp(seed_mld0, seed_mld1, 32) != 0);
    BOOST_CHECK(memcmp(seed_slh0, seed_slh0_chg, 48) != 0);

    // Deterministic repeatability
    unsigned char seed_slh0_again[48];
    BOOST_REQUIRE(pqc::DeriveKeySeed(master, sizeof(master), pqc::SCHEME_SLH_DSA_SHA2_128S, 0, 0, 0, seed_slh0_again, sizeof(seed_slh0_again)));
    BOOST_CHECK(memcmp(seed_slh0, seed_slh0_again, 48) == 0);

    // Level-2 claim secret differs from key seed
    unsigned char claim0[32];
    BOOST_REQUIRE(pqc::DeriveClaimSecret(master, sizeof(master), pqc::SCHEME_ML_DSA_65, 0, 0, 0, claim0));
    BOOST_CHECK(memcmp(claim0, seed_mld0, 32) != 0);

    // RFC 9162 Merkle root parity (rejects odd-leaf duplication collision)
    std::vector<unsigned char> a(6), b(6), c(6);
    memcpy(&a[0], "leaf-a", 6);
    memcpy(&b[0], "leaf-b", 6);
    memcpy(&c[0], "leaf-c", 6);

    std::vector<std::vector<unsigned char> > leaves3;
    leaves3.push_back(a);
    leaves3.push_back(b);
    leaves3.push_back(c);

    std::vector<std::vector<unsigned char> > leaves4dup = leaves3;
    leaves4dup.push_back(c);

    unsigned char root3[32], root4dup[32], root_empty[32], root_one_empty[32];
    pqc::ComputeRFC9162MerkleRoot(leaves3, root3);
    pqc::ComputeRFC9162MerkleRoot(leaves4dup, root4dup);
    BOOST_CHECK(memcmp(root3, root4dup, 32) != 0);

    std::vector<std::vector<unsigned char> > empty_list;
    std::vector<std::vector<unsigned char> > one_empty(1);
    pqc::ComputeRFC9162MerkleRoot(empty_list, root_empty);
    pqc::ComputeRFC9162MerkleRoot(one_empty, root_one_empty);
    BOOST_CHECK(memcmp(root_empty, root_one_empty, 32) != 0);
}

BOOST_AUTO_TEST_CASE(pqc_bech32m_and_address_roundtrip)
{
    unsigned char pk_hash[32];
    for (int i = 0; i < 32; ++i) pk_hash[i] = (unsigned char)(0x10 + i);
    uint256 h;
    memcpy(h.begin(), pk_hash, 32);

    // Mainnet: tht1p... (0x01) / tht1z... (0x02)
    SelectParams(CBaseChainParams::MAIN);
    CPQKeyID id1(pqc::SCHEME_ML_DSA_65, h);
    CPQKeyID id2(pqc::SCHEME_SLH_DSA_SHA2_128S, h);

    CThoughtAddress addr1(id1);
    CThoughtAddress addr2(id2);
    BOOST_CHECK(addr1.IsValid());
    BOOST_CHECK(addr1.IsPQC());
    BOOST_CHECK(!addr1.IsScript());
    BOOST_CHECK(addr2.IsValid());
    BOOST_CHECK(addr2.IsPQC());

    std::string s1 = addr1.ToString();
    std::string s2 = addr2.ToString();
    BOOST_CHECK(s1.substr(0, 5) == "tht1p");
    BOOST_CHECK(s2.substr(0, 5) == "tht1z");

    CThoughtAddress parsed1(s1);
    CThoughtAddress parsed2(s2);
    BOOST_REQUIRE(parsed1.IsValid());
    BOOST_REQUIRE(parsed2.IsValid());
    BOOST_CHECK(parsed1.Get() == CTxDestination(id1));
    BOOST_CHECK(parsed2.Get() == CTxDestination(id2));

    // Script round-trip (exact 36-byte P2PQH)
    CScript spk1 = GetScriptForDestination(id1);
    CScript spk2 = GetScriptForDestination(id2);
    BOOST_CHECK_EQUAL(spk1.size(), 36U);
    BOOST_CHECK_EQUAL(spk2.size(), 36U);
    BOOST_CHECK(spk1.IsPayToPQPubKeyHash());
    BOOST_CHECK(spk2.IsPayToPQPubKeyHash());
    BOOST_CHECK_EQUAL(spk1[0], 0x01);
    BOOST_CHECK_EQUAL(spk1[1], 0x01);
    BOOST_CHECK_EQUAL(spk1[2], 0x20);
    BOOST_CHECK_EQUAL(spk1[35], OP_CHECKPQSIG);
    BOOST_CHECK_EQUAL(spk2[1], 0x02);

    CTxDestination ext1, ext2;
    BOOST_REQUIRE(ExtractDestination(spk1, ext1));
    BOOST_REQUIRE(ExtractDestination(spk2, ext2));
    BOOST_CHECK(ext1 == CTxDestination(id1));
    BOOST_CHECK(ext2 == CTxDestination(id2));

    // Wrong network HRP rejected
    SelectParams(CBaseChainParams::TESTNET);
    CThoughtAddress mainOnTest(s2);
    BOOST_CHECK(!mainOnTest.IsValid());
    CThoughtAddress testAddr(id2);
    BOOST_CHECK(testAddr.ToString().substr(0, 6) == "ttht1z");

    SelectParams(CBaseChainParams::REGTEST);
    CThoughtAddress regAddr(id2);
    BOOST_CHECK(regAddr.ToString().substr(0, 6) == "rtht1z");

    // Legacy Bech32 (non-Bech32m) checksum must be rejected
    std::vector<uint8_t> data5;
    data5.push_back(0x02);
    std::vector<uint8_t> prog(pk_hash, pk_hash + 32);
    BOOST_REQUIRE((bech32::ConvertBits<8, 5, true>(data5, prog)));
    std::string badBech32 = bech32::Encode(bech32::Encoding::BECH32, "rtht", data5);
    BOOST_CHECK(!CThoughtAddress(badBech32).IsValid());

    // Invalid version (0x03) rejected
    data5[0] = 0x03;
    std::string badVer = bech32::Encode(bech32::Encoding::BECH32M, "rtht", data5);
    BOOST_CHECK(!CThoughtAddress(badVer).IsValid());

    // Restore mainnet params
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(pqc_verify_script_ml_dsa_and_slh_dsa)
{
    const uint8_t schemes[2] = {pqc::SCHEME_ML_DSA_65, pqc::SCHEME_SLH_DSA_SHA2_128S};
    const CAmount spentAmount = 123456789LL;

    for (int sIdx = 0; sIdx < 2; ++sIdx) {
        uint8_t scheme = schemes[sIdx];
        std::vector<unsigned char> seed(pqc::SeedSize(scheme));
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = (unsigned char)(0x40 + sIdx * 3 + i);

        std::vector<unsigned char> pk, sk;
        BOOST_REQUIRE(pqc::KeypairFromSeed(scheme, &seed[0], seed.size(), pk, sk));

        unsigned char pk_hash[32];
        BOOST_REQUIRE(pqc::ComputeP2PQHHash(scheme, &pk[0], pk.size(), pk_hash));
        uint256 hashObj;
        memcpy(hashObj.begin(), pk_hash, 32);
        CPQKeyID pqID(scheme, hashObj);
        CScript scriptPubKey = GetScriptForDestination(pqID);
        BOOST_REQUIRE_EQUAL(scriptPubKey.size(), 36U);

        // Build a synthetic spending transaction
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.resize(1);
        tx.vin[0].prevout.hash = uint256S("1111111111111111111111111111111111111111111111111111111111111111");
        tx.vin[0].prevout.n = 0;
        tx.vin[0].nSequence = CTxIn::SEQUENCE_FINAL;
        tx.vout.resize(1);
        tx.vout[0].nValue = spentAmount - 10000;
        tx.vout[0].scriptPubKey = scriptPubKey;

        CTransaction txConst(tx);
        uint256 sighash = SignatureHashPQC(scriptPubKey, txConst, 0, SIGHASH_ALL, spentAmount);

        std::vector<unsigned char> rawSig;
        BOOST_REQUIRE(pqc::Sign(scheme, &sk[0], sk.size(), sighash.begin(), 32, rawSig));
        std::vector<unsigned char> sigWithHashType = rawSig;
        sigWithHashType.push_back((unsigned char)SIGHASH_ALL);

        CScript scriptSig;
        scriptSig << sigWithHashType << pk;
        BOOST_CHECK(scriptSig.size() <= MAX_SCRIPT_SIZE);

        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        unsigned int flagsPre = STANDARD_SCRIPT_VERIFY_FLAGS;
        unsigned int flagsPost = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQC;

        // Pre-H_185 (SCRIPT_VERIFY_PQC off): MUST fail
        BOOST_CHECK(!VerifyScript(scriptSig, scriptPubKey, flagsPre, TransactionSignatureChecker(&txConst, 0, spentAmount), &err));
        BOOST_CHECK(err == SCRIPT_ERR_PUSH_SIZE || err == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);

        // Post-H_185 (SCRIPT_VERIFY_PQC on): MUST succeed
        BOOST_CHECK(VerifyScript(scriptSig, scriptPubKey, flagsPost, TransactionSignatureChecker(&txConst, 0, spentAmount), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

        // Wrong spent amount MUST fail (SignatureHashPQC binds input amount)
        BOOST_CHECK(!VerifyScript(scriptSig, scriptPubKey, flagsPost, TransactionSignatureChecker(&txConst, 0, spentAmount + 1), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_SIG_VERIFY_FAILED);

        // Tampered signature byte MUST fail
        std::vector<unsigned char> badSig = sigWithHashType;
        badSig[10] ^= 0xff;
        CScript badSigScript;
        badSigScript << badSig << pk;
        BOOST_CHECK(!VerifyScript(badSigScript, scriptPubKey, flagsPost, TransactionSignatureChecker(&txConst, 0, spentAmount), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_SIG_VERIFY_FAILED);

        // Wrong public key MUST fail with PKHASH_MISMATCH
        std::vector<unsigned char> badPk = pk;
        badPk[0] ^= 0x01;
        CScript badPkScript;
        badPkScript << sigWithHashType << badPk;
        BOOST_CHECK(!VerifyScript(badPkScript, scriptPubKey, flagsPost, TransactionSignatureChecker(&txConst, 0, spentAmount), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_PKHASH_MISMATCH);

        // Extra 3rd push MUST fail
        CScript extraPush = scriptSig;
        extraPush << std::vector<unsigned char>(1, 0x42);
        BOOST_CHECK(!VerifyScript(extraPush, scriptPubKey, flagsPost, TransactionSignatureChecker(&txConst, 0, spentAmount), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);

        // Non-minimal push for 32-byte SLH-DSA pubkey MUST fail
        if (scheme == pqc::SCHEME_SLH_DSA_SHA2_128S) {
            CScript nonMinimal;
            nonMinimal << sigWithHashType;
            nonMinimal.push_back(OP_PUSHDATA1);
            nonMinimal.push_back(32);
            nonMinimal.insert(nonMinimal.end(), pk.begin(), pk.end());
            BOOST_CHECK(!VerifyScript(nonMinimal, scriptPubKey, flagsPost, TransactionSignatureChecker(&txConst, 0, spentAmount), &err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);
        }
    }

    // OP_CHECKPQSIG inside a non-P2PQH script MUST fail post-H_185
    CScript rogueScript;
    rogueScript << OP_1 << OP_CHECKPQSIG;
    CMutableTransaction dummyTx;
    dummyTx.vin.resize(1);
    dummyTx.vout.resize(1);
    CTransaction dummyConst(dummyTx);
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK(!VerifyScript(CScript(), rogueScript, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQC, TransactionSignatureChecker(&dummyConst, 0, 0), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
}

BOOST_AUTO_TEST_CASE(pqc_adversarial_scripts_and_bounds)
{
    SelectParams(CBaseChainParams::MAIN);
    const unsigned int flagsPost = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQC;

    // 1. Unknown scheme IDs and malformed scriptPubKey lengths must NEVER match IsPayToPQPubKeyHash
    std::vector<unsigned char> fakeHash(32, 0xaa);
    for (uint8_t badScheme : {uint8_t(0x00), uint8_t(0x03), uint8_t(0x7f), uint8_t(0xff)}) {
        CScript badSpk;
        badSpk << std::vector<unsigned char>(1, badScheme) << fakeHash << OP_CHECKPQSIG;
        uint8_t outScheme = 0;
        std::vector<unsigned char> outHash;
        BOOST_CHECK(!badSpk.IsPayToPQPubKeyHash());
        BOOST_CHECK(!badSpk.IsPayToPQPubKeyHash(outScheme, outHash));

        // Attempting to spend an unknown-scheme scriptPubKey falls into EvalScript and fails cleanly
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vout.resize(1);
        CTransaction txConst(tx);
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        // Consensus flags (without MINIMALDATA): must hit OP_CHECKPQSIG -> SCRIPT_ERR_BAD_OPCODE
        BOOST_CHECK(!VerifyScript(CScript(), badSpk, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQC, TransactionSignatureChecker(&txConst, 0, 1000), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
        // Standard flags: fails with MINIMALDATA or BAD_OPCODE
        BOOST_CHECK(!VerifyScript(CScript(), badSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
        BOOST_CHECK(err == SCRIPT_ERR_BAD_OPCODE || err == SCRIPT_ERR_MINIMALDATA);
    }

    // Wrong hash lengths (31B and 33B)
    for (size_t badLen : {size_t(0), size_t(31), size_t(33)}) {
        CScript badSpk;
        badSpk << std::vector<unsigned char>(1, pqc::SCHEME_SLH_DSA_SHA2_128S) << std::vector<unsigned char>(badLen, 0xbb) << OP_CHECKPQSIG;
        BOOST_CHECK(!badSpk.IsPayToPQPubKeyHash());
    }

    // 2. P2PQH embedded inside P2SH redeemScript must be rejected cleanly (cannot bypass fast-path)
    CPQKeyID validId(pqc::SCHEME_SLH_DSA_SHA2_128S, uint256S("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    CScript validSpk = GetScriptForDestination(validId);
    CScript p2shSpk = GetScriptForDestination(CScriptID(validSpk));
    {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vout.resize(1);
        CTransaction txConst(tx);
        CScript p2shSig;
        p2shSig << std::vector<unsigned char>(validSpk.begin(), validSpk.end());
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK(!VerifyScript(p2shSig, p2shSpk, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQC, TransactionSignatureChecker(&txConst, 0, 1000), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
        BOOST_CHECK(!VerifyScript(p2shSig, p2shSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
        BOOST_CHECK(err == SCRIPT_ERR_BAD_OPCODE || err == SCRIPT_ERR_MINIMALDATA);
    }

    // 3. Adversarial/truncated/corrupted scriptSigs against a valid P2PQH scriptPubKey
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.resize(1);
    tx.vout.resize(1);
    CTransaction txConst(tx);
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;

    // Empty scriptSig
    BOOST_CHECK(!VerifyScript(CScript(), validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);

    // Truncated OP_PUSHDATA1 (no length byte)
    CScript truncPd1;
    truncPd1.push_back(OP_PUSHDATA1);
    BOOST_CHECK(!VerifyScript(truncPd1, validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);

    // Truncated OP_PUSHDATA2 (only 1 length byte)
    CScript truncPd2;
    truncPd2.push_back(OP_PUSHDATA2);
    truncPd2.push_back(0x10);
    BOOST_CHECK(!VerifyScript(truncPd2, validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);

    // OP_PUSHDATA2 declaring more bytes than present
    CScript overLenPd2;
    overLenPd2.push_back(OP_PUSHDATA2);
    overLenPd2.push_back(0xff);
    overLenPd2.push_back(0x1f);
    overLenPd2.push_back(0x00);
    BOOST_CHECK(!VerifyScript(overLenPd2, validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);

    // Non-minimal OP_PUSHDATA2 for length <= 255
    CScript nonMinPd2;
    nonMinPd2.push_back(OP_PUSHDATA2);
    nonMinPd2.push_back(100);
    nonMinPd2.push_back(0);
    std::vector<unsigned char> pad100(100, 0x00);
    nonMinPd2.insert(nonMinPd2.end(), pad100.begin(), pad100.end());
    BOOST_CHECK(!VerifyScript(nonMinPd2, validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQC_INVALID_SCRIPTSIG);

    // ScriptSig > MAX_SCRIPT_SIZE (10,000 bytes)
    std::vector<unsigned char> hugeVec(MAX_SCRIPT_SIZE + 1, 0x00);
    CScript hugeSig(hugeVec.begin(), hugeVec.end());
    BOOST_CHECK(!VerifyScript(hugeSig, validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCRIPT_SIZE);

    // Invalid sighash types must fail with SCRIPT_ERR_SIG_HASHTYPE before reaching PQ crypto
    for (unsigned char badHt : {0x00, 0x04, 0x40, 0x80, 0x84, 0xff}) {
        std::vector<unsigned char> dummySig(pqc::SLH_DSA_128S_SIG_LEN + 1, 0x11);
        dummySig.back() = badHt;
        std::vector<unsigned char> dummyPk(pqc::SLH_DSA_128S_PK_LEN, 0x22);
        CScript badHtSig;
        badHtSig << dummySig << dummyPk;
        BOOST_CHECK(!VerifyScript(badHtSig, validSpk, flagsPost, TransactionSignatureChecker(&txConst, 0, 1000), &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SIG_HASHTYPE);
    }

    // 4. Direct pqc::Verify NULL / wrong-length / random-garbage resilience
    unsigned char msg32[32] = {0};
    std::vector<unsigned char> randPkSlh(pqc::SLH_DSA_128S_PK_LEN, 0x5a);
    std::vector<unsigned char> randSigSlh(pqc::SLH_DSA_128S_SIG_LEN, 0xa5);
    std::vector<unsigned char> randPkMl(pqc::ML_DSA_65_PK_LEN, 0x3c);
    std::vector<unsigned char> randSigMl(pqc::ML_DSA_65_SIG_LEN, 0xc3);

    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, NULL, 32, msg32, 32, &randSigSlh[0], randSigSlh.size()));
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &randPkSlh[0], 32, msg32, 32, NULL, randSigSlh.size()));
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &randPkSlh[0], 31, msg32, 32, &randSigSlh[0], randSigSlh.size()));
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &randPkSlh[0], 32, msg32, 32, &randSigSlh[0], randSigSlh.size() - 1));
    BOOST_CHECK(!pqc::Verify(0x03, &randPkSlh[0], 32, msg32, 32, &randSigSlh[0], randSigSlh.size()));
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_SLH_DSA_SHA2_128S, &randPkSlh[0], randPkSlh.size(), msg32, 32, &randSigSlh[0], randSigSlh.size()));
    BOOST_CHECK(!pqc::Verify(pqc::SCHEME_ML_DSA_65, &randPkMl[0], randPkMl.size(), msg32, 32, &randSigMl[0], randSigMl.size()));

    // 5. Bech32m decoder adversarial inputs
    std::string hrpOut;
    uint8_t schemeOut = 0;
    unsigned char hashOut[32];
    const char* badAddrs[] = {
        "", "1", "tht1", "tht1qqqqqq",
        "THT1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", // mixed/invalid
        "tht1z" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // > 90 chars
        "tht1z\x01\x02\x7f", // control chars
    };
    for (const char* s : badAddrs) {
        BOOST_CHECK(!bech32::DecodeP2PQH(s, hrpOut, schemeOut, hashOut));
    }
    BOOST_CHECK(!bech32::DecodeP2PQH("tht1zqqqqqqqq", hrpOut, schemeOut, NULL));

    // 6. TxCreatesPQCOutput predicate check (coinbase exempt, normal P2PQH flagged, legacy clean)
    CMutableTransaction cbTx;
    cbTx.vin.resize(1);
    cbTx.vin[0].prevout.SetNull();
    cbTx.vout.emplace_back(100 * COIN, validSpk);
    BOOST_CHECK(!TxCreatesPQCOutput(CTransaction(cbTx)));

    CMutableTransaction regPqTx;
    regPqTx.vin.resize(1);
    regPqTx.vin[0].prevout = COutPoint(uint256S("0x11"), 0);
    regPqTx.vout.emplace_back(100 * COIN, validSpk);
    BOOST_CHECK(TxCreatesPQCOutput(CTransaction(regPqTx)));

    CMutableTransaction legTx;
    legTx.vin.resize(1);
    legTx.vin[0].prevout = COutPoint(uint256S("0x11"), 0);
    legTx.vout.emplace_back(100 * COIN, CScript() << OP_TRUE);
    BOOST_CHECK(!TxCreatesPQCOutput(CTransaction(legTx)));
}

BOOST_AUTO_TEST_SUITE_END()
