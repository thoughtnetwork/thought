// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/pqc/pqc.h"
#include "crypto/sha256.h"
#include "test/test_thought.h"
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

BOOST_AUTO_TEST_CASE(pqc_account_id_matches_nuance_crypto)
{
    // Exact parity with nuance-crypto::tests::v01_thought185_p2pqh_account_id_and_slh_dsa_size_bound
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

BOOST_AUTO_TEST_SUITE_END()
