// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "arith_uint256.h"
#include "bls/bls.h"
#include "chain.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "crypto/cuckoo/verify.h"
#include "crypto/pqc/pqc.h"
#include "cuckoosolver.h"
#include "evo/providertx.h"
#include "evo/specialtx.h"
#include "pow.h"
#include "primitives/block.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "spork.h"
#include "test/test_thought.h"
#include "versionbits.h"

#include <boost/test/unit_test.hpp>
#include <cmath>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(cuckoo_v2_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pow_limit_v2_compact_and_difficulty)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus();

    const arith_uint256 bnPowLimitV2 = UintToArith256(params.cuckooPowLimitV2);
    const uint32_t compact = bnPowLimitV2.GetCompact();
    BOOST_CHECK_EQUAL(compact, 0x2100ffffU);

    bool fNegative = true;
    bool fOverflow = true;
    arith_uint256 decoded;
    decoded.SetCompact(compact, &fNegative, &fOverflow);
    BOOST_CHECK(!fNegative);
    BOOST_CHECK(!fOverflow);
    BOOST_CHECK(decoded == bnPowLimitV2);

    // GetBlockProof at CuckooV2ForkBlockHeight scales by 2^44 (~1.76e13) so 1 D=1.0 v2 block
    // strictly outweighs an exploited v1 block even at D ~ 701M+ (~1.80e11 raw work).
    CBlockIndex idx;
    idx.nHeight = params.CuckooV2ForkBlockHeight;
    idx.nBits = compact;
    BOOST_CHECK(GetBlockProof(idx) == (arith_uint256(1) << 44));

    CBlockIndex idxExploitedV1;
    idxExploitedV1.nHeight = params.CuckooV2ForkBlockHeight - 1;
    idxExploitedV1.nBits = 0x1c17e000U; // ~701M Cuckoo v1 difficulty (~1.80e11 raw work)
    BOOST_CHECK(GetBlockProof(idx) > GetBlockProof(idxExploitedV1) * 90);

    // GetDifficulty reports exact 1.0 at CuckooV2ForkBlockHeight for 0x2100ffff
    BOOST_CHECK_CLOSE(GetDifficulty(&idx), 1.0, 1e-9);

    // Pre-v2 Cuckoo v1 block at 0x2000ffff still reports 1.0
    CBlockIndex idxV1;
    idxV1.nHeight = params.CuckooHardForkBlockHeight;
    idxV1.nBits = 0x2000ffffU;
    BOOST_CHECK_CLOSE(GetDifficulty(&idxV1), 1.0, 1e-9);
}

BOOST_AUTO_TEST_CASE(verify_strict_edge_bound_vs_legacy)
{
    // Solve a small graph (gs=16, nedges=32768, edgemask=32767) with legacy easiness=nnodes
    // until we get a valid legacy v1 cycle containing at least one nonce > edgemask.
    const uint32_t gs = 16;
    const uint32_t edgemask = (1U << (gs - 1)) - 1;
    cuckoo::CContext ctx(gs, false);

    CBlockHeader hdr;
    hdr.nVersion = 0x40000000;
    hdr.nTime = 1700000000;
    hdr.nBits = 0x2100ffff;

    bool foundLegacyOverBound = false;
    for (uint32_t nonce = 0; nonce < 2000 && !foundLegacyOverBound; ++nonce) {
        hdr.nNonce = nonce;
        ctx.SetHeader(hdr);
        while (auto sol = ctx.GetNextSolution()) {
            unsigned char hash[32];
            cuckoo::hash_blockheader(hdr, hash);
            bool hasOver = false;
            for (uint32_t e : *sol) {
                if (e > edgemask) {
                    hasOver = true;
                    break;
                }
            }
            if (hasOver) {
                // Must pass legacy v1 verify, MUST fail strict v2 verify with POW_TOO_BIG
                BOOST_CHECK_EQUAL(cuckoo::verify(sol->data(), hash, gs, false), cuckoo::POW_OK);
                BOOST_CHECK_EQUAL(cuckoo::verify(sol->data(), hash, gs, true), cuckoo::POW_TOO_BIG);
                foundLegacyOverBound = true;
                break;
            }
        }
    }
    BOOST_CHECK(foundLegacyOverBound);
}

BOOST_AUTO_TEST_CASE(solve_and_height_gated_check_pow_v2)
{
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();
    const int v2Height = params.CuckooV2ForkBlockHeight;
    const uint32_t edgemask = (1U << (params.cuckooGraphSizeV2 - 1)) - 1;

    CBlockHeader hdr;
    hdr.nVersion = 0x40000000;
    hdr.nTime = 1700000000;
    hdr.nBits = UintToArith256(params.cuckooPowLimitV2).GetCompact();
    hdr.nNonce = 0;

    BOOST_REQUIRE(cuckoo::solve(hdr, params, v2Height));
    for (int i = 0; i < 42; ++i) {
        BOOST_CHECK_LE(hdr.cuckooProof[i], edgemask);
        if (i > 0) {
            BOOST_CHECK_GT(hdr.cuckooProof[i], hdr.cuckooProof[i - 1]);
        }
    }

    // Valid at v2 height and context-free (-1), rejected at pre-v2 height (wrong graphSize=24)
    BOOST_CHECK(CheckProofOfWork(hdr, hdr.GetHash(), hdr.nBits, params, v2Height));
    BOOST_CHECK(CheckProofOfWork(hdr, hdr.GetHash(), hdr.nBits, params, -1));
    BOOST_CHECK(!CheckProofOfWork(hdr, hdr.GetHash(), hdr.nBits, params, v2Height - 1));

    // Non-Cuckoo (SHA) block header must be rejected at v2 height
    CBlockHeader shaHdr;
    shaHdr.nVersion = 4;
    shaHdr.nTime = 1700000000;
    shaHdr.nBits = UintToArith256(params.powLimit).GetCompact();
    BOOST_CHECK(!CheckProofOfWork(shaHdr, shaHdr.GetHash(), shaHdr.nBits, params, v2Height));
}

BOOST_AUTO_TEST_CASE(asert_retarget_and_live_time_decay)
{
    SelectParams(CBaseChainParams::MAIN);
    Consensus::Params params = Params().GetConsensus();
    params.CuckooV2ForkBlockHeight = 1000;
    params.fPowNoRetargeting = false;

    const uint32_t powLimitBits = UintToArith256(params.cuckooPowLimitV2).GetCompact();
    BOOST_REQUIRE_EQUAL(powLimitBits, 0x2100ffffU);

    // Build a synthetic chain from height 999 (pre-fork, hard difficulty) through 1000+
    std::vector<CBlockIndex> blocks(1020);
    for (size_t i = 0; i < blocks.size(); ++i) {
        blocks[i].nHeight = static_cast<int>(i);
        blocks[i].pprev = (i > 0) ? &blocks[i - 1] : nullptr;
        blocks[i].BuildSkip();
        blocks[i].nTime = 1700000000 + static_cast<uint32_t>(i * params.nPowTargetSpacing);
        blocks[i].nBits = 0x1d00ffff; // very high pre-fork difficulty
    }

    // 1. Fork block (height 1000): hard-reset to 0x2100ffff regardless of pre-fork nBits
    CBlockHeader cand;
    cand.nTime = blocks[999].nTime + params.nPowTargetSpacing;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[999], &cand, params), powLimitBits);

    // Anchor block at height 1000 gets 0x2100ffff
    blocks[1000].nBits = powLimitBits;
    const uint32_t anchorTime = blocks[1000].nTime;

    // 2. Height 1001 (prev = anchor): on-schedule -> stays at 0x2100ffff
    cand.nTime = anchorTime + params.nPowTargetSpacing;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[1000], &cand, params), powLimitBits);

    // 3. Simulate fast mining: 10 half-lives ahead of schedule -> difficulty ~1024x harder
    // Set height 1010 timestamp so (t_prev - t_anchor) - 97 * 10 = -10 * 1200 = -12000s
    // That requires heightDiff = 130 blocks mined in 610 seconds (130 * 97 - 610 = 12000).
    std::vector<CBlockIndex> fastChain(1140);
    for (size_t i = 0; i < fastChain.size(); ++i) {
        fastChain[i].nHeight = static_cast<int>(i);
        fastChain[i].pprev = (i > 0) ? &fastChain[i - 1] : nullptr;
        fastChain[i].BuildSkip();
        fastChain[i].nTime = anchorTime;
        fastChain[i].nBits = powLimitBits;
    }
    // At height 1130 (heightDiff = 130), set nTime = anchorTime + 610 -> exponent_num = -12000 (-10 half-lives)
    fastChain[1130].nTime = anchorTime + 610;
    cand.nTime = fastChain[1130].nTime + 97;
    uint32_t hardBits = GetNextWorkRequired(&fastChain[1130], &cand, params);
    arith_uint256 hardTarget;
    hardTarget.SetCompact(hardBits);
    arith_uint256 expectedHard = UintToArith256(params.cuckooPowLimitV2) >> 10; // exact 1/1024
    BOOST_CHECK_EQUAL(hardBits, expectedHard.GetCompact());

    // 4. Live time-based decay on stalled block at height 1131:
    // At dt = 600s (exactly T_grace): ZERO decay
    cand.nTime = fastChain[1130].nTime + params.nCuckooV2DecayGracePeriod;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&fastChain[1130], &cand, params), hardBits);

    // At dt = 1200s (1 decay half-life past grace): target doubles (2x easier)
    cand.nTime = fastChain[1130].nTime + params.nCuckooV2DecayGracePeriod + params.nCuckooV2DecayHalfLife;
    uint32_t decayed1Bits = GetNextWorkRequired(&fastChain[1130], &cand, params);
    arith_uint256 expectedDecayed1 = hardTarget << 1;
    BOOST_CHECK_EQUAL(decayed1Bits, expectedDecayed1.GetCompact());

    // At dt = 1800s (2 decay half-lives past grace): target quadruples (4x easier)
    cand.nTime = fastChain[1130].nTime + params.nCuckooV2DecayGracePeriod + 2 * params.nCuckooV2DecayHalfLife;
    uint32_t decayed2Bits = GetNextWorkRequired(&fastChain[1130], &cand, params);
    arith_uint256 expectedDecayed2 = hardTarget << 2;
    BOOST_CHECK_EQUAL(decayed2Bits, expectedDecayed2.GetCompact());

    // At extreme stall (dt = 14400s = 11.5 decay half-lives past grace): clamps cleanly to powLimitV2 (0x2100ffff)
    cand.nTime = fastChain[1130].nTime + 14400;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&fastChain[1130], &cand, params), powLimitBits);

    // 5. Zero window poisoning: even if block 1131 was rescued at decayed nBits = 0x2100ffff,
    // block 1132's base target is computed from (anchor, block 1131 time/height), NOT block 1131's nBits!
    fastChain[1131].nTime = fastChain[1130].nTime + 7200;
    fastChain[1131].nBits = powLimitBits; // decayed rescue block!
    cand.nTime = fastChain[1131].nTime + 97; // normal next block
    uint32_t nextBits = GetNextWorkRequired(&fastChain[1131], &cand, params);
    // Block 1131 added +7200 - 97 = +7103s -> exponent = -12000 + 7103 = -4897s (~-4.08 half-lives -> D ~ 16.9, NOT 1.0!)
    BOOST_CHECK(nextBits != powLimitBits);
    CBlockIndex tmpIdx;
    tmpIdx.nHeight = Params().GetConsensus().CuckooV2ForkBlockHeight;
    tmpIdx.nBits = nextBits;
    double dNext = GetDifficulty(&tmpIdx);
    double expectedD = std::pow(2.0, 4897.0 / 1200.0); // ~16.92
    BOOST_CHECK_CLOSE(dNext, expectedD, 0.2); // within 0.2% (compact rounding + cubic approx)

    // 6. Timestamp-sawtooth zero-gain invariant (nCuckooV2DecayHalfLife == nCuckooV2AsertHalfLife == 1200s):
    // Backdating block N by delta (down toward MTP+1) and future-dating block N+1 to now + T_grace (600s)
    // must yield zero net target easing because ASERT (-delta/1200) and decay (+delta/1200) cancel identically.
    const uint32_t baseTime = fastChain[1130].nTime;
    cand.nTime = baseTime + params.nCuckooV2DecayGracePeriod;
    CBlockIndex baseIdx;
    baseIdx.nHeight = Params().GetConsensus().CuckooV2ForkBlockHeight;
    baseIdx.nBits = GetNextWorkRequired(&fastChain[1130], &cand, params);
    double dHonest = GetDifficulty(&baseIdx);
    for (uint32_t delta : {200u, 400u, 500u}) {
        fastChain[1130].nTime = baseTime - delta;
        cand.nTime = baseTime + params.nCuckooV2DecayGracePeriod; // dt = 600 + delta
        CBlockIndex sawIdx;
        sawIdx.nHeight = Params().GetConsensus().CuckooV2ForkBlockHeight;
        sawIdx.nBits = GetNextWorkRequired(&fastChain[1130], &cand, params);
        double dSaw = GetDifficulty(&sawIdx);
        BOOST_CHECK_CLOSE(dSaw, dHonest, 0.05);
    }
    fastChain[1130].nTime = baseTime;
}

BOOST_AUTO_TEST_CASE(protx_pqc_collateral_and_payout)
{
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();
    BOOST_CHECK_EQUAL(GetPQCActivationHeight(params), params.nPQCHeight);

    // Construct a ProRegTx with internal 314,000 THT P2PQH collateral AND P2PQH payoutAddress
    CPQKeyID pqCollateral(pqc::SCHEME_SLH_DSA_SHA2_128S, uint256S("0x1111111111111111111111111111111111111111111111111111111111111111"));
    CPQKeyID pqPayout(pqc::SCHEME_SLH_DSA_SHA2_128S, uint256S("0x2222222222222222222222222222222222222222222222222222222222222222"));

    CKey ownerKey;
    ownerKey.MakeNewKey(true);
    CBLSSecretKey opKey;
    opKey.MakeNewKey();

    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_PROVIDER_REGISTER;
    tx.vin.emplace_back(CTxIn(COutPoint(uint256S("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 0)));
    tx.vout.emplace_back(CTxOut(314000 * COIN, GetScriptForDestination(pqCollateral)));

    CProRegTx ptx;
    ptx.nVersion = CProRegTx::CURRENT_VERSION;
    ptx.nType = 0;
    ptx.nMode = 0;
    ptx.collateralOutpoint = COutPoint(uint256(), 0); // internal collateral at vout[0]
    ptx.keyIDOwner = ownerKey.GetPubKey().GetID();
    ptx.pubKeyOperator = opKey.GetPublicKey();
    ptx.keyIDVoting = ptx.keyIDOwner;
    ptx.nOperatorReward = 0;
    ptx.scriptPayout = GetScriptForDestination(pqPayout);
    ptx.inputsHash = CalcTxInputsHash(CTransaction(tx));
    SetTxPayload(tx, ptx);

    // 1. Pre-H_185 (height 149 < 150): P2PQH scriptPayout must be rejected
    CBlockIndex prevPre;
    prevPre.nHeight = params.nPQCHeight - 2;
    CValidationState statePre;
    BOOST_CHECK(!CheckProRegTx(CTransaction(tx), &prevPre, statePre));
    BOOST_CHECK_EQUAL(statePre.GetRejectReason(), "bad-protx-payee");

    // 2. Post-H_185 (stateless / active): atomic 314,000 THT P2PQH internal collateral + P2PQH payout ACCEPTED
    CValidationState statePost;
    BOOST_CHECK(CheckProRegTx(CTransaction(tx), nullptr, statePost));
}

BOOST_AUTO_TEST_CASE(cuckoo_v2_adversarial_headers_and_bounds)
{
    SelectParams(CBaseChainParams::MAIN);
    Consensus::Params params = Params().GetConsensus();
    params.CuckooV2ForkBlockHeight = 1000;
    params.fPowNoRetargeting = false;
    const uint32_t powLimitBits = UintToArith256(params.cuckooPowLimitV2).GetCompact();

    // 1. cuckoo::verify adversarial proof arrays
    unsigned char hdrHash[32];
    memset(hdrHash, 0x42, sizeof(hdrHash));
    uint32_t nonces[cuckoo::PROOFSIZE];

    // All zeros -> duplicate nonces -> POW_TOO_SMALL
    memset(nonces, 0, sizeof(nonces));
    BOOST_CHECK_EQUAL(cuckoo::verify(nonces, hdrHash, 29, true), cuckoo::POW_TOO_SMALL);

    // Strictly increasing but last nonce == edgemask + 1 (2^28) -> POW_TOO_BIG in strict v2 mode
    for (uint32_t i = 0; i < cuckoo::PROOFSIZE; ++i) nonces[i] = i;
    nonces[cuckoo::PROOFSIZE - 1] = (1U << 28);
    BOOST_CHECK_EQUAL(cuckoo::verify(nonces, hdrHash, 29, true), cuckoo::POW_TOO_BIG);

    // UINT32_MAX nonce -> POW_TOO_BIG
    nonces[cuckoo::PROOFSIZE - 1] = 0xffffffffU;
    BOOST_CHECK_EQUAL(cuckoo::verify(nonces, hdrHash, 29, true), cuckoo::POW_TOO_BIG);

    // Unsorted nonces -> POW_TOO_SMALL
    for (uint32_t i = 0; i < cuckoo::PROOFSIZE; ++i) nonces[i] = i + 1;
    std::swap(nonces[10], nonces[11]);
    BOOST_CHECK_EQUAL(cuckoo::verify(nonces, hdrHash, 29, true), cuckoo::POW_TOO_SMALL);

    // 2. CheckProofOfWork rejects invalid nBits (0, negative, overflow, > powLimit) and non-Cuckoo post-H_185
    CBlockHeader badHdr;
    badHdr.nVersion = VERSIONBITS_TOP_BITS | CUCKOO_HARDFORK_VERSION_MASK;
    badHdr.nTime = 1800000000;
    for (uint32_t i = 0; i < cuckoo::PROOFSIZE; ++i) badHdr.cuckooProof[i] = i;

    const int forkH = params.CuckooV2ForkBlockHeight;
    BOOST_CHECK(!CheckProofOfWork(badHdr, badHdr.GetHash(), 0, params, forkH));
    BOOST_CHECK(!CheckProofOfWork(badHdr, badHdr.GetHash(), 0x1d80ffffU, params, forkH)); // negative
    BOOST_CHECK(!CheckProofOfWork(badHdr, badHdr.GetHash(), 0x2200ffffU, params, forkH)); // overflow / > powLimit
    BOOST_CHECK(!CheckProofOfWork(badHdr, badHdr.GetHash(), powLimitBits, params, forkH)); // invalid cycle

    // Non-Cuckoo (SHA) header MUST be rejected at/after H_185
    CBlockHeader shaHdr;
    shaHdr.nVersion = VERSIONBITS_TOP_BITS; // no CUCKOO_HARDFORK_VERSION_MASK
    shaHdr.nBits = powLimitBits;
    BOOST_CHECK(!CheckProofOfWork(shaHdr, shaHdr.GetHash(), powLimitBits, params, forkH));

    // 3. GetNextWorkRequiredCuckooV2 extreme timestamp boundaries never crash/overflow
    std::vector<CBlockIndex> chain(2);
    chain[0].nHeight = forkH;
    chain[0].nTime = 1800000000;
    chain[0].nBits = powLimitBits;
    chain[0].pprev = nullptr;
    chain[0].pskip = nullptr;

    chain[1].nHeight = forkH + 1;
    chain[1].nTime = 1800000000;
    chain[1].nBits = powLimitBits;
    chain[1].pprev = &chain[0];
    chain[1].pskip = &chain[0];

    CBlockHeader cand;
    // Huge positive future time -> clamps cleanly to powLimitV2
    cand.nTime = 0xffffffffU;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&chain[1], &cand, params), powLimitBits);

    // Candidate time before previous block time (negative dt) -> no crash, no decay applied
    cand.nTime = chain[1].nTime - 10000;
    uint32_t bitsNegDt = GetNextWorkRequired(&chain[1], &cand, params);
    BOOST_CHECK(bitsNegDt != 0);

    // Extreme negative ASERT exponent (prev block timestamp far before anchor) -> clamps cleanly >= target 1
    chain[1].nTime = 1;
    cand.nTime = 2;
    uint32_t bitsExtremeHard = GetNextWorkRequired(&chain[1], &cand, params);
    arith_uint256 tHard;
    bool fNeg = true, fOv = true;
    tHard.SetCompact(bitsExtremeHard, &fNeg, &fOv);
    BOOST_CHECK(!fNeg && !fOv && tHard >= arith_uint256(1) && tHard <= UintToArith256(params.cuckooPowLimitV2));
}

BOOST_AUTO_TEST_SUITE_END()
