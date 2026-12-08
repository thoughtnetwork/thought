// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Copyright (c) 2017-2021 Thought Networks, LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef THOUGHT_POW_H
#define THOUGHT_POW_H

#include "consensus/params.h"

#include <stdint.h>

class CBlockHeader;
class CBlockIndex;
class uint256;

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int GetNextWorkRequiredCuckooV2(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);


/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits.
 *  When nHeight >= 0, enforces exact height-gated Cuckoo v1 vs v2 consensus rules.
 *  When nHeight < 0 (context-free header check), accepts valid v1 or valid v2 Cuckoo proofs. */
bool CheckProofOfWork(const CBlockHeader& blockHeader, uint256 hash, unsigned int nBits, const Consensus::Params&, int nHeight = -1);

/** Check whether a cuckoo proof is valid for the given graph size and edge-bound strictness. */
bool CheckCuckooProofOfWork(const CBlockHeader& blockHeader, uint32_t graphSize, bool fStrictEdgeBound);

/** Legacy v1 convenience wrapper. */
bool CheckCuckooProofOfWork(const CBlockHeader& blockHeader, const Consensus::Params& params);

#endif // THOUGHT_POW_H
