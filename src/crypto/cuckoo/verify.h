// Copyright (c) 2013-2016 John Tromp
// Copyright (c) 2018-2021 The Thought Core developers

#ifndef CUCKOO_VERIFY_H_
#define CUCKOO_VERIFY_H_

#include "crypto/cuckoo/cuckoo.h"


namespace cuckoo {

/// Result of cuckoo proof verification.
/// Value descriptions taken from tromp/cuckoo.h
enum verify_code
{
    POW_OK,  ///< Valid proof.
    POW_TOO_BIG,  ///< Edge too big.
    POW_TOO_SMALL,  ///< Edges not ascending.
    POW_NON_MATCHING,  ///< Non-matching endpoints.
    POW_BRANCH,  ///< Cycle has a branch.
    POW_DEAD_END,  ///< Cycle dead-ends.
    POW_SHORT_CYCLE  ///< Cycle is too short.
};

/**
 * Verify a cuckoo proof given the proof nonces, keys, and graph size.
 * @param nonces Proof nonces.
 * @param buf Buffer of keys. Must be at least 32 bytes.
 * @param graphSize Cuckoo graph size.
 * @param fStrictEdgeBound If true (Cuckoo v2), enforce nonce <= edgemask (< 2^(graphSize-1));
 *                         if false (legacy Cuckoo v1), retain legacy nonce <= nnodes check.
 * @return Verification result.
 */
verify_code verify(uint32_t nonces[PROOFSIZE], const unsigned char *buf, uint32_t graphSize, bool fStrictEdgeBound = false);

}

#endif  // CUCKOO_VERIFY_H_
