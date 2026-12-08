// Copyright (c) 2017, 2021 Pieter Wuille
// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef THOUGHT_BECH32_H
#define THOUGHT_BECH32_H

#include <stdint.h>
#include <string>
#include <vector>

namespace bech32 {

enum class Encoding {
    INVALID, //!< Failed decoding
    BECH32,  //!< Bech32 encoding as defined in BIP173
    BECH32M, //!< Bech32m encoding as defined in BIP350
};

struct DecodeResult {
    Encoding encoding;
    std::string hrp;
    std::vector<uint8_t> data;

    DecodeResult() : encoding(Encoding::INVALID) {}
    DecodeResult(Encoding enc, std::string&& h, std::vector<uint8_t>&& d)
        : encoding(enc), hrp(std::move(h)), data(std::move(d)) {}
};

/** Encode a Bech32 or Bech32m string. */
std::string Encode(Encoding encoding, const std::string& hrp, const std::vector<uint8_t>& values);

/** Decode a Bech32 or Bech32m string. */
DecodeResult Decode(const std::string& str);

/** Convert from one power-of-2 number base to another. */
template <int frombits, int tobits, bool pad>
bool ConvertBits(std::vector<uint8_t>& out, const std::vector<uint8_t>& in)
{
    int acc = 0;
    int bits = 0;
    const int maxv = (1 << tobits) - 1;
    const int max_acc = (1 << (frombits + tobits - 1)) - 1;
    for (size_t i = 0; i < in.size(); ++i) {
        int value = in[i];
        if ((value >> frombits) != 0) return false;
        acc = ((acc << frombits) | value) & max_acc;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            out.push_back((uint8_t)((acc >> bits) & maxv));
        }
    }
    if (pad) {
        if (bits) out.push_back((uint8_t)((acc << (tobits - bits)) & maxv));
    } else if (bits >= frombits || ((acc << (tobits - bits)) & maxv)) {
        return false;
    }
    return true;
}

/**
 * Encode a Thought v0.18.5 P2PQH Bech32m address:
 *   hrp: "tht" (mainnet), "ttht" (testnet), "dtht" (devnet), "rtht" (regtest)
 *   scheme_id: 0x01 (ML-DSA-65) or 0x02 (SLH-DSA-SHA2-128s)
 *   pk_hash: 32-byte SHA256(scheme_id || pubkey)
 */
std::string EncodeP2PQH(const std::string& hrp, uint8_t scheme_id, const unsigned char pk_hash[32]);

/**
 * Decode a Thought v0.18.5 P2PQH Bech32m address (strictly Bech32m, version in {1, 2}, 32-byte program).
 */
bool DecodeP2PQH(const std::string& str, std::string& hrp_out, uint8_t& scheme_out, unsigned char pk_hash_out[32]);

} // namespace bech32

#endif // THOUGHT_BECH32_H
