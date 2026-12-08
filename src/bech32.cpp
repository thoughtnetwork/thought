// Copyright (c) 2017, 2021 Pieter Wuille
// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bech32.h"

#include <string.h>

namespace bech32 {

namespace {

typedef std::vector<uint8_t> data;

const char* CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const int8_t CHARSET_REV[128] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    15, -1, 10, 17, 21, 20, 26, 30,  7,  5, -1, -1, -1, -1, -1, -1,
    -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
     1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
    -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
     1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1
};

uint32_t EncodingConstant(Encoding encoding)
{
    return encoding == Encoding::BECH32 ? 1U : 0x2bc830a3U;
}

uint32_t PolyMod(const data& v)
{
    uint32_t c = 1;
    for (size_t i = 0; i < v.size(); ++i) {
        uint8_t c0 = (uint8_t)(c >> 25);
        c = ((c & 0x1ffffffU) << 5) ^ v[i];
        if (c0 & 1)  c ^= 0x3b6a57b2U;
        if (c0 & 2)  c ^= 0x26508e6dU;
        if (c0 & 4)  c ^= 0x1ea119faU;
        if (c0 & 8)  c ^= 0x3d4233ddU;
        if (c0 & 16) c ^= 0x2a1462b3U;
    }
    return c;
}

unsigned char LowerCase(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

data ExpandHRP(const std::string& hrp)
{
    data ret;
    ret.reserve(hrp.size() * 2 + 1);
    for (size_t i = 0; i < hrp.size(); ++i) {
        ret.push_back((uint8_t)((unsigned char)hrp[i] >> 5));
    }
    ret.push_back(0);
    for (size_t i = 0; i < hrp.size(); ++i) {
        ret.push_back((uint8_t)((unsigned char)hrp[i] & 0x1f));
    }
    return ret;
}

Encoding VerifyChecksum(const std::string& hrp, const data& values)
{
    data enc = ExpandHRP(hrp);
    enc.insert(enc.end(), values.begin(), values.end());
    uint32_t check = PolyMod(enc);
    if (check == EncodingConstant(Encoding::BECH32)) return Encoding::BECH32;
    if (check == EncodingConstant(Encoding::BECH32M)) return Encoding::BECH32M;
    return Encoding::INVALID;
}

data CreateChecksum(Encoding encoding, const std::string& hrp, const data& values)
{
    data enc = ExpandHRP(hrp);
    enc.insert(enc.end(), values.begin(), values.end());
    enc.resize(enc.size() + 6);
    uint32_t mod = PolyMod(enc) ^ EncodingConstant(encoding);
    data ret(6);
    for (size_t i = 0; i < 6; ++i) {
        ret[i] = (uint8_t)((mod >> (5 * (5 - i))) & 31);
    }
    return ret;
}

} // namespace

std::string Encode(Encoding encoding, const std::string& hrp, const std::vector<uint8_t>& values)
{
    if (encoding == Encoding::INVALID || hrp.empty()) {
        return "";
    }
    std::string lower_hrp;
    lower_hrp.reserve(hrp.size());
    for (size_t i = 0; i < hrp.size(); ++i) {
        unsigned char c = (unsigned char)hrp[i];
        if (c < 33 || c > 126) return "";
        lower_hrp.push_back((char)LowerCase(c));
    }
    data checksum = CreateChecksum(encoding, lower_hrp, values);
    data combined = values;
    combined.insert(combined.end(), checksum.begin(), checksum.end());
    std::string ret = lower_hrp + '1';
    ret.reserve(ret.size() + combined.size());
    for (size_t i = 0; i < combined.size(); ++i) {
        if (combined[i] >= 32) return "";
        ret.push_back(CHARSET[combined[i]]);
    }
    return ret;
}

DecodeResult Decode(const std::string& str)
{
    bool lower = false, upper = false;
    for (size_t i = 0; i < str.size(); ++i) {
        unsigned char c = (unsigned char)str[i];
        if (c < 33 || c > 126) return DecodeResult();
        if (c >= 'a' && c <= 'z') lower = true;
        if (c >= 'A' && c <= 'Z') upper = true;
    }
    if (lower && upper) return DecodeResult();
    size_t pos = str.rfind('1');
    if (str.size() > 90 || pos == std::string::npos || pos == 0 || pos + 7 > str.size()) {
        return DecodeResult();
    }
    data values(str.size() - 1 - pos);
    for (size_t i = 0; i < str.size() - 1 - pos; ++i) {
        unsigned char c = (unsigned char)str[i + pos + 1];
        int8_t rev = (c < 128) ? CHARSET_REV[c] : -1;
        if (rev == -1) return DecodeResult();
        values[i] = (uint8_t)rev;
    }
    std::string hrp;
    hrp.reserve(pos);
    for (size_t i = 0; i < pos; ++i) {
        hrp.push_back((char)LowerCase((unsigned char)str[i]));
    }
    Encoding result = VerifyChecksum(hrp, values);
    if (result == Encoding::INVALID) return DecodeResult();
    return DecodeResult(result, std::move(hrp), data(values.begin(), values.end() - 6));
}

std::string EncodeP2PQH(const std::string& hrp, uint8_t scheme_id, const unsigned char pk_hash[32])
{
    if ((scheme_id != 0x01 && scheme_id != 0x02) || !pk_hash || hrp.empty()) {
        return "";
    }
    std::vector<uint8_t> prog(pk_hash, pk_hash + 32);
    std::vector<uint8_t> data5;
    data5.reserve(53);
    data5.push_back(scheme_id);
    if (!ConvertBits<8, 5, true>(data5, prog)) {
        return "";
    }
    return Encode(Encoding::BECH32M, hrp, data5);
}

bool DecodeP2PQH(const std::string& str, std::string& hrp_out, uint8_t& scheme_out, unsigned char pk_hash_out[32])
{
    if (!pk_hash_out) return false;
    DecodeResult dec = Decode(str);
    if (dec.encoding != Encoding::BECH32M) return false;
    if (dec.data.empty()) return false;
    uint8_t ver = dec.data[0];
    if (ver != 0x01 && ver != 0x02) return false;

    std::vector<uint8_t> payload5(dec.data.begin() + 1, dec.data.end());
    std::vector<uint8_t> prog;
    if (!ConvertBits<5, 8, false>(prog, payload5)) return false;
    if (prog.size() != 32) return false;

    hrp_out = dec.hrp;
    scheme_out = ver;
    memcpy(pk_hash_out, &prog[0], 32);
    return true;
}

} // namespace bech32
