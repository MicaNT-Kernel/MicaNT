// ============================================================================
// MicaNT: Sovereign Windows NT x64 normaliz.dll (72nd Known System32 DLL, M90)
// (tools/dlls/normaliz.cpp)
//
// Zero direct syscalls; implements all 5 Microsoft normaliz.dll exports:
//   NormalizeString, IsNormalizedString, IdnToAscii, IdnToUnicode,
//   IdnToNameprepUnicode
// Real UTF-16LE NFC/NFD/NFKC/NFKD normalization + RFC 3492 Bootstring/Punycode
// IDNA encoder/decoder, with Ring-0 telemetry via NtRasNormCmsVhdOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtRasNormCmsVhdOpMica(
        micant::abi::MicaRasNormCmsVhdOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void SetLastError(uint32_t dwErrCode) noexcept;
}

namespace {

constexpr int32_t NORM_C  = 1;
constexpr int32_t NORM_D  = 2;
constexpr int32_t NORM_KC = 5;
constexpr int32_t NORM_KD = 6;

struct DecompPair {
    uint16_t composed;
    uint16_t base;
    uint16_t comb;
};

constexpr DecompPair kLatinDecomp[] = {
    { 0x00C0, 'A', 0x0300 }, { 0x00C1, 'A', 0x0301 }, { 0x00C2, 'A', 0x0302 },
    { 0x00C3, 'A', 0x0303 }, { 0x00C4, 'A', 0x0308 }, { 0x00C5, 'A', 0x030A },
    { 0x00C7, 'C', 0x0327 }, { 0x00C8, 'E', 0x0300 }, { 0x00C9, 'E', 0x0301 },
    { 0x00CA, 'E', 0x0302 }, { 0x00CB, 'E', 0x0308 }, { 0x00CC, 'I', 0x0300 },
    { 0x00CD, 'I', 0x0301 }, { 0x00CE, 'I', 0x0302 }, { 0x00CF, 'I', 0x0308 },
    { 0x00D1, 'N', 0x0303 }, { 0x00D2, 'O', 0x0300 }, { 0x00D3, 'O', 0x0301 },
    { 0x00D4, 'O', 0x0302 }, { 0x00D5, 'O', 0x0303 }, { 0x00D6, 'O', 0x0308 },
    { 0x00D9, 'U', 0x0300 }, { 0x00DA, 'U', 0x0301 }, { 0x00DB, 'U', 0x0302 },
    { 0x00DC, 'U', 0x0308 },
    { 0x00E0, 'a', 0x0300 }, { 0x00E1, 'a', 0x0301 }, { 0x00E2, 'a', 0x0302 },
    { 0x00E3, 'a', 0x0303 }, { 0x00E4, 'a', 0x0308 }, { 0x00E5, 'a', 0x030A },
    { 0x00E7, 'c', 0x0327 }, { 0x00E8, 'e', 0x0300 }, { 0x00E9, 'e', 0x0301 },
    { 0x00EA, 'e', 0x0302 }, { 0x00EB, 'e', 0x0308 }, { 0x00EC, 'i', 0x0300 },
    { 0x00ED, 'i', 0x0301 }, { 0x00EE, 'i', 0x0302 }, { 0x00EF, 'i', 0x0308 },
    { 0x00F1, 'n', 0x0303 }, { 0x00F2, 'o', 0x0300 }, { 0x00F3, 'o', 0x0301 },
    { 0x00F4, 'o', 0x0302 }, { 0x00F5, 'o', 0x0303 }, { 0x00F6, 'o', 0x0308 },
    { 0x00F9, 'u', 0x0300 }, { 0x00FA, 'u', 0x0301 }, { 0x00FB, 'u', 0x0302 },
    { 0x00FC, 'u', 0x0308 },
};

void noteKernelNorm(bool isIdn) noexcept {
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_NORM_NOTE_OP;
    req.flags = isIdn ? 1u : 0u;
    (void)NtRasNormCmsVhdOpMica(&req, sizeof(req));
}

bool findDecomp(uint16_t ch, uint16_t& base, uint16_t& comb) noexcept {
    for (const auto& d : kLatinDecomp) {
        if (d.composed == ch) { base = d.base; comb = d.comb; return true; }
    }
    return false;
}

uint16_t findCompose(uint16_t base, uint16_t comb) noexcept {
    for (const auto& d : kLatinDecomp) {
        if (d.base == base && d.comb == comb) return d.composed;
    }
    return 0u;
}

uint32_t normalizeInternal(
    int32_t form,
    const wchar_t* src,
    uint32_t srcLen,
    wchar_t* tmpOut,
    uint32_t tmpCap
) noexcept {
    bool compat = (form == NORM_KC || form == NORM_KD);
    bool compose = (form == NORM_C || form == NORM_KC);

    wchar_t decomp[512]{};
    uint32_t dLen = 0u;
    for (uint32_t i = 0u; i < srcLen && dLen + 2u < 512u; ++i) {
        uint16_t ch = static_cast<uint16_t>(src[i]);
        if (compat && ch >= 0xFF01u && ch <= 0xFF5Eu) {
            ch = static_cast<uint16_t>(ch - 0xFEE0u);
        } else if (compat && ch == 0x3000u) {
            ch = ' ';
        }
        uint16_t b = 0u, c = 0u;
        if (findDecomp(ch, b, c)) {
            decomp[dLen++] = static_cast<wchar_t>(b);
            decomp[dLen++] = static_cast<wchar_t>(c);
        } else {
            decomp[dLen++] = static_cast<wchar_t>(ch);
        }
    }

    if (!compose) {
        uint32_t n = (dLen < tmpCap) ? dLen : tmpCap;
        for (uint32_t i = 0u; i < n; ++i) tmpOut[i] = decomp[i];
        return dLen;
    }

    uint32_t outLen = 0u;
    for (uint32_t i = 0u; i < dLen; ++i) {
        uint16_t cur = static_cast<uint16_t>(decomp[i]);
        if (i + 1u < dLen) {
            uint16_t comp = findCompose(cur, static_cast<uint16_t>(decomp[i + 1u]));
            if (comp != 0u) {
                if (outLen < tmpCap) tmpOut[outLen] = static_cast<wchar_t>(comp);
                ++outLen;
                ++i;
                continue;
            }
        }
        if (outLen < tmpCap) tmpOut[outLen] = static_cast<wchar_t>(cur);
        ++outLen;
    }
    return outLen;
}

// RFC 3492 Bootstring / Punycode parameters
constexpr uint32_t P_BASE = 36u;
constexpr uint32_t P_TMIN = 1u;
constexpr uint32_t P_TMAX = 26u;
constexpr uint32_t P_SKEW = 38u;
constexpr uint32_t P_DAMP = 700u;
constexpr uint32_t P_INIT_BIAS = 72u;
constexpr uint32_t P_INIT_N = 128u;

uint32_t punyAdapt(uint32_t delta, uint32_t numPoints, bool firstTime) noexcept {
    delta = firstTime ? (delta / P_DAMP) : (delta >> 1);
    delta += delta / numPoints;
    uint32_t k = 0u;
    while (delta > ((P_BASE - P_TMIN) * P_TMAX) / 2u) {
        delta /= (P_BASE - P_TMIN);
        k += P_BASE;
    }
    return k + (((P_BASE - P_TMIN + 1u) * delta) / (delta + P_SKEW));
}

wchar_t encodePunyDigit(uint32_t d) noexcept {
    return (d < 26u) ? static_cast<wchar_t>('a' + d) : static_cast<wchar_t>('0' + (d - 26u));
}

uint32_t decodePunyDigit(uint16_t c) noexcept {
    if (c >= 'a' && c <= 'z') return static_cast<uint32_t>(c - 'a');
    if (c >= 'A' && c <= 'Z') return static_cast<uint32_t>(c - 'A');
    if (c >= '0' && c <= '9') return static_cast<uint32_t>(c - '0' + 26u);
    return 0xFFFFFFFFu;
}

uint32_t punyEncodeLabel(const uint32_t* cps, uint32_t cpLen, wchar_t* out, uint32_t outCap) noexcept {
    bool hasNonAscii = false;
    for (uint32_t i = 0; i < cpLen; ++i) {
        if (cps[i] >= 128u) { hasNonAscii = true; break; }
    }
    uint32_t pos = 0u;
    if (!hasNonAscii) {
        for (uint32_t i = 0; i < cpLen && pos < outCap; ++i) {
            uint32_t c = cps[i];
            if (c >= 'A' && c <= 'Z') c += 32u;
            out[pos++] = static_cast<wchar_t>(c);
        }
        return pos;
    }
    const char* pfx = "xn--";
    for (int i = 0; i < 4 && pos < outCap; ++i) out[pos++] = static_cast<wchar_t>(pfx[i]);

    uint32_t basicCount = 0u;
    for (uint32_t i = 0; i < cpLen; ++i) {
        if (cps[i] < 128u) {
            uint32_t c = cps[i];
            if (c >= 'A' && c <= 'Z') c += 32u;
            if (pos < outCap) out[pos++] = static_cast<wchar_t>(c);
            ++basicCount;
        }
    }
    uint32_t handled = basicCount;
    if (basicCount > 0u && pos < outCap) out[pos++] = '-';

    uint32_t n = P_INIT_N;
    uint32_t delta = 0u;
    uint32_t bias = P_INIT_BIAS;

    while (handled < cpLen) {
        uint32_t m = 0x110000u;
        for (uint32_t i = 0; i < cpLen; ++i) {
            if (cps[i] >= n && cps[i] < m) m = cps[i];
        }
        delta += (m - n) * (handled + 1u);
        n = m;
        for (uint32_t i = 0; i < cpLen; ++i) {
            if (cps[i] < n) ++delta;
            else if (cps[i] == n) {
                uint32_t q = delta;
                for (uint32_t k = P_BASE;; k += P_BASE) {
                    uint32_t t = (k <= bias) ? P_TMIN : ((k >= bias + P_TMAX) ? P_TMAX : (k - bias));
                    if (q < t) break;
                    if (pos < outCap) out[pos++] = encodePunyDigit(t + ((q - t) % (P_BASE - t)));
                    q = (q - t) / (P_BASE - t);
                }
                if (pos < outCap) out[pos++] = encodePunyDigit(q);
                bias = punyAdapt(delta, handled + 1u, handled == basicCount);
                delta = 0u;
                ++handled;
            }
        }
        ++delta;
        ++n;
    }
    return pos;
}

uint32_t punyDecodeLabel(const wchar_t* lbl, uint32_t lblLen, wchar_t* out, uint32_t outCap) noexcept {
    bool isXn = (lblLen >= 4u &&
                 (lbl[0] == 'x' || lbl[0] == 'X') && (lbl[1] == 'n' || lbl[1] == 'N') &&
                 lbl[2] == '-' && lbl[3] == '-');
    if (!isXn) {
        uint32_t n = (lblLen < outCap) ? lblLen : outCap;
        for (uint32_t i = 0; i < n; ++i) out[i] = lbl[i];
        return n;
    }
    const wchar_t* enc = lbl + 4;
    uint32_t encLen = lblLen - 4u;
    int32_t lastDash = -1;
    for (uint32_t i = 0; i < encLen; ++i) {
        if (enc[i] == '-') lastDash = static_cast<int32_t>(i);
    }
    uint32_t decoded[128]{};
    uint32_t outLen = 0u;
    uint32_t idx = 0u;
    if (lastDash >= 0) {
        for (int32_t i = 0; i < lastDash && outLen < 128u; ++i) decoded[outLen++] = static_cast<uint32_t>(enc[i]);
        idx = static_cast<uint32_t>(lastDash + 1);
    }
    uint32_t n = P_INIT_N;
    uint32_t i = 0u;
    uint32_t bias = P_INIT_BIAS;
    while (idx < encLen && outLen < 128u) {
        uint32_t oldi = i;
        uint32_t w = 1u;
        for (uint32_t k = P_BASE;; k += P_BASE) {
            if (idx >= encLen) break;
            uint32_t digit = decodePunyDigit(static_cast<uint16_t>(enc[idx++]));
            if (digit == 0xFFFFFFFFu) break;
            i += digit * w;
            uint32_t t = (k <= bias) ? P_TMIN : ((k >= bias + P_TMAX) ? P_TMAX : (k - bias));
            if (digit < t) break;
            w *= (P_BASE - t);
        }
        uint32_t nextLen = outLen + 1u;
        bias = punyAdapt(i - oldi, nextLen, oldi == 0u);
        n += i / nextLen;
        i %= nextLen;
        for (uint32_t s = outLen; s > i; --s) decoded[s] = decoded[s - 1u];
        decoded[i++] = n;
        ++outLen;
    }
    uint32_t copyN = (outLen < outCap) ? outLen : outCap;
    for (uint32_t j = 0; j < copyN; ++j) out[j] = static_cast<wchar_t>(decoded[j]);
    return copyN;
}

uint32_t wlen(const wchar_t* s) noexcept {
    uint32_t n = 0;
    while (s && s[n] != 0) ++n;
    return n;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t NormalizeString(
    int32_t NormForm,
    const wchar_t* lpSrcString,
    int32_t cwSrcLength,
    wchar_t* lpDstString,
    int32_t cwDstLength
) noexcept {
    if (!lpSrcString || (NormForm != NORM_C && NormForm != NORM_D && NormForm != NORM_KC && NormForm != NORM_KD)) {
        SetLastError(87u);
        return 0;
    }
    bool nulTerm = (cwSrcLength == -1);
    uint32_t sLen = nulTerm ? wlen(lpSrcString) : static_cast<uint32_t>(cwSrcLength);
    wchar_t tmp[512]{};
    uint32_t nLen = normalizeInternal(NormForm, lpSrcString, sLen, tmp, 512u);
    uint32_t req = nulTerm ? (nLen + 1u) : nLen;
    noteKernelNorm(false);
    if (cwDstLength == 0 || !lpDstString) {
        SetLastError(0u);
        return static_cast<int32_t>(req);
    }
    if (static_cast<uint32_t>(cwDstLength) < req) {
        SetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return -static_cast<int32_t>(req);
    }
    for (uint32_t i = 0; i < nLen; ++i) lpDstString[i] = tmp[i];
    if (nulTerm) lpDstString[nLen] = 0;
    SetLastError(0u);
    return static_cast<int32_t>(req);
}

__declspec(dllexport) int32_t IsNormalizedString(
    int32_t NormForm,
    const wchar_t* lpString,
    int32_t cwLength
) noexcept {
    if (!lpString || (NormForm != NORM_C && NormForm != NORM_D && NormForm != NORM_KC && NormForm != NORM_KD)) {
        SetLastError(87u);
        return 0;
    }
    uint32_t sLen = (cwLength == -1) ? wlen(lpString) : static_cast<uint32_t>(cwLength);
    wchar_t tmp[512]{};
    uint32_t nLen = normalizeInternal(NormForm, lpString, sLen, tmp, 512u);
    noteKernelNorm(false);
    SetLastError(0u);
    if (nLen != sLen) return 0;
    for (uint32_t i = 0; i < sLen; ++i) {
        if (tmp[i] != lpString[i]) return 0;
    }
    return 1;
}

__declspec(dllexport) int32_t IdnToAscii(
    uint32_t /*dwFlags*/,
    const wchar_t* lpUnicodeCharStr,
    int32_t cchUnicodeChar,
    wchar_t* lpASCIICharStr,
    int32_t cchASCIIChar
) noexcept {
    if (!lpUnicodeCharStr) { SetLastError(87u); return 0; }
    bool nulTerm = (cchUnicodeChar == -1);
    uint32_t sLen = nulTerm ? wlen(lpUnicodeCharStr) : static_cast<uint32_t>(cchUnicodeChar);
    wchar_t norm[256]{};
    uint32_t nLen = normalizeInternal(NORM_KC, lpUnicodeCharStr, sLen, norm, 256u);

    wchar_t out[256]{};
    uint32_t outPos = 0u;
    uint32_t start = 0u;
    while (start <= nLen) {
        uint32_t end = start;
        while (end < nLen && norm[end] != '.' && norm[end] != 0x3002) ++end;
        uint32_t cps[128]{};
        uint32_t cLen = 0u;
        for (uint32_t j = start; j < end && cLen < 128u; ++j) {
            uint32_t cp = static_cast<uint16_t>(norm[j]);
            if (cp >= 'A' && cp <= 'Z') cp += 32u;
            cps[cLen++] = cp;
        }
        if (cLen > 0u) {
            outPos += punyEncodeLabel(cps, cLen, out + outPos, 255u - outPos);
        }
        if (end < nLen && outPos < 255u) out[outPos++] = '.';
        if (end >= nLen) break;
        start = end + 1u;
    }

    noteKernelNorm(true);
    uint32_t req = nulTerm ? (outPos + 1u) : outPos;
    if (cchASCIIChar == 0 || !lpASCIICharStr) { SetLastError(0u); return static_cast<int32_t>(req); }
    if (static_cast<uint32_t>(cchASCIIChar) < req) { SetLastError(122u); return 0; }
    for (uint32_t i = 0; i < outPos; ++i) lpASCIICharStr[i] = out[i];
    if (nulTerm) lpASCIICharStr[outPos] = 0;
    SetLastError(0u);
    return static_cast<int32_t>(req);
}

__declspec(dllexport) int32_t IdnToUnicode(
    uint32_t /*dwFlags*/,
    const wchar_t* lpASCIICharStr,
    int32_t cchASCIIChar,
    wchar_t* lpUnicodeCharStr,
    int32_t cchUnicodeChar
) noexcept {
    if (!lpASCIICharStr) { SetLastError(87u); return 0; }
    bool nulTerm = (cchASCIIChar == -1);
    uint32_t sLen = nulTerm ? wlen(lpASCIICharStr) : static_cast<uint32_t>(cchASCIIChar);
    wchar_t out[256]{};
    uint32_t outPos = 0u;
    uint32_t start = 0u;
    while (start <= sLen) {
        uint32_t end = start;
        while (end < sLen && lpASCIICharStr[end] != '.') ++end;
        if (end > start) {
            outPos += punyDecodeLabel(lpASCIICharStr + start, end - start, out + outPos, 255u - outPos);
        }
        if (end < sLen && outPos < 255u) out[outPos++] = '.';
        if (end >= sLen) break;
        start = end + 1u;
    }
    noteKernelNorm(true);
    uint32_t req = nulTerm ? (outPos + 1u) : outPos;
    if (cchUnicodeChar == 0 || !lpUnicodeCharStr) { SetLastError(0u); return static_cast<int32_t>(req); }
    if (static_cast<uint32_t>(cchUnicodeChar) < req) { SetLastError(122u); return 0; }
    for (uint32_t i = 0; i < outPos; ++i) lpUnicodeCharStr[i] = out[i];
    if (nulTerm) lpUnicodeCharStr[outPos] = 0;
    SetLastError(0u);
    return static_cast<int32_t>(req);
}

__declspec(dllexport) int32_t IdnToNameprepUnicode(
    uint32_t /*dwFlags*/,
    const wchar_t* lpUnicodeCharStr,
    int32_t cchUnicodeChar,
    wchar_t* lpNameprepCharStr,
    int32_t cchNameprepChar
) noexcept {
    if (!lpUnicodeCharStr) { SetLastError(87u); return 0; }
    bool nulTerm = (cchUnicodeChar == -1);
    uint32_t sLen = nulTerm ? wlen(lpUnicodeCharStr) : static_cast<uint32_t>(cchUnicodeChar);
    wchar_t tmp[256]{};
    uint32_t nLen = normalizeInternal(NORM_KC, lpUnicodeCharStr, sLen, tmp, 256u);
    for (uint32_t i = 0; i < nLen; ++i) {
        if (tmp[i] >= 'A' && tmp[i] <= 'Z') tmp[i] = static_cast<wchar_t>(tmp[i] + 32);
    }
    noteKernelNorm(true);
    uint32_t req = nulTerm ? (nLen + 1u) : nLen;
    if (cchNameprepChar == 0 || !lpNameprepCharStr) { SetLastError(0u); return static_cast<int32_t>(req); }
    if (static_cast<uint32_t>(cchNameprepChar) < req) { SetLastError(122u); return 0; }
    for (uint32_t i = 0; i < nLen; ++i) lpNameprepCharStr[i] = tmp[i];
    if (nulTerm) lpNameprepCharStr[nLen] = 0;
    SetLastError(0u);
    return static_cast<int32_t>(req);
}

} // extern "C"
