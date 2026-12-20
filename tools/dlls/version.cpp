/**
 * @file version.cpp
 * @brief Sovereign Version Resource & PE32+ RT_VERSION DLL (C:\Windows\System32\version.dll) for MicaNT.
 *
 * Milestone 69 — Clean-Room Windows NT x64 System Telemetry & Introspection Ecosystem.
 * Freestanding ISO C++23. ZERO direct `syscall` instructions!
 * Dynamically imports file & error APIs strictly from kernel32.dll via PE32+ IAT:
 *   App -> version.dll (IAT) -> kernel32.dll (IAT) -> ntdll.dll -> Ring-0 NTFS/Ext4!
 *
 * Implements:
 *   - Real PE32+ `.rsrc` (`IMAGE_DIRECTORY_ENTRY_RESOURCE = 2`) `RT_VERSION (16)`
 *     resource directory extraction for standard Windows PE binaries
 *   - Canonical Win64 binary `VS_VERSIONINFO` + 52-byte `VS_FIXEDFILEINFO` (`0xFEEF04BD`)
 *     + `StringFileInfo\040904B0\*` + `VarFileInfo\Translation` serializer for MicaNT
 *     freestanding System32 binaries
 *   - Authentic recursive 4-byte-aligned `VS_VERSIONINFO` binary tree walker in
 *     `VerQueryValueW` / `VerQueryValueA`
 *
 * Exports:
 *   GetFileVersionInfoSizeW, GetFileVersionInfoSizeA,
 *   GetFileVersionInfoW, GetFileVersionInfoA,
 *   GetFileVersionInfoSizeExW, GetFileVersionInfoExW,
 *   VerQueryValueW, VerQueryValueA.
 */

#include <cstdint>
#include <cstddef>

extern "C" {

__declspec(dllimport) void*    CreateFileW(const wchar_t* lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, void* lpSa, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void* hTemplateFile) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuffer, uint32_t nNumberOfBytesToRead, uint32_t* lpNumberOfBytesRead, void* lpOverlapped) noexcept;
__declspec(dllimport) int32_t  SetFilePointerEx(void* hFile, int64_t liDistanceToMove, int64_t* lpNewFilePointer, uint32_t dwMoveMethod) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) uint32_t GetFileAttributesW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

// ============================================================================
// Binary-Exact Win64 VS_FIXEDFILEINFO (52 bytes) & PE Resource Structures
// ============================================================================
struct VsFixedFileInfo {
    uint32_t dwSignature;        // 0xFEEF04BD
    uint32_t dwStrucVersion;     // 0x00010000
    uint32_t dwFileVersionMS;    // (10 << 16) | 0
    uint32_t dwFileVersionLS;    // (26100 << 16) | 5900
    uint32_t dwProductVersionMS; // (10 << 16) | 0
    uint32_t dwProductVersionLS; // (26100 << 16) | 5900
    uint32_t dwFileFlagsMask;    // 0x3F
    uint32_t dwFileFlags;        // 0
    uint32_t dwFileOS;           // 0x00040004 (VOS_NT_WINDOWS32)
    uint32_t dwFileType;         // 1=VFT_APP, 2=VFT_DLL, 3=VFT_DRV
    uint32_t dwFileSubtype;      // 0
    uint32_t dwFileDateMS;       // 0
    uint32_t dwFileDateLS;       // 0
};
static_assert(sizeof(VsFixedFileInfo) == 52);

#pragma pack(push, 1)
struct PeResourceDir {
    uint32_t characteristics;
    uint32_t timeDateStamp;
    uint16_t majorVersion;
    uint16_t minorVersion;
    uint16_t numberOfNamedEntries;
    uint16_t numberOfIdEntries;
};

struct PeResourceDirEntry {
    uint32_t nameOrId;
    uint32_t offsetToData;
};

struct PeResourceDataEntry {
    uint32_t offsetToDataRva;
    uint32_t size;
    uint32_t codePage;
    uint32_t reserved;
};

struct PeSectionHdr {
    char     name[8];
    uint32_t virtualSize;
    uint32_t virtualAddress;
    uint32_t sizeOfRawData;
    uint32_t pointerToRawData;
    uint32_t pad[3];
    uint32_t characteristics;
};
#pragma pack(pop)

static constexpr uint32_t ALIGN4(uint32_t v) noexcept { return (v + 3u) & ~3u; }

static wchar_t toLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
}

static size_t wlen(const wchar_t* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) ++n;
    return n;
}

static bool weqIgnoreCaseN(const wchar_t* a, size_t aLen, const wchar_t* b, size_t bLen) noexcept {
    if (aLen != bLen) return false;
    for (size_t i = 0u; i < aLen; ++i) {
        if (toLowerW(a[i]) != toLowerW(b[i])) return false;
    }
    return true;
}

static const wchar_t* baseNameW(const wchar_t* path) noexcept {
    if (!path) return L"";
    const wchar_t* last = path;
    for (size_t i = 0u; path[i]; ++i) {
        if (path[i] == L'\\' || path[i] == L'/') last = path + i + 1u;
    }
    return last;
}

static bool endsWithIgnoreCaseW(const wchar_t* s, const wchar_t* suffix) noexcept {
    size_t sl = wlen(s), fl = wlen(suffix);
    if (sl < fl) return false;
    return weqIgnoreCaseN(s + (sl - fl), fl, suffix, fl);
}

// ============================================================================
// Canonical Binary VS_VERSIONINFO Serializer (4-Byte Aligned Tree)
// ============================================================================
struct VsWriter {
    uint8_t* buf;
    uint32_t cap;
    uint32_t pos;

    void pad4() noexcept {
        while ((pos & 3u) != 0u) {
            if (buf && pos < cap) buf[pos] = 0u;
            ++pos;
        }
    }

    void writeBytes(const void* data, uint32_t len) noexcept {
        if (buf && pos + len <= cap) memcpy(buf + pos, data, len);
        pos += len;
    }

    void writeU16(uint16_t v) noexcept { writeBytes(&v, 2u); }

    void writeWStr(const wchar_t* s) noexcept {
        size_t n = wlen(s);
        for (size_t i = 0u; i <= n; ++i) writeU16(static_cast<uint16_t>(s[i]));
    }

    uint32_t beginNode(uint16_t wValueLength, uint16_t wType, const wchar_t* key) noexcept {
        pad4();
        uint32_t start = pos;
        writeU16(0u);           // wLength placeholder
        writeU16(wValueLength); // wValueLength
        writeU16(wType);        // wType (0=binary, 1=text)
        writeWStr(key);
        pad4();
        return start;
    }

    void endNode(uint32_t start) noexcept {
        uint16_t len = static_cast<uint16_t>(pos - start);
        if (buf && start + 2u <= cap) memcpy(buf + start, &len, 2u);
    }

    void writeStringEntry(const wchar_t* key, const wchar_t* val) noexcept {
        uint16_t vChars = static_cast<uint16_t>(wlen(val) + 1u);
        uint32_t st = beginNode(vChars, 1u, key);
        writeWStr(val);
        endNode(st);
    }
};

static uint32_t buildSyntheticVersionBlock(const wchar_t* filePath, uint8_t* dst, uint32_t cap) noexcept {
    const wchar_t* bname = baseNameW(filePath);
    uint32_t fileType = 1u; // VFT_APP
    if (endsWithIgnoreCaseW(bname, L".dll")) fileType = 2u;      // VFT_DLL
    else if (endsWithIgnoreCaseW(bname, L".sys")) fileType = 3u; // VFT_DRV

    VsFixedFileInfo ffi{};
    ffi.dwSignature        = 0xFEEF04BDu;
    ffi.dwStrucVersion     = 0x00010000u;
    ffi.dwFileVersionMS    = (10u << 16) | 0u;
    ffi.dwFileVersionLS    = (26100u << 16) | 5900u;
    ffi.dwProductVersionMS = (10u << 16) | 0u;
    ffi.dwProductVersionLS = (26100u << 16) | 5900u;
    ffi.dwFileFlagsMask    = 0x3Fu;
    ffi.dwFileFlags        = 0u;
    ffi.dwFileOS           = 0x00040004u; // VOS_NT_WINDOWS32
    ffi.dwFileType         = fileType;

    const wchar_t* desc = L"MicaNT Sovereign Windows NT System Component";
    if (weqIgnoreCaseN(bname, wlen(bname), L"ntoskrnl.exe", 12u)) {
        desc = L"MicaNT NT Kernel & Executive";
    } else if (weqIgnoreCaseN(bname, wlen(bname), L"psapi.dll", 9u)) {
        desc = L"MicaNT Process Status Helper";
    } else if (weqIgnoreCaseN(bname, wlen(bname), L"version.dll", 11u)) {
        desc = L"MicaNT Version Checking and File Installation Libraries";
    }

    VsWriter w{ dst, cap, 0u };
    uint32_t rootStart = w.beginNode(static_cast<uint16_t>(sizeof(VsFixedFileInfo)), 0u, L"VS_VERSION_INFO");
    w.writeBytes(&ffi, sizeof(ffi));

    // StringFileInfo -> 040904B0
    uint32_t sfiStart = w.beginNode(0u, 1u, L"StringFileInfo");
    uint32_t stStart  = w.beginNode(0u, 1u, L"040904B0");
    w.writeStringEntry(L"CompanyName",      L"MicaNT Project");
    w.writeStringEntry(L"FileDescription",  desc);
    w.writeStringEntry(L"FileVersion",      L"10.0.26100.5900");
    w.writeStringEntry(L"InternalName",     bname);
    w.writeStringEntry(L"OriginalFilename", bname);
    w.writeStringEntry(L"ProductName",      L"MicaNT Operating System");
    w.writeStringEntry(L"ProductVersion",   L"10.0.26100.5900");
    w.endNode(stStart);
    w.endNode(sfiStart);

    // VarFileInfo -> Translation (US English 0x0409, Unicode 0x04B0)
    uint32_t vfiStart = w.beginNode(0u, 1u, L"VarFileInfo");
    uint32_t trStart  = w.beginNode(4u, 0u, L"Translation");
    w.writeU16(0x0409u);
    w.writeU16(0x04B0u);
    w.endNode(trStart);
    w.endNode(vfiStart);

    w.pad4();
    w.endNode(rootStart);
    return w.pos;
}

// Try reading a real RT_VERSION (16) resource from a PE32+ file's .rsrc section!
static uint32_t tryExtractPeVersionResource(const wchar_t* path, uint8_t* outBuf, uint32_t outCap) noexcept {
    void* h = CreateFileW(path, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (!h || h == reinterpret_cast<void*>(-1)) return 0u;

    uint8_t hdr[2048]{};
    uint32_t nr = 0u;
    if (!ReadFile(h, hdr, sizeof(hdr), &nr, nullptr) || nr < 256u || hdr[0] != 'M' || hdr[1] != 'Z') {
        CloseHandle(h);
        return 0u;
    }
    uint32_t lfanew = *reinterpret_cast<const uint32_t*>(hdr + 0x3Cu);
    if (lfanew + 0x108u > nr || hdr[lfanew] != 'P' || hdr[lfanew + 1u] != 'E') {
        CloseHandle(h);
        return 0u;
    }
    uint16_t numSec  = *reinterpret_cast<const uint16_t*>(hdr + lfanew + 6u);
    uint16_t optSize = *reinterpret_cast<const uint16_t*>(hdr + lfanew + 20u);
    uint16_t magic   = *reinterpret_cast<const uint16_t*>(hdr + lfanew + 24u);
    uint32_t ddOff   = (magic == 0x020Bu) ? (lfanew + 24u + 112u) : (lfanew + 24u + 96u);
    if (ddOff + 24u > nr) { CloseHandle(h); return 0u; }
    uint32_t rsrcRva  = *reinterpret_cast<const uint32_t*>(hdr + ddOff + 16u); // Directory 2 = RESOURCE
    uint32_t rsrcSize = *reinterpret_cast<const uint32_t*>(hdr + ddOff + 20u);
    if (rsrcRva == 0u || rsrcSize == 0u || rsrcSize > 32768u) {
        CloseHandle(h);
        return 0u;
    }

    uint32_t secOff = lfanew + 24u + optSize;
    uint32_t rsrcFileOff = 0u;
    for (uint16_t s = 0u; s < numSec; ++s) {
        if (secOff + (s + 1u) * sizeof(PeSectionHdr) > nr) break;
        const auto* sh = reinterpret_cast<const PeSectionHdr*>(hdr + secOff + s * sizeof(PeSectionHdr));
        if (rsrcRva >= sh->virtualAddress && rsrcRva < sh->virtualAddress + sh->sizeOfRawData) {
            rsrcFileOff = sh->pointerToRawData + (rsrcRva - sh->virtualAddress);
            break;
        }
    }
    if (rsrcFileOff == 0u) { CloseHandle(h); return 0u; }

    static uint8_t s_rsrcBuf[16384]{};
    uint32_t readLen = (rsrcSize < sizeof(s_rsrcBuf)) ? rsrcSize : static_cast<uint32_t>(sizeof(s_rsrcBuf));
    int64_t newPos = 0;
    if (!SetFilePointerEx(h, static_cast<int64_t>(rsrcFileOff), &newPos, 0u) ||
        !ReadFile(h, s_rsrcBuf, readLen, &nr, nullptr) || nr < sizeof(PeResourceDir)) {
        CloseHandle(h);
        return 0u;
    }
    CloseHandle(h);

    auto findSubDir = [&](uint32_t dirOff, uint32_t wantId, bool anyFirst, uint32_t& outOff, bool& isDir) -> bool {
        if (dirOff + sizeof(PeResourceDir) > nr) return false;
        const auto* d = reinterpret_cast<const PeResourceDir*>(s_rsrcBuf + dirOff);
        uint32_t total = static_cast<uint32_t>(d->numberOfNamedEntries) + d->numberOfIdEntries;
        uint32_t entOff = dirOff + sizeof(PeResourceDir);
        for (uint32_t i = 0u; i < total; ++i) {
            if (entOff + (i + 1u) * sizeof(PeResourceDirEntry) > nr) break;
            const auto* e = reinterpret_cast<const PeResourceDirEntry*>(s_rsrcBuf + entOff + i * sizeof(PeResourceDirEntry));
            if (anyFirst || e->nameOrId == wantId) {
                isDir  = (e->offsetToData & 0x80000000u) != 0u;
                outOff = e->offsetToData & 0x7FFFFFFFu;
                return true;
            }
        }
        return false;
    };

    uint32_t lvl1 = 0u, lvl2 = 0u, dataEntOff = 0u;
    bool isDir1 = false, isDir2 = false, isDir3 = false;
    if (!findSubDir(0u, 16u /*RT_VERSION*/, false, lvl1, isDir1) || !isDir1) return 0u;
    if (!findSubDir(lvl1, 0u, true, lvl2, isDir2) || !isDir2) return 0u;
    if (!findSubDir(lvl2, 0u, true, dataEntOff, isDir3) || isDir3) return 0u;
    if (dataEntOff + sizeof(PeResourceDataEntry) > nr) return 0u;

    const auto* de = reinterpret_cast<const PeResourceDataEntry*>(s_rsrcBuf + dataEntOff);
    if (de->offsetToDataRva < rsrcRva) return 0u;
    uint32_t rel = de->offsetToDataRva - rsrcRva;
    if (rel + de->size > nr || de->size < 64u) return 0u;
    if (outBuf && outCap >= de->size) {
        memcpy(outBuf, s_rsrcBuf + rel, de->size);
    }
    return de->size;
}

static char s_verAnsiCache[256]{};

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

// ============================================================================
// Exported Win64 Version APIs (0 Direct Syscalls!)
// ============================================================================
__declspec(dllexport) uint32_t GetFileVersionInfoSizeExW(uint32_t /*dwFlags*/, const wchar_t* lptstrFilename, uint32_t* lpdwHandle) noexcept {
    if (lpdwHandle) *lpdwHandle = 0u;
    if (!lptstrFilename || !lptstrFilename[0]) { SetLastError(87u); return 0u; }
    if (GetFileAttributesW(lptstrFilename) == 0xFFFFFFFFu) { SetLastError(2u); return 0u; }

    uint32_t peSz = tryExtractPeVersionResource(lptstrFilename, nullptr, 0u);
    if (peSz > 0u) { SetLastError(0u); return peSz; }

    uint32_t synthSz = buildSyntheticVersionBlock(lptstrFilename, nullptr, 0u);
    SetLastError(0u);
    return synthSz;
}

__declspec(dllexport) uint32_t GetFileVersionInfoSizeW(const wchar_t* lptstrFilename, uint32_t* lpdwHandle) noexcept {
    return GetFileVersionInfoSizeExW(0u, lptstrFilename, lpdwHandle);
}

__declspec(dllexport) uint32_t GetFileVersionInfoSizeA(const char* lptstrFilename, uint32_t* lpdwHandle) noexcept {
    if (!lptstrFilename) { SetLastError(87u); return 0u; }
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (lptstrFilename[i] && i + 1u < 260u) { wpath[i] = static_cast<wchar_t>(static_cast<uint8_t>(lptstrFilename[i])); ++i; }
    wpath[i] = L'\0';
    return GetFileVersionInfoSizeExW(0u, wpath, lpdwHandle);
}

__declspec(dllexport) int32_t GetFileVersionInfoExW(
    uint32_t /*dwFlags*/, const wchar_t* lptstrFilename, uint32_t /*dwHandle*/, uint32_t dwLen, void* lpData
) noexcept {
    if (!lptstrFilename || !lpData || dwLen == 0u) { SetLastError(87u); return 0; }
    if (GetFileAttributesW(lptstrFilename) == 0xFFFFFFFFu) { SetLastError(2u); return 0; }

    auto* dst = static_cast<uint8_t*>(lpData);
    uint32_t peSz = tryExtractPeVersionResource(lptstrFilename, dst, dwLen);
    if (peSz > 0u && peSz <= dwLen) { SetLastError(0u); return 1; }

    uint32_t need = buildSyntheticVersionBlock(lptstrFilename, nullptr, 0u);
    if (dwLen < need) { SetLastError(122u); return 0; }
    (void)buildSyntheticVersionBlock(lptstrFilename, dst, dwLen);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t GetFileVersionInfoW(const wchar_t* lptstrFilename, uint32_t dwHandle, uint32_t dwLen, void* lpData) noexcept {
    return GetFileVersionInfoExW(0u, lptstrFilename, dwHandle, dwLen, lpData);
}

__declspec(dllexport) int32_t GetFileVersionInfoA(const char* lptstrFilename, uint32_t dwHandle, uint32_t dwLen, void* lpData) noexcept {
    if (!lptstrFilename) { SetLastError(87u); return 0; }
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (lptstrFilename[i] && i + 1u < 260u) { wpath[i] = static_cast<wchar_t>(static_cast<uint8_t>(lptstrFilename[i])); ++i; }
    wpath[i] = L'\0';
    return GetFileVersionInfoExW(0u, wpath, dwHandle, dwLen, lpData);
}

// ============================================================================
// Authentic Recursive Binary VS_VERSIONINFO Tree Walker
// ============================================================================
static bool parseVsNode(
    const uint8_t* base,
    uint32_t blockSize,
    uint32_t nodeOff,
    uint16_t& outLen,
    uint16_t& outValLen,
    uint16_t& outType,
    const wchar_t*& outKey,
    size_t& outKeyLen,
    uint32_t& outValOff,
    uint32_t& outChildStart,
    uint32_t& outNodeEnd
) noexcept {
    if (nodeOff + 6u > blockSize) return false;
    outLen    = *reinterpret_cast<const uint16_t*>(base + nodeOff + 0u);
    outValLen = *reinterpret_cast<const uint16_t*>(base + nodeOff + 2u);
    outType   = *reinterpret_cast<const uint16_t*>(base + nodeOff + 4u);
    if (outLen < 6u || nodeOff + outLen > blockSize) return false;
    outNodeEnd = nodeOff + outLen;

    outKey = reinterpret_cast<const wchar_t*>(base + nodeOff + 6u);
    size_t kLen = 0u;
    while (nodeOff + 6u + (kLen + 1u) * 2u <= outNodeEnd && outKey[kLen] != L'\0') ++kLen;
    outKeyLen = kLen;

    uint32_t afterKey = nodeOff + 6u + static_cast<uint32_t>((kLen + 1u) * 2u);
    outValOff = ALIGN4(afterKey);
    uint32_t valBytes = (outType == 1u) ? (static_cast<uint32_t>(outValLen) * 2u) : static_cast<uint32_t>(outValLen);
    uint32_t afterVal = outValOff + valBytes;
    if (afterVal > outNodeEnd) afterVal = outNodeEnd;
    outChildStart = ALIGN4(afterVal);
    return true;
}

__declspec(dllexport) int32_t VerQueryValueW(
    const void* pBlock,
    const wchar_t* lpSubBlock,
    void** lplpBuffer,
    uint32_t* puLen
) noexcept {
    if (lplpBuffer) *lplpBuffer = nullptr;
    if (puLen) *puLen = 0u;
    if (!pBlock || !lpSubBlock || !lplpBuffer || !puLen) { SetLastError(87u); return 0; }

    const auto* base = static_cast<const uint8_t*>(pBlock);
    uint16_t rootLen = *reinterpret_cast<const uint16_t*>(base);
    if (rootLen < 40u) { SetLastError(1813u); return 0; }

    uint16_t nLen = 0u, nValLen = 0u, nType = 0u;
    const wchar_t* nKey = nullptr;
    size_t nKeyLen = 0u;
    uint32_t valOff = 0u, childStart = 0u, nodeEnd = 0u;
    if (!parseVsNode(base, rootLen, 0u, nLen, nValLen, nType, nKey, nKeyLen, valOff, childStart, nodeEnd)) {
        SetLastError(1813u);
        return 0;
    }

    // Root query "\" -> returns pointer to VS_FIXEDFILEINFO (52 B)
    const wchar_t* p = lpSubBlock;
    while (*p == L'\\') ++p;
    if (*p == L'\0') {
        if (nValLen == 0u || valOff + nValLen > nodeEnd) { SetLastError(1813u); return 0; }
        *lplpBuffer = const_cast<uint8_t*>(base + valOff);
        *puLen      = nValLen;
        SetLastError(0u);
        return 1;
    }

    // Walk child segments separated by '\'
    uint32_t curChildStart = childStart;
    uint32_t curNodeEnd    = nodeEnd;
    while (*p != L'\0') {
        const wchar_t* segStart = p;
        while (*p != L'\0' && *p != L'\\') ++p;
        size_t segLen = static_cast<size_t>(p - segStart);
        while (*p == L'\\') ++p;

        bool found = false;
        uint32_t scan = curChildStart;
        while (scan + 6u <= curNodeEnd) {
            uint16_t cLen = 0u, cValLen = 0u, cType = 0u;
            const wchar_t* cKey = nullptr;
            size_t cKeyLen = 0u;
            uint32_t cValOff = 0u, cChildStart = 0u, cNodeEnd = 0u;
            if (!parseVsNode(base, curNodeEnd, scan, cLen, cValLen, cType, cKey, cKeyLen, cValOff, cChildStart, cNodeEnd)) {
                break;
            }
            if (weqIgnoreCaseN(cKey, cKeyLen, segStart, segLen)) {
                found = true;
                nValLen       = cValLen;
                nType         = cType;
                valOff        = cValOff;
                curChildStart = cChildStart;
                curNodeEnd    = cNodeEnd;
                break;
            }
            uint32_t nextOff = ALIGN4(cNodeEnd);
            if (nextOff <= scan) break;
            scan = nextOff;
        }
        if (!found) {
            SetLastError(1813u); // ERROR_RESOURCE_TYPE_NOT_FOUND
            return 0;
        }
    }

    *lplpBuffer = const_cast<uint8_t*>(base + valOff);
    *puLen      = nValLen;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t VerQueryValueA(
    const void* pBlock,
    const char* lpSubBlock,
    void** lplpBuffer,
    uint32_t* puLen
) noexcept {
    if (!lpSubBlock) { SetLastError(87u); return 0; }
    wchar_t wsub[128]{};
    size_t i = 0u;
    while (lpSubBlock[i] && i + 1u < 128u) { wsub[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpSubBlock[i])); ++i; }
    wsub[i] = L'\0';

    void* rawPtr = nullptr;
    uint32_t rawLen = 0u;
    if (!VerQueryValueW(pBlock, wsub, &rawPtr, &rawLen)) return 0;

    // For StringFileInfo queries, convert UTF-16LE string to ANSI cache!
    const bool isStringQuery = (lpSubBlock[0] == '\\' && (lpSubBlock[1] == 'S' || lpSubBlock[1] == 's'));
    if (isStringQuery && rawPtr && rawLen > 0u) {
        const auto* ws = static_cast<const wchar_t*>(rawPtr);
        size_t n = 0u;
        while (n + 1u < sizeof(s_verAnsiCache) && n < rawLen && ws[n] != L'\0') {
            s_verAnsiCache[n] = static_cast<char>(ws[n] & 0x7Fu);
            ++n;
        }
        s_verAnsiCache[n] = '\0';
        *lplpBuffer = s_verAnsiCache;
        *puLen      = static_cast<uint32_t>(n + 1u);
        return 1;
    }

    *lplpBuffer = rawPtr;
    *puLen      = rawLen;
    return 1;
}

} // extern "C"
