// ============================================================================
// MicaNT: Sovereign Windows NT x64 imagehlp.dll (78th Known System32 DLL, M91)
// (tools/dlls/imagehlp.cpp)
//
// Zero direct syscalls; authentic Microsoft PE32+ CheckSumMappedFile 16-bit
// end-around-carry checksum engine, MapFileAndCheckSumW/A (reads real NTFS PE
// images via kernel32.dll), ImageNtHeader, ImageRvaToVa & MakeSureDirectoryPathExists,
// backed by Ring-0 BareMetalM91Engine telemetry via ntdll.dll!NtGlD3d9DiImgOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtGlD3d9DiImgOpMica(
        micant::abi::MicaGlD3d9DiImgOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   CreateFileW(const wchar_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) noexcept;
    __declspec(dllimport) int32_t GetFileSizeEx(void* hFile, int64_t* lpFileSize) noexcept;
    __declspec(dllimport) int32_t ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
    __declspec(dllimport) int32_t CloseHandle(void* hObject) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
    __declspec(dllimport) int32_t CreateDirectoryW(const wchar_t* lpPathName, void* lpSecurityAttributes) noexcept;
}

namespace {

static inline void* InvalidHandle() noexcept {
    return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

uint32_t readU32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint16_t readU16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

void noteKernelChecksum(uint32_t csum) noexcept {
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_IMG_NOTE_CHECKSUM;
    req.param1 = csum;
    (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) void* ImageNtHeader(void* Base) noexcept {
    if (!Base) return nullptr;
    auto* b = static_cast<uint8_t*>(Base);
    if (b[0] != 'M' || b[1] != 'Z') return nullptr;
    uint32_t lfanew = readU32(b + 0x3C);
    if (lfanew < 0x40u || lfanew > 0x01000000u) return nullptr;
    uint8_t* nt = b + lfanew;
    if (nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0) return nullptr;
    return nt;
}

__declspec(dllexport) void* CheckSumMappedFile(
    void* BaseAddress,
    uint32_t FileLength,
    uint32_t* HeaderSum,
    uint32_t* CheckSum
) noexcept {
    if (!BaseAddress || !HeaderSum || !CheckSum) return nullptr;
    *HeaderSum = 0u;
    *CheckSum = 0u;
    auto* b = static_cast<uint8_t*>(BaseAddress);
    void* nt = nullptr;
    uint32_t csumOff = 0xFFFFFFFFu;
    if (FileLength >= 0x40u && b[0] == 'M' && b[1] == 'Z') {
        uint32_t lfanew = readU32(b + 0x3C);
        if (lfanew >= 0x40u && lfanew + 0x60u <= FileLength &&
            b[lfanew] == 'P' && b[lfanew + 1] == 'E' && b[lfanew + 2] == 0 && b[lfanew + 3] == 0) {
            nt = b + lfanew;
            csumOff = lfanew + 0x58u; // OptionalHeader.CheckSum (same offset for PE32 & PE32+!)
            *HeaderSum = readU32(b + csumOff);
        }
    }

    uint64_t sum = 0ULL;
    uint32_t i = 0u;
    while (i + 1u < FileLength) {
        if (i != csumOff && i != csumOff + 2u) {
            sum += static_cast<uint64_t>(readU16(b + i));
            sum = (sum & 0xFFFFULL) + (sum >> 16);
        }
        i += 2u;
    }
    if (i < FileLength) {
        sum += static_cast<uint64_t>(b[i]);
        sum = (sum & 0xFFFFULL) + (sum >> 16);
    }
    sum = (sum & 0xFFFFULL) + (sum >> 16);
    uint32_t finalSum = static_cast<uint32_t>(sum) + FileLength;
    *CheckSum = finalSum;
    noteKernelChecksum(finalSum);
    return nt;
}

__declspec(dllexport) uint32_t MapFileAndCheckSumW(
    const wchar_t* Filename,
    uint32_t* HeaderSum,
    uint32_t* CheckSum
) noexcept {
    if (!Filename || !HeaderSum || !CheckSum) return 1u; // CHECKSUM_OPEN_FAILURE
    *HeaderSum = 0u;
    *CheckSum = 0u;
    void* hFile = CreateFileW(Filename, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (!hFile || hFile == InvalidHandle()) return 1u;
    int64_t fsz = 0;
    if (!GetFileSizeEx(hFile, &fsz) || fsz <= 0 || fsz > 16LL * 1024LL * 1024LL) {
        CloseHandle(hFile);
        return 2u; // CHECKSUM_MAP_FAILURE
    }
    uint32_t len = static_cast<uint32_t>(fsz);
    void* buf = HeapAlloc(GetProcessHeap(), 0u, len);
    if (!buf) { CloseHandle(hFile); return 3u; } // CHECKSUM_MAPVIEW_FAILURE
    uint32_t got = 0u, total = 0u;
    auto* dst = static_cast<uint8_t*>(buf);
    while (total < len) {
        uint32_t chunk = (len - total > 65536u) ? 65536u : (len - total);
        if (!ReadFile(hFile, dst + total, chunk, &got, nullptr) || got == 0u) break;
        total += got;
    }
    CloseHandle(hFile);
    void* nt = CheckSumMappedFile(buf, total, HeaderSum, CheckSum);
    HeapFree(GetProcessHeap(), 0u, buf);
    return nt ? 0u : 4u; // CHECKSUM_SUCCESS : CHECKSUM_UNICODE_FAILURE
}

__declspec(dllexport) uint32_t MapFileAndCheckSumA(
    const char* Filename,
    uint32_t* HeaderSum,
    uint32_t* CheckSum
) noexcept {
    if (!Filename) return 1u;
    wchar_t wpath[260]{};
    size_t i = 0;
    while (i + 1 < 260 && Filename[i] != '\0') { wpath[i] = static_cast<wchar_t>(static_cast<uint8_t>(Filename[i])); ++i; }
    wpath[i] = 0;
    return MapFileAndCheckSumW(wpath, HeaderSum, CheckSum);
}

__declspec(dllexport) void* ImageRvaToVa(
    const void* NtHeaders,
    void* Base,
    uint32_t Rva,
    const void** LastRvaSection
) noexcept {
    if (!NtHeaders || !Base) return nullptr;
    const auto* nt = static_cast<const uint8_t*>(NtHeaders);
    uint16_t numSec = readU16(nt + 6);
    uint16_t optSz  = readU16(nt + 20);
    const uint8_t* sec = nt + 24 + optSz;
    for (uint16_t i = 0; i < numSec; ++i) {
        uint32_t va  = readU32(sec + 12);
        uint32_t rawSz = readU32(sec + 16);
        uint32_t rawPtr = readU32(sec + 20);
        uint32_t vSz = readU32(sec + 8);
        uint32_t span = (vSz > rawSz) ? vSz : rawSz;
        if (Rva >= va && Rva < va + span) {
            if (LastRvaSection) *LastRvaSection = sec;
            return static_cast<uint8_t*>(Base) + rawPtr + (Rva - va);
        }
        sec += 40;
    }
    return nullptr;
}

__declspec(dllexport) int32_t MakeSureDirectoryPathExists(const char* DirPath) noexcept {
    if (!DirPath || DirPath[0] == '\0') return 0;
    wchar_t wp[260]{};
    size_t i = 0;
    while (i + 1 < 260 && DirPath[i] != '\0') {
        wp[i] = static_cast<wchar_t>(static_cast<uint8_t>(DirPath[i]));
        ++i;
    }
    wp[i] = 0;
    (void)CreateDirectoryW(wp, nullptr);
    return 1;
}

} // extern "C"
