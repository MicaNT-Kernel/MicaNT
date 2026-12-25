/**
 * @file unmod_ioring_vm_theme_cxx23.cpp
 * @brief Unmodified Retail C++23 Windows 11 IoRing + Extended VM Placeholders + ShCore + UxTheme Utility.
 *
 * ZERO MicaNT headers. Compiled with stock LLVM-MinGW C++23 linking ONLY retail Windows import libs
 * (-lkernel32 -lmincore -lshcore -luxtheme). Exercises real Windows 11 IoRing NTFS I/O, VirtualAlloc2 +
 * MapViewOfFile3 ring-buffer double-mapping, Offer/Reclaim/DiscardVirtualMemory, ShCore DPI scaling,
 * and UxTheme visual styles on bare-metal MicaNT x86-64.
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A00000C
#endif

#include <windows.h>
#include <ioringapi.h>
#include <shellscalingapi.h>
#include <uxtheme.h>
#include <vssym32.h>
#include <cstdio>
#include <cstdint>
#include <cstring>

int main() {
    // 1. Windows 11 IoRing: Caps + Create + Registered File & Buffer Write/Flush/Read on Live NTFS 3.1
    IORING_CAPABILITIES caps{};
    if (FAILED(QueryIoRingCapabilities(&caps)) || caps.MaxVersion < IORING_VERSION_3) {
        std::printf("[unmod83] FAIL QueryIoRingCapabilities\n");
        return 1;
    }
    HIORING ring = nullptr;
    IORING_CREATE_FLAGS flags{ IORING_CREATE_REQUIRED_FLAGS_NONE, IORING_CREATE_ADVISORY_FLAGS_NONE };
    if (FAILED(CreateIoRing(IORING_VERSION_3, flags, 16, 32, &ring)) || !ring) {
        std::printf("[unmod83] FAIL CreateIoRing\n");
        return 2;
    }
    IORING_INFO info{};
    if (FAILED(GetIoRingInfo(ring, &info)) || info.IoRingVersion != IORING_VERSION_3) {
        CloseIoRing(ring);
        std::printf("[unmod83] FAIL GetIoRingInfo\n");
        return 3;
    }

    HANDLE hFile = CreateFileA(
        "C:\\ioring_retail83.tmp", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        CloseIoRing(ring);
        std::printf("[unmod83] FAIL CreateFileA\n");
        return 4;
    }

    alignas(64) char ioSlab[512]{};
    const char* msg = "MicaNT-Retail-IoRing-v3-OK!";
    const uint32_t msgLen = static_cast<uint32_t>(std::strlen(msg));
    std::memcpy(ioSlab, msg, msgLen);

    HANDLE regFiles[1] = { hFile };
    IORING_BUFFER_INFO regBufs[1] = { { ioSlab, sizeof(ioSlab) } };

    HRESULT hr = BuildIoRingRegisterFileHandles(ring, 1, regFiles, 0x101);
    if (SUCCEEDED(hr)) hr = BuildIoRingRegisterBuffers(ring, 1, regBufs, 0x102);
    if (SUCCEEDED(hr)) hr = BuildIoRingWriteFile(ring, IoRingHandleRefFromIndex(0), IoRingBufferRefFromIndexAndOffset(0, 0), msgLen, 0, FILE_WRITE_FLAGS_NONE, 0x103, IOSQE_FLAGS_NONE);
    if (SUCCEEDED(hr)) hr = BuildIoRingFlushFile(ring, IoRingHandleRefFromIndex(0), FILE_FLUSH_DEFAULT, 0x104, IOSQE_FLAGS_NONE);
    if (SUCCEEDED(hr)) hr = BuildIoRingReadFile(ring, IoRingHandleRefFromIndex(0), IoRingBufferRefFromIndexAndOffset(0, 256), msgLen, 0, 0x105, IOSQE_FLAGS_NONE);

    UINT32 submitted = 0;
    if (FAILED(hr) || FAILED(SubmitIoRing(ring, 5, INFINITE, &submitted)) || submitted != 5) {
        CloseHandle(hFile);
        DeleteFileA("C:\\ioring_retail83.tmp");
        CloseIoRing(ring);
        std::printf("[unmod83] FAIL SubmitIoRing hr=0x%lX sub=%u\n", static_cast<unsigned long>(hr), submitted);
        return 5;
    }

    int cqeOk = 0;
    for (int i = 0; i < 5; ++i) {
        IORING_CQE cqe{};
        if (PopIoRingCompletion(ring, &cqe) == S_OK && SUCCEEDED(cqe.ResultCode)) ++cqeOk;
    }
    bool ioMatch = (cqeOk == 5 && std::memcmp(ioSlab + 256, msg, msgLen) == 0);
    CloseIoRing(ring);
    CloseHandle(hFile);
    DeleteFileA("C:\\ioring_retail83.tmp");
    if (!ioMatch) {
        std::printf("[unmod83] FAIL IoRing data mismatch cqeOk=%d\n", cqeOk);
        return 6;
    }

    // 2. Windows 10/11 VirtualAlloc2 + MapViewOfFile3 Ring-Buffer Double-Mapping + Offer/Reclaim/Discard
    void* ph = VirtualAlloc2(
        nullptr, nullptr, 131072, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0
    );
    if (!ph || !VirtualFree(ph, 65536, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) {
        std::printf("[unmod83] FAIL VirtualAlloc2 placeholder\n");
        return 7;
    }
    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 65536, nullptr);
    void* v1 = hMap ? MapViewOfFile3(hMap, nullptr, ph, 0, 65536, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, nullptr, 0) : nullptr;
    void* v2 = hMap ? MapViewOfFile3(hMap, nullptr, static_cast<uint8_t*>(ph) + 65536, 0, 65536, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, nullptr, 0) : nullptr;
    uint32_t aliasRead = 0;
    if (v1 && v2) {
        *static_cast<volatile uint32_t*>(v1) = 0x83C0FFEEu;
        aliasRead = *static_cast<volatile uint32_t*>(v2);
    }
    if (v1) UnmapViewOfFile(v1);
    if (v2) UnmapViewOfFile(v2);
    if (hMap) CloseHandle(hMap);
    if (aliasRead != 0x83C0FFEEu) {
        std::printf("[unmod83] FAIL MapViewOfFile3 ring alias got=0x%X\n", aliasRead);
        return 8;
    }

    void* pg = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pg) return 9;
    *static_cast<volatile uint32_t*>(pg) = 0xCAFE0083u;
    DWORD offRc = OfferVirtualMemory(pg, 4096, VmOfferPriorityNormal);
    DWORD recRc = ReclaimVirtualMemory(pg, 4096);
    uint32_t afterRec = *static_cast<volatile uint32_t*>(pg);
    DWORD disRc = DiscardVirtualMemory(pg, 4096);
    uint32_t afterDis = *static_cast<volatile uint32_t*>(pg);
    VirtualFree(pg, 0, MEM_RELEASE);
    if (offRc != ERROR_SUCCESS || recRc != ERROR_SUCCESS || afterRec != 0xCAFE0083u || disRc != ERROR_SUCCESS || afterDis != 0u) {
        std::printf("[unmod83] FAIL Offer/Reclaim/Discard\n");
        return 10;
    }

    // 3. Sovereign shcore.dll: Per-Monitor DPI Awareness & Monitor Scaling
    if (FAILED(SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE))) {
        std::printf("[unmod83] FAIL SetProcessDpiAwareness\n");
        return 11;
    }
    PROCESS_DPI_AWARENESS aware = PROCESS_DPI_UNAWARE;
    UINT dpiX = 0, dpiY = 0;
    DEVICE_SCALE_FACTOR monScale = DEVICE_SCALE_FACTOR_INVALID;
    if (FAILED(GetProcessDpiAwareness(GetCurrentProcess(), &aware)) || aware != PROCESS_PER_MONITOR_DPI_AWARE ||
        FAILED(GetDpiForMonitor(nullptr, MDT_EFFECTIVE_DPI, &dpiX, &dpiY)) || dpiX != 96 || dpiY != 96 ||
        FAILED(GetScaleFactorForMonitor(nullptr, &monScale)) || monScale != SCALE_100_PERCENT) {
        std::printf("[unmod83] FAIL ShCore DPI\n");
        return 12;
    }

    // 4. Sovereign uxtheme.dll: Visual Styles
    if (!IsThemeActive() || !IsAppThemed()) return 13;
    HTHEME hTheme = OpenThemeData(nullptr, L"BUTTON");
    COLORREF txtCol = 0;
    SIZE partSz{};
    wchar_t themeFile[128]{};
    HRESULT hrT = hTheme ? GetThemeColor(hTheme, BP_PUSHBUTTON, PBS_NORMAL, TMT_TEXTCOLOR, &txtCol) : E_HANDLE;
    if (SUCCEEDED(hrT)) hrT = GetThemePartSize(hTheme, nullptr, BP_PUSHBUTTON, PBS_NORMAL, nullptr, TS_TRUE, &partSz);
    if (SUCCEEDED(hrT)) hrT = GetCurrentThemeName(themeFile, 128, nullptr, 0, nullptr, 0);
    if (SUCCEEDED(hrT)) hrT = DrawThemeBackground(hTheme, nullptr, BP_PUSHBUTTON, PBS_NORMAL, nullptr, nullptr);
    if (hTheme) CloseThemeData(hTheme);
    if (FAILED(hrT) || txtCol == 0 || partSz.cx < 70) {
        std::printf("[unmod83] FAIL UxTheme hr=0x%lX col=0x%lX cx=%ld\n", static_cast<unsigned long>(hrT), static_cast<unsigned long>(txtCol), static_cast<long>(partSz.cx));
        return 14;
    }

    std::printf("[unmod_ioring_vm_theme_cxx23] ALL_OK ioRing=%u ringAlias=0x%X dpi=%u themeCol=0x%lX\n",
                static_cast<unsigned>(info.IoRingVersion), aliasRead, static_cast<unsigned>(aware), static_cast<unsigned long>(txtCol));
    return 0x83;
}
