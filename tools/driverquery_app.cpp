/**
 * @file driverquery_app.cpp
 * @brief Sovereign Dynamic Ring-3 Kernel Driver & CPU Security Inspector
 *        (C:\Windows\System32\driverquery.exe).
 *
 * ZERO direct `syscall` instructions! Dynamically imports ONLY KERNEL32.dll
 * (QuerySystemModulesMica -> NTDLL.dll -> Ring 0 NtQuerySystemInformation Class 11)
 * using the canonical shared ABI header `include/micant/shared/abi/ddk.hpp`.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    while (n--) *d++ = static_cast<unsigned char>(c);
    return dst;
}

__declspec(dllimport) void*   GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t QuerySystemModulesMica(void* outBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) void    ExitProcess(uint32_t uExitCode) noexcept;

} // extern "C"

namespace {

void* g_hOut = nullptr;
char  g_line[256]{};
size_t g_pos = 0;

size_t strLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

void flushLine() noexcept {
    if (g_pos == 0) return;
    uint32_t w = 0;
    WriteFile(g_hOut, g_line, static_cast<uint32_t>(g_pos), &w, nullptr);
    g_pos = 0;
}

void emit(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        if (g_pos + 1 >= sizeof(g_line)) flushLine();
        g_line[g_pos++] = *s;
        if (*s == '\n') flushLine();
        ++s;
    }
}

void emitPad(const char* s, size_t width) noexcept {
    size_t n = strLen(s);
    emit(s);
    while (n < width) { emit(" "); ++n; }
}

void emitDec(uint64_t val) noexcept {
    char buf[24]{};
    int p = 0;
    if (val == 0) { buf[p++] = '0'; }
    else {
        char rev[24]{};
        int r = 0;
        while (val > 0 && r < 22) { rev[r++] = static_cast<char>('0' + (val % 10)); val /= 10; }
        while (r > 0) buf[p++] = rev[--r];
    }
    buf[p] = '\0';
    emit(buf);
}

void emitDecRight(uint64_t val, size_t width) noexcept {
    char buf[24]{};
    int p = 0;
    if (val == 0) { buf[p++] = '0'; }
    else {
        char rev[24]{};
        int r = 0;
        while (val > 0 && r < 22) { rev[r++] = static_cast<char>('0' + (val % 10)); val /= 10; }
        while (r > 0) buf[p++] = rev[--r];
    }
    buf[p] = '\0';
    size_t n = static_cast<size_t>(p);
    while (n < width) { emit(" "); ++n; }
    emit(buf);
}

void emitHex64(uint64_t v) noexcept {
    static const char* hex = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; ++i) {
        buf[2 + i] = hex[(v >> (60 - i * 4)) & 0xFu];
    }
    buf[18] = '\0';
    emit(buf);
}

uint32_t popcount32(uint32_t m) noexcept {
    uint32_t c = 0;
    while (m) { c += (m & 1u); m >>= 1; }
    return c;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u);

    micant::abi::MicaSystemModuleSnapshot snap{};
    if (!QuerySystemModulesMica(&snap, sizeof(snap))) {
        emit("[driverquery] ERROR: NtQuerySystemInformation(11) failed.\r\n");
        flushLine();
        ExitProcess(1);
    }

    emit("MicaNT Ring-0 Kernel Drivers | Modules=");
    emitDec(snap.moduleCount);
    emit(" | IRPs=");
    emitDec(snap.totalDriverIrps);
    emit(" | SMEP=");
    emitDec(popcount32(snap.smepCoresMask));
    emit(" | SMAP=");
    emitDec(popcount32(snap.smapCoresMask));
    emit(" | MSI=");
    emitDec(snap.nvmeMsiIrqs);
    emit(" | LAPIC=");
    emitDec(snap.lapicBusKhz / 1000u);
    emit("MHz | W^X=");
    emitDec(snap.wxProtectedPages);
    emit("pg\r\n");

    emit("Module Name      High-Half Base VA  Size   IAT Device Path       IRPs Status\r\n");
    emit("================ ================== ====== === ================= ==== ======\r\n");

    for (uint32_t i = 0; i < snap.moduleCount && i < 16; ++i) {
        const auto& m = snap.modules[i];
        emitPad(m.name, 17);
        emitHex64(m.baseVa);
        emit(" ");
        emitDecRight(m.imageSize, 6);
        emit(" ");
        emitDecRight(m.importsBound, 3);
        emit(" ");
        emitPad(m.deviceName, 18);
        emitDecRight(m.irpsHandled, 4);
        emit(m.initStatus == 0 ? " OK\r\n" : " ERR\r\n");
    }

    flushLine();
    ExitProcess(0);
}
