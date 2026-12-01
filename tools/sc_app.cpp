/**
 * @file sc_app.cpp
 * @brief Sovereign Dynamic Ring-3 Service Control & Live Kernel Driver I/O Tool
 *        (C:\Windows\System32\sc.exe).
 *
 * ZERO direct `syscall` instructions! Imports ONLY KERNEL32.dll
 * (LoadDriverMica, DeviceIoControlMica, QuerySystemModulesMica -> NTDLL.dll -> Ring 0).
 *
 * Usage:
 *   sc.exe load <\Windows\System32\drivers\foo.sys>
 *   sc.exe ioctl \Device\MicaDiag
 *   sc.exe ioctl \Device\MicaCrypto <message>
 *   sc.exe query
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

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;
__declspec(dllimport) int32_t     QuerySystemModulesMica(void* outBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;

} // extern "C"

namespace {

void*  g_hOut = nullptr;
char   g_line[256]{};
size_t g_pos = 0;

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

void emitHex64(uint64_t v) noexcept {
    static const char* hex = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; ++i) buf[2 + i] = hex[(v >> (60 - i * 4)) & 0xFu];
    buf[18] = '\0';
    emit(buf);
}

void emitHex32(uint32_t v) noexcept {
    static const char* hex = "0123456789ABCDEF";
    char buf[11];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0';
    emit(buf);
}

char toLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool eqIgnoreCase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (toLowerAscii(*a++) != toLowerAscii(*b++)) return false;
    }
    return *a == '\0' && *b == '\0';
}

size_t strLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

const char* skipSpaces(const char* p) noexcept {
    while (p && (*p == ' ' || *p == '\t')) ++p;
    return p;
}

const char* nextToken(const char* p, char* out, size_t cap) noexcept {
    p = skipSpaces(p);
    size_t i = 0;
    while (p && *p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        if (i + 1 < cap) out[i++] = *p;
        ++p;
    }
    out[i] = '\0';
    return p;
}

void copyStr(char* dst, const char* src, size_t cap) noexcept {
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

uint32_t popcount32(uint32_t m) noexcept {
    uint32_t c = 0;
    while (m) { c += (m & 1u); m >>= 1; }
    return c;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u);

    const char* cmd = GetCommandLineA();
    char tok0[64]{}, subcmd[32]{}, arg1[128]{}, arg2[128]{};
    const char* p = nextToken(cmd, tok0, sizeof(tok0));
    p = nextToken(p, subcmd, sizeof(subcmd));
    p = nextToken(p, arg1, sizeof(arg1));
    p = skipSpaces(p);
    copyStr(arg2, p, sizeof(arg2));
    // Trim trailing CR/LF/spaces on arg2
    size_t a2len = strLen(arg2);
    while (a2len > 0 && (arg2[a2len - 1] == '\r' || arg2[a2len - 1] == '\n' || arg2[a2len - 1] == ' ')) {
        arg2[--a2len] = '\0';
    }

    if (eqIgnoreCase(subcmd, "load") && arg1[0] != '\0') {
        const char* base = arg1;
        for (const char* q = arg1; *q; ++q) {
            if (*q == '\\' || *q == '/') base = q + 1;
        }
        int32_t ok = LoadDriverMica(arg1, base);
        if (ok) {
            emit("[sc] NtLoadDriver(0x7A) OK -> Loaded '");
            emit(base);
            emit("' into Ring-0 High-Half PML4[501]!\r\n");
            flushLine();
            ExitProcess(0);
        }
        emit("[sc] ERROR: NtLoadDriver(0x7A) failed for '");
        emit(arg1);
        emit("'.\r\n");
        flushLine();
        ExitProcess(1);
    }

    if (eqIgnoreCase(subcmd, "unload") && arg1[0] != '\0') {
        int32_t ok = UnloadDriverMica(arg1);
        if (ok) {
            emit("[sc] NtUnloadDriver(0x7C) OK -> Unloaded '");
            emit(arg1);
            emit("' & Reclaimed High-Half PML4[501] PFNs!\r\n");
            flushLine();
            ExitProcess(0);
        }
        emit("[sc] ERROR: NtUnloadDriver(0x7C) failed for '");
        emit(arg1);
        emit("'.\r\n");
        flushLine();
        ExitProcess(1);
    }

    if (eqIgnoreCase(subcmd, "ioctl") && arg1[0] != '\0') {
        if (eqIgnoreCase(arg1, "\\Device\\MicaDiag")) {
            micant::abi::MicaDiagPingReply rep{};
            micant::abi::MicaDeviceIoControlReq req{};
            copyStr(req.deviceName, "\\Device\\MicaDiag", sizeof(req.deviceName));
            req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_PING;
            req.outputLength  = sizeof(rep);
            req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
            if (!DeviceIoControlMica(&req)) {
                emit("[sc] ERROR: NtDeviceIoControlFile(\\Device\\MicaDiag) failed.\r\n");
                flushLine();
                ExitProcess(1);
            }
            emit("[sc] IOCTL \\Device\\MicaDiag OK: Magic=");
            emitHex32(rep.magic);
            emit(" | Phys=");
            emitHex64(rep.driverPhysAddr);
            emit(" | PoolOK=");
            emitDec(rep.poolOk);
            emit(" | Ret=");
            emitDec(req.outBytesReturned);
            emit("B\r\n");
            flushLine();
            ExitProcess(0);
        }

        if (eqIgnoreCase(arg1, "\\Device\\MicaCrypto")) {
            const char* msg = (arg2[0] != '\0') ? arg2 : "MicaNT-M20-SMAP";
            micant::abi::MicaCryptoHashReply rep{};
            micant::abi::MicaDeviceIoControlReq req{};
            copyStr(req.deviceName, "\\Device\\MicaCrypto", sizeof(req.deviceName));
            req.ioControlCode = micant::abi::MICA_IOCTL_CRYPTO_HASH;
            req.inputLength   = static_cast<uint32_t>(strLen(msg));
            req.inputPtr      = reinterpret_cast<uint64_t>(msg);
            req.outputLength  = sizeof(rep);
            req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
            if (!DeviceIoControlMica(&req)) {
                emit("[sc] ERROR: NtDeviceIoControlFile(\\Device\\MicaCrypto) failed.\r\n");
                flushLine();
                ExitProcess(1);
            }
            emit("[sc] IOCTL \\Device\\MicaCrypto OK: CRC32=");
            emitHex32(rep.crc32);
            emit(" | FNV64=");
            emitHex64(rep.fnv64);
            emit(" | Len=");
            emitDec(rep.inputLen);
            emit("B\r\n");
            flushLine();
            ExitProcess(0);
        }

        if (eqIgnoreCase(arg1, "\\Device\\PrismX")) {
            micant::abi::MicaPrismXRenderReply rep{};
            micant::abi::MicaDeviceIoControlReq req{};
            copyStr(req.deviceName, "\\Device\\PrismX", sizeof(req.deviceName));
            req.ioControlCode = micant::abi::MICA_IOCTL_PRISMX_RENDER3D;
            req.outputLength  = sizeof(rep);
            req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
            if (!DeviceIoControlMica(&req)) {
                emit("[sc] ERROR: NtDeviceIoControlFile(\\Device\\PrismX) failed (not loaded).\r\n");
                flushLine();
                ExitProcess(1);
            }
            emit("[sc] IOCTL \\Device\\PrismX OK: ");
            emitDec(rep.width); emit("x"); emitDec(rep.height);
            emit(" | Tris="); emitDec(rep.trianglesRasterized); emit("/"); emitDec(rep.trianglesSubmitted);
            emit(" | Pix="); emitDec(rep.pixelsShaded);
            emit(" | CRC32="); emitHex32(rep.framebufferCrc32);
            emit("\r\n");
            flushLine();
            ExitProcess(0);
        }

        if (eqIgnoreCase(arg1, "\\Device\\Ext4Vol")) {
            char subOp[32]{}, fname[96]{};
            const char* p2 = nextToken(arg2, subOp, sizeof(subOp));
            nextToken(p2, fname, sizeof(fname));

            if (subOp[0] == '\0' || eqIgnoreCase(subOp, "stat")) {
                micant::abi::MicaExt4StatReply rep{};
                micant::abi::MicaDeviceIoControlReq req{};
                copyStr(req.deviceName, "\\Device\\Ext4Vol", sizeof(req.deviceName));
                req.ioControlCode = micant::abi::MICA_IOCTL_EXT4_STAT;
                req.outputLength  = sizeof(rep);
                req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
                if (!DeviceIoControlMica(&req)) {
                    emit("[sc] ERROR: \\Device\\Ext4Vol STAT failed (not mounted).\r\n");
                    flushLine();
                    ExitProcess(1);
                }
                emit("[sc] Ext4Vol '"); emit(rep.volumeName);
                emit("' | Disk="); emitDec(rep.diskId);
                emit(" | Blk="); emitDec(rep.blockSize);
                emit("B | CRC32C="); emit(rep.crc32cValid ? "OK" : "BAD");
                emit(" | Files="); emitDec(rep.dirEntryCount);
                emit("\r\n");
                flushLine();
                ExitProcess(0);
            }

            if (eqIgnoreCase(subOp, "list")) {
                char listBuf[512]{};
                micant::abi::MicaDeviceIoControlReq req{};
                copyStr(req.deviceName, "\\Device\\Ext4Vol", sizeof(req.deviceName));
                req.ioControlCode = micant::abi::MICA_IOCTL_EXT4_LIST;
                req.outputLength  = sizeof(listBuf) - 1;
                req.outputPtr     = reinterpret_cast<uint64_t>(listBuf);
                if (!DeviceIoControlMica(&req)) {
                    emit("[sc] ERROR: \\Device\\Ext4Vol LIST failed.\r\n");
                    flushLine();
                    ExitProcess(1);
                }
                emit("[sc] Ext4Vol / -> "); emit(listBuf); emit("\r\n");
                flushLine();
                ExitProcess(0);
            }

            if (eqIgnoreCase(subOp, "cat") && fname[0] != '\0') {
                micant::abi::MicaExt4ReadReply rep{};
                micant::abi::MicaDeviceIoControlReq req{};
                copyStr(req.deviceName, "\\Device\\Ext4Vol", sizeof(req.deviceName));
                req.ioControlCode = micant::abi::MICA_IOCTL_EXT4_READ;
                req.inputLength   = static_cast<uint32_t>(strLen(fname));
                req.inputPtr      = reinterpret_cast<uint64_t>(fname);
                req.outputLength  = sizeof(rep);
                req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
                if (!DeviceIoControlMica(&req)) {
                    emit("[sc] ERROR: \\Device\\Ext4Vol READ failed for '"); emit(fname); emit("'.\r\n");
                    flushLine();
                    ExitProcess(1);
                }
                emit("[sc] Ext4Vol /"); emit(fname);
                emit(" | Ino="); emitDec(rep.inodeNum);
                emit(" | Size="); emitDec(rep.fileSize);
                emit("B | CRC32="); emitHex32(rep.crc32);
                emit("\r\n");
                if (rep.fileSize <= 384 && rep.bytesReturned > 0) {
                    emit("[ext4] ");
                    // Print first line cleanly
                    for (uint32_t k = 0; k < rep.bytesReturned && k < 96; ++k) {
                        if (rep.data[k] == '\r' || rep.data[k] == '\n') break;
                        char ch[2] = { rep.data[k], '\0' };
                        emit(ch);
                    }
                    emit("\r\n");
                }
                flushLine();
                ExitProcess(0);
            }
        }
    }

    micant::abi::MicaSystemModuleSnapshot snap{};
    if (QuerySystemModulesMica(&snap, sizeof(snap))) {
        emit("[sc] Online=");
        emitDec(snap.moduleCount);
        emit(" | IRPs=");
        emitDec(snap.totalDriverIrps);
        emit(" | SMEP=");
        emitDec(popcount32(snap.smepCoresMask));
        emit(" | SMAP=");
        emitDec(popcount32(snap.smapCoresMask));
        emit(" | NVMeMSI=");
        emitDec(snap.nvmeMsiIrqs);
        emit("(0x");
        static const char* hx = "0123456789ABCDEF";
        char vbuf[3] = { hx[(snap.nvmeMsiVector >> 4) & 0xFu], hx[snap.nvmeMsiVector & 0xFu], '\0' };
        emit(vbuf);
        emit(") | NicMSI=");
        emitDec(snap.nicMsiIrqs);
        emit("(0x");
        char nvbuf[3] = { hx[(snap.nicMsiVector >> 4) & 0xFu], hx[snap.nicMsiVector & 0xFu], '\0' };
        emit(nvbuf);
        emit(") | Unload=");
        emitDec(snap.unloadedDrivers);
        emit(" | PFN=");
        emitDec(snap.reclaimedDriverPages);
        emit(" | TLB=");
        emitDec(snap.tlbShootdowns);
        emit("\r\n");
        flushLine();
        ExitProcess(0);
    }

    emit("Usage: sc.exe <load <path> | unload <name.sys> | ioctl <\\Device\\...> [msg] | query>\r\n");
    flushLine();
    ExitProcess(1);
}
