/**
 * @file diskpart_app.cpp
 * @brief Sovereign 0-Syscall Dynamic Ring-3 Disk & Volume Utility (diskpart.exe)
 *        for MicaNT System32 (Milestone 59).
 *
 * Dynamically imports KERNEL32.dll -> NTDLL.dll via authentic PE32+ IAT
 * (0 direct syscall instructions). Queries live StorPort physical disks,
 * PartMgr GPT/MBR partitions, and MountMgr mounted volumes directly from Ring 0.
 *
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/storage_stack.hpp"

extern "C" {
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOverlapped) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint32_t GetLogicalDrives() noexcept;
__declspec(dllimport) int32_t  StorageStackOpMica(micant::abi::MicaStorageOpReq* req) noexcept;

void WinMainEntry() noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
}

namespace {

void* g_hOut = nullptr;
char  g_lineBuf[512]{};
uint32_t g_lineLen = 0u;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t wr = 0u;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &wr, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!s || !g_hOut) return;
    for (uint32_t i = 0u; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[24]{};
    int pos = 0;
    if (v == 0ULL) {
        buf[pos++] = '0';
    } else {
        char rev[24]{};
        int r = 0;
        while (v > 0ULL) { rev[r++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (r > 0) buf[pos++] = rev[--r];
    }
    buf[pos] = '\0';
    printStr(buf);
}

void printPad(const char* s, uint32_t width) noexcept {
    uint32_t len = 0u;
    if (s) {
        while (s[len]) ++len;
        printStr(s);
    }
    while (len < width) {
        printStr(" ");
        ++len;
    }
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u); // STD_OUTPUT_HANDLE

    printStr("MicaNT DiskPart version 10.0.26100.59 (Live StorPort/PartMgr/MountMgr)\r\n\r\n");

    // 1. LIST DISK (live from StorPort)
    micant::abi::MicaStorDiskDescriptor disks[4]{};
    micant::abi::MicaStorageOpReq dReq{};
    dReq.op         = micant::abi::MICA_STOR_OP_ENUM_DISKS;
    dReq.userOutPtr = reinterpret_cast<uint64_t>(disks);
    dReq.userOutCap = static_cast<uint32_t>(sizeof(disks));
    uint32_t diskCount = StorageStackOpMica(&dReq) ? dReq.outCount : 0u;

    printStr("  Disk ###  Bus    Status   Size      Style  GPT-CRC  Model\r\n");
    printStr("  --------  -----  -------  --------  -----  -------  ------------------------\r\n");
    for (uint32_t i = 0u; i < diskCount && i < 4u; ++i) {
        const auto& dk = disks[i];
        printStr("  Disk "); printDec(dk.diskNumber); printStr("    ");
        const char* busStr = (dk.busType == micant::abi::MICA_BUS_TYPE_NVME) ? "NVMe " :
                             (dk.busType == micant::abi::MICA_BUS_TYPE_SATA) ? "SATA " : "BLK  ";
        printStr(busStr); printStr("  Online   ");
        uint64_t mb = dk.totalBytes / (1024ULL * 1024ULL);
        printDec(mb); printStr(" MB");
        if (mb < 100ULL) printStr("     "); else printStr("    ");
        const char* sty = (dk.partitionStyle == micant::abi::MICA_PART_STYLE_GPT) ? "GPT  " :
                          (dk.partitionStyle == micant::abi::MICA_PART_STYLE_MBR) ? "MBR  " : "RAW  ";
        printStr(sty); printStr("  ");
        if (dk.partitionStyle == micant::abi::MICA_PART_STYLE_GPT) {
            printStr((dk.gptHeaderCrcOk && dk.gptEntriesCrcOk && dk.backupGptValid) ? "PRI+BK " : "PARTIAL");
        } else {
            printStr("-      ");
        }
        printStr("  ");
        printStr(dk.model);
        printStr("\r\n");
    }

    // 2. LIST PARTITION (Disk 0)
    printStr("\r\n  Partition ###  Disk  Style  StartLBA  Sectors   Name\r\n");
    printStr("  -------------  ----  -----  --------  --------  ------------------------\r\n");
    for (uint32_t d = 0u; d < diskCount && d < 4u; ++d) {
        micant::abi::MicaPartitionEntryInfo parts[4]{};
        micant::abi::MicaStorageOpReq pReq{};
        pReq.op             = micant::abi::MICA_STOR_OP_GET_DRIVE_LAYOUT;
        pReq.diskOrVolIndex = disks[d].diskNumber;
        pReq.userOutPtr     = reinterpret_cast<uint64_t>(parts);
        pReq.userOutCap     = static_cast<uint32_t>(sizeof(parts));
        uint32_t pCnt = StorageStackOpMica(&pReq) ? pReq.outCount : 0u;
        for (uint32_t p = 0u; p < pCnt && p < 4u; ++p) {
            printStr("  Partition "); printDec(parts[p].partitionNumber); printStr("    ");
            printDec(parts[p].diskNumber); printStr("     ");
            const char* ps = (parts[p].partitionStyle == micant::abi::MICA_PART_STYLE_GPT) ? "GPT  " :
                             (parts[p].partitionStyle == micant::abi::MICA_PART_STYLE_MBR) ? "MBR  " : "RAW  ";
            printStr(ps); printStr("  ");
            printDec(parts[p].startingLba); printStr("      ");
            printDec(parts[p].sectorCount); printStr("  ");
            printStr(parts[p].name);
            printStr("\r\n");
        }
    }

    // 3. LIST VOLUME (live from MountMgr)
    micant::abi::MicaVolumeMountInfo vols[8]{};
    micant::abi::MicaStorageOpReq vReq{};
    vReq.op         = micant::abi::MICA_STOR_OP_ENUM_VOLUMES;
    vReq.userOutPtr = reinterpret_cast<uint64_t>(vols);
    vReq.userOutCap = static_cast<uint32_t>(sizeof(vols));
    uint32_t vCnt = StorageStackOpMica(&vReq) ? vReq.outCount : 0u;

    printStr("\r\n  Volume ###  DOS   Fs    Label         Size(MB)  Free(MB)  NT Device\r\n");
    printStr("  ----------  ----  ----  ------------  --------  --------  -------------------------\r\n");
    for (uint32_t i = 0u; i < vCnt && i < 8u; ++i) {
        const auto& v = vols[i];
        printStr("  Volume "); printDec(v.volumeIndex); printStr("    ");
        const char* ltr = (v.dosLink[0] && v.dosLink[11] == '\\') ? (v.dosLink + 12) : "-";
        printPad(ltr, 6u);
        printPad(v.fsName, 6u);
        printPad(v.label, 14u);
        uint64_t szMb   = (v.totalClusters * static_cast<uint64_t>(v.clusterSize)) / (1024ULL * 1024ULL);
        uint64_t freeMb = (v.freeClusters  * static_cast<uint64_t>(v.clusterSize)) / (1024ULL * 1024ULL);
        printDec(szMb); printStr("        ");
        printDec(freeMb); printStr("        ");
        printStr(v.ntDevicePath);
        printStr("\r\n");
    }

    uint32_t mask = GetLogicalDrives();
    printStr("\r\n  LogicalDrivesMask=0x");
    static constexpr char kHex[] = "0123456789ABCDEF";
    char hx[10]{};
    for (int hi = 0; hi < 8; ++hi) hx[hi] = kHex[(mask >> ((7 - hi) * 4)) & 0xFu];
    hx[8] = '\0';
    printStr(hx);
    printStr("\r\n");
    ExitProcess(0u);
}
