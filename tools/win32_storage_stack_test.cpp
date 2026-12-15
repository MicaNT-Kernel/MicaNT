/**
 * @file win32_storage_stack_test.cpp
 * @brief Milestone 59 Live Hardware Verification Suite:
 *        100% Clean-Room Windows NT x64 Storage Stack (StorPort / PartMgr / MountMgr /
 *        Dynamic Ring-0 ntfs.sys, Primary+Backup GPT IEEE CRC32, Volume GUIDs,
 *        Multi-Char Titan Volume Tags Nvme0:, & 124-Export WDK)!
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll -> NTDLL.dll IAT!
 *
 * Tests (8/8):
 *   [Test 1] StorPort Physical Disk Enumeration, Geometry/Property IOCTLs & GetLogicalDrives
 *   [Test 2] PartMgr Live Primary + Backup GPT IEEE CRC32 & Dual-Disk Layout Verification
 *   [Test 3] MountMgr \Device\HarddiskVolume1/2, Volume GUIDs, Multi-Char Nvme0: & Live Cross-Path File I/O
 *   [Test 4] Raw Partition Bounds Security, FSCTL_GET_NTFS_VOLUME_DATA & Volume Disk Extents
 *   [Test 5] Dynamic Ring-0 PE32+ storport.sys + partmgr.sys + mountmgr.sys Live Load/IOCTL/Unload
 *   [Test 6] Dynamic Ring-0 PE32+ ntfs.sys Live VBR + MFT #0/#3 USA + Cc Audit & Clean Unload
 *   [Test 7] Ring-0 124-Export WDK Storage Audit (\Device\MicaDiag IOCTL 0x00220098)
 *   [Test 8] Child-Exit Auto-Reclaim (2 Leaked MountMgr Aliases) + Zero-Leak 124-WDK Audit
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/storage_stack.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ      = 0x80000000u;
static constexpr uint32_t FILE_SHARE_READ   = 0x00000001u;
static constexpr uint32_t OPEN_EXISTING     = 3u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* path, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* read, void* ov) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;

// Milestone 59 0-Syscall Storage & MountMgr Win32 APIs (KERNEL32.dll IAT)
__declspec(dllimport) uint32_t    GetLogicalDrives() noexcept;
__declspec(dllimport) int32_t     DefineDosDeviceA(uint32_t flags, const char* devName, const char* target) noexcept;
__declspec(dllimport) uint32_t    QueryDosDeviceA(const char* devName, char* target, uint32_t cap) noexcept;
__declspec(dllimport) int32_t     GetVolumeInformationA(
    const char* root, char* volName, uint32_t volCap, uint32_t* serial,
    uint32_t* maxComp, uint32_t* fsFlags, char* fsName, uint32_t fsCap
) noexcept;
__declspec(dllimport) int32_t     GetDiskFreeSpaceExA(
    const char* dir, uint64_t* freeAvail, uint64_t* totalBytes, uint64_t* totalFree
) noexcept;
__declspec(dllimport) int32_t     GetVolumeNameForVolumeMountPointA(
    const char* mountPoint, char* volName, uint32_t cap
) noexcept;
__declspec(dllimport) int32_t     StorageStackOpMica(micant::abi::MicaStorageOpReq* req) noexcept;
__declspec(dllimport) int32_t     QueryStorageStackTelemetryMica(micant::abi::MicaStorageTelemetry* outTel) noexcept;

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

void*    g_hOut = nullptr;
uint32_t g_passed = 0u;
uint32_t g_failed = 0u;
char     g_lineBuf[512]{};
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

void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[10]{};
    for (int i = 0; i < 8; ++i) b[i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    b[8] = '\0';
    printStr(b);
}

void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[18]{};
    for (int i = 0; i < 16; ++i) b[i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    b[16] = '\0';
    printStr(b);
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool strEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a++ != *b++) return false;
    }
    return *a == *b;
}

bool strStartsWith(const char* s, const char* pfx) noexcept {
    if (!s || !pfx) return false;
    while (*pfx) {
        if (*s++ != *pfx++) return false;
    }
    return true;
}

uint32_t crc32Bytes(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t m = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & m);
        }
    }
    return ~crc;
}

bool readFileAndCrc32(const wchar_t* path, uint32_t& outLen, uint32_t& outCrc) noexcept {
    outLen = 0u;
    outCrc = 0u;
    void* h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0u, nullptr);
    if (!h || h == reinterpret_cast<void*>(-1)) return false;

    static uint8_t s_readBuf[16384];
    uint32_t total = 0u;
    while (total < sizeof(s_readBuf)) {
        uint32_t rd = 0u;
        uint32_t want = static_cast<uint32_t>(sizeof(s_readBuf) - total);
        if (!ReadFile(h, s_readBuf + total, want, &rd, nullptr) || rd == 0u) break;
        total += rd;
    }
    CloseHandle(h);
    outLen = total;
    outCrc = crc32Bytes(s_readBuf, total);
    return total > 0u;
}

bool sendDevIoctl(const char* devPath, uint32_t ioctl, void* outBuf, uint32_t outCap) noexcept {
    micant::abi::MicaDeviceIoControlReq req{};
    size_t i = 0u;
    while (devPath[i] && i + 1u < sizeof(req.deviceName)) { req.deviceName[i] = devPath[i]; ++i; }
    req.deviceName[i] = '\0';
    req.ioControlCode = ioctl;
    req.inputPtr      = 0ULL;
    req.inputLength   = 0u;
    req.outputPtr     = reinterpret_cast<uint64_t>(outBuf);
    req.outputLength  = outCap;
    return DeviceIoControlMica(&req) != 0 && req.outBytesReturned >= outCap;
}

void copyAsciiToWide(wchar_t* dst, size_t cap, const char* src) noexcept {
    size_t i = 0u;
    while (src && src[i] && i + 1u < cap) {
        dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
        ++i;
    }
    if (cap > 0u) dst[i] = 0;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    const char* cmdLine = GetCommandLineA();
    if (cmdLine && strContains(cmdLine, "--leak-alias-child")) {
        int32_t a1 = DefineDosDeviceA(0u, "TempVol0:", "\\Device\\HarddiskVolume1");
        int32_t a2 = DefineDosDeviceA(0u, "Y:", "\\Device\\HarddiskVolume2");
        ExitProcess((a1 && a2) ? 0x5901u : 0x59FEu);
    }

    printStr("=================================================================\r\n");
    printStr("  MicaNT Milestone 59: Layered NT Storage Stack Suite (8 Tests)\r\n");
    printStr("  StorPort + PartMgr + MountMgr + Dynamic ntfs.sys + 124-WDK\r\n");
    printStr("=================================================================\r\n");

    // ------------------------------------------------------------------------
    // [Test 1] StorPort Physical Disk Enumeration, Geometry IOCTLs & Drives Mask
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaStorDiskDescriptor disks[4]{};
        micant::abi::MicaStorageOpReq req{};
        req.op         = micant::abi::MICA_STOR_OP_ENUM_DISKS;
        req.userOutPtr = reinterpret_cast<uint64_t>(disks);
        req.userOutCap = static_cast<uint32_t>(sizeof(disks));
        bool enumOk = StorageStackOpMica(&req) != 0 && req.outCount >= 2u;

        micant::abi::MicaStorDiskDescriptor d0Geo{}, d1Prop{};
        micant::abi::MicaStorageOpReq gReq{};
        gReq.op             = micant::abi::MICA_STOR_OP_STORAGE_IOCTL;
        gReq.diskOrVolIndex = 0u;
        gReq.ioctlCode      = micant::abi::MICA_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX;
        gReq.userOutPtr     = reinterpret_cast<uint64_t>(&d0Geo);
        gReq.userOutCap     = static_cast<uint32_t>(sizeof(d0Geo));
        bool geoOk = StorageStackOpMica(&gReq) != 0 &&
                     d0Geo.busType == micant::abi::MICA_BUS_TYPE_NVME &&
                     d0Geo.sectorSize == 512u && d0Geo.totalSectors == 131072ULL;

        micant::abi::MicaStorageOpReq pReq{};
        pReq.op             = micant::abi::MICA_STOR_OP_STORAGE_IOCTL;
        pReq.diskOrVolIndex = 1u;
        pReq.ioctlCode      = micant::abi::MICA_IOCTL_STORAGE_QUERY_PROPERTY;
        pReq.userOutPtr     = reinterpret_cast<uint64_t>(&d1Prop);
        pReq.userOutCap     = static_cast<uint32_t>(sizeof(d1Prop));
        bool propOk = StorageStackOpMica(&pReq) != 0 &&
                      d1Prop.busType == micant::abi::MICA_BUS_TYPE_SATA &&
                      d1Prop.sectorSize == 512u && d1Prop.totalSectors >= 32768ULL;

        uint32_t drvMask = GetLogicalDrives();
        bool maskOk = ((drvMask & 0x14u) == 0x14u); // C: (bit 2) & E: (bit 4)

        if (enumOk && geoOk && propOk && maskOk) {
            ++g_passed;
            printStr("[Test 1] PASS: StorPort Disks="); printDec(req.outCount);
            printStr(" (Disk0=NVMe "); printDec(d0Geo.totalSectors);
            printStr("s | Disk1=SATA "); printDec(d1Prop.totalSectors);
            printStr("s) LogicalDrives=0x"); printHex32(drvMask); printStr("\r\n");
        } else {
            ++g_failed;
            printStr("[Test 1] FAIL: enum="); printDec(enumOk);
            printStr(" geo="); printDec(geoOk);
            printStr(" prop="); printDec(propOk);
            printStr(" mask=0x"); printHex32(drvMask); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 2] PartMgr Live Primary + Backup GPT IEEE CRC32 Verification
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaStorDiskDescriptor disks[4]{};
        micant::abi::MicaStorageOpReq eReq{};
        eReq.op         = micant::abi::MICA_STOR_OP_ENUM_DISKS;
        eReq.userOutPtr = reinterpret_cast<uint64_t>(disks);
        eReq.userOutCap = static_cast<uint32_t>(sizeof(disks));
        bool hasDisks = StorageStackOpMica(&eReq) != 0 && eReq.outCount >= 2u;

        micant::abi::MicaPartitionEntryInfo d0Parts[4]{};
        micant::abi::MicaStorageOpReq l0Req{};
        l0Req.op             = micant::abi::MICA_STOR_OP_STORAGE_IOCTL;
        l0Req.diskOrVolIndex = 0u;
        l0Req.ioctlCode      = micant::abi::MICA_IOCTL_DISK_GET_DRIVE_LAYOUT_EX;
        l0Req.userOutPtr     = reinterpret_cast<uint64_t>(d0Parts);
        l0Req.userOutCap     = static_cast<uint32_t>(sizeof(d0Parts));
        bool d0LayoutOk = StorageStackOpMica(&l0Req) != 0 && l0Req.outCount >= 1u;

        micant::abi::MicaPartitionEntryInfo d1Parts[4]{};
        micant::abi::MicaStorageOpReq l1Req{};
        l1Req.op             = micant::abi::MICA_STOR_OP_GET_DRIVE_LAYOUT;
        l1Req.diskOrVolIndex = 1u;
        l1Req.userOutPtr     = reinterpret_cast<uint64_t>(d1Parts);
        l1Req.userOutCap     = static_cast<uint32_t>(sizeof(d1Parts));
        bool d1LayoutOk = StorageStackOpMica(&l1Req) != 0 && l1Req.outCount >= 1u;

        bool gptOk = hasDisks && d0LayoutOk && d1LayoutOk &&
                     disks[0].partitionStyle == micant::abi::MICA_PART_STYLE_GPT &&
                     disks[0].gptHeaderCrcOk == 1u &&
                     disks[0].gptEntriesCrcOk == 1u &&
                     disks[0].backupGptValid == 1u &&
                     d0Parts[0].startingLba == 2048ULL &&
                     d0Parts[0].sectorCount == 128991ULL &&
                     disks[1].partitionStyle == micant::abi::MICA_PART_STYLE_RAW &&
                     d1Parts[0].sectorCount >= 32768ULL;

        if (gptOk) {
            ++g_passed;
            printStr("[Test 2] PASS: PartMgr GPT Primary+Entries+Backup CRC32=OK (Disk0 Part1 LBA=");
            printDec(d0Parts[0].startingLba); printStr("..");
            printDec(d0Parts[0].startingLba + d0Parts[0].sectorCount - 1ULL);
            printStr(" '"); printStr(d0Parts[0].name);
            printStr("' | Disk1 Ext4 Raw="); printDec(d1Parts[0].sectorCount); printStr("s)\r\n");
        } else {
            ++g_failed;
            printStr("[Test 2] FAIL: style="); printDec(disks[0].partitionStyle);
            printStr(" crc="); printDec(disks[0].gptHeaderCrcOk);
            printStr("/"); printDec(disks[0].gptEntriesCrcOk);
            printStr("/"); printDec(disks[0].backupGptValid);
            printStr(" lba="); printDec(d0Parts[0].startingLba); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 3] MountMgr \Device\HarddiskVolume1/2, Volume GUIDs, Multi-Char
    //          Titan Volume Tags (Nvme0:) & Live Cross-Path File I/O!
    // ------------------------------------------------------------------------
    {
        char dosC[48]{}, dosE[48]{};
        bool qDosOk = (QueryDosDeviceA("C:", dosC, sizeof(dosC)) > 0u) &&
                      strEq(dosC, "\\Device\\HarddiskVolume1") &&
                      (QueryDosDeviceA("E:", dosE, sizeof(dosE)) > 0u) &&
                      strEq(dosE, "\\Device\\HarddiskVolume2");

        char lblC[32]{}, fsC[16]{}, lblE[32]{}, fsE[16]{};
        uint32_t serC = 0u, maxCompC = 0u, flgC = 0u;
        bool volInfoOk = (GetVolumeInformationA("C:\\", lblC, sizeof(lblC), &serC, &maxCompC, &flgC, fsC, sizeof(fsC)) != 0) &&
                         strEq(lblC, "MicaNT_NTFS") && strEq(fsC, "NTFS") &&
                         (GetVolumeInformationA("E:\\", lblE, sizeof(lblE), nullptr, nullptr, nullptr, fsE, sizeof(fsE)) != 0) &&
                         strEq(fsE, "EXT4");

        uint64_t freeAvail = 0ULL, totBytes = 0ULL, totFree = 0ULL;
        bool spaceOk = (GetDiskFreeSpaceExA("C:\\", &freeAvail, &totBytes, &totFree) != 0) &&
                       totBytes > 50ULL * 1024ULL * 1024ULL &&
                       totFree > 10ULL * 1024ULL * 1024ULL &&
                       totFree < totBytes;

        char guidPathA[64]{};
        bool guidOk = (GetVolumeNameForVolumeMountPointA("C:\\", guidPathA, sizeof(guidPathA)) != 0) &&
                      strStartsWith(guidPathA, "\\\\?\\Volume{");

        // Define multi-character Titan volume tag "Nvme0:" -> Vol 1 AND dynamic drive "X:" -> Vol 2
        bool defOk = (DefineDosDeviceA(0u, "Nvme0:", "\\Device\\HarddiskVolume1") != 0) &&
                     (DefineDosDeviceA(0u, "X:", "\\Device\\HarddiskVolume2") != 0);
        uint32_t maskWithX = GetLogicalDrives();
        bool xBitSet = ((maskWithX & (1u << 23)) != 0u);

        char dosNvme[48]{};
        bool qNvmeOk = (QueryDosDeviceA("Nvme0:", dosNvme, sizeof(dosNvme)) > 0u) &&
                       strEq(dosNvme, "\\Device\\HarddiskVolume1");

        // Live file reads via ALL 3 MountMgr path styles + Ext4 dynamic drive X:
        uint32_t lenTag = 0u, crcTag = 0u;
        bool readTagOk = readFileAndCrc32(L"Nvme0:\\MicaNT\\system.ini", lenTag, crcTag) &&
                         lenTag == 142u && crcTag == 0x60186D8Eu;

        wchar_t guidFileW[96]{};
        char guidFileA[96]{};
        size_t gp = 0u;
        while (guidPathA[gp] && gp < 60u) { guidFileA[gp] = guidPathA[gp]; ++gp; }
        const char* relIni = "MicaNT\\system.ini";
        for (size_t k = 0u; relIni[k] && gp + 1u < sizeof(guidFileA); ++k) guidFileA[gp++] = relIni[k];
        guidFileA[gp] = '\0';
        copyAsciiToWide(guidFileW, 96u, guidFileA);

        uint32_t lenGuid = 0u, crcGuid = 0u;
        bool readGuidOk = readFileAndCrc32(guidFileW, lenGuid, crcGuid) &&
                          lenGuid == 142u && crcGuid == 0x60186D8Eu;

        uint32_t lenDev = 0u, crcDev = 0u;
        bool readDevOk = readFileAndCrc32(L"\\Device\\HarddiskVolume1\\MicaNT\\system.ini", lenDev, crcDev) &&
                         lenDev == 142u && crcDev == 0x60186D8Eu;

        // Ensure ext4fs.sys is loaded for live Disk 1 Ext4 read via X:\payload_12k.bin
        uint32_t lenExt = 0u, crcExt = 0u;
        bool readExtOk = readFileAndCrc32(L"X:\\payload_12k.bin", lenExt, crcExt);
        bool loadedExt4Temp = false;
        if (!readExtOk) {
            if (LoadDriverMica("\\Windows\\System32\\drivers\\ext4fs.sys", "ext4fs.sys") != 0) {
                loadedExt4Temp = true;
                readExtOk = readFileAndCrc32(L"X:\\payload_12k.bin", lenExt, crcExt);
            }
        }
        bool extCrcOk = readExtOk && lenExt == 12288u && crcExt == 0x7B9F7738u;
        if (loadedExt4Temp) {
            (void)UnloadDriverMica("ext4fs.sys");
        }

        // Clean removal of Nvme0: and X:
        bool remOk = (DefineDosDeviceA(micant::abi::MICA_DDD_REMOVE_DEFINITION, "Nvme0:", nullptr) != 0) &&
                     (DefineDosDeviceA(micant::abi::MICA_DDD_REMOVE_DEFINITION, "X:", nullptr) != 0);
        uint32_t maskAfter = GetLogicalDrives();
        bool xBitCleared = ((maskAfter & (1u << 23)) == 0u);

        if (qDosOk && volInfoOk && spaceOk && guidOk && defOk && xBitSet && qNvmeOk &&
            readTagOk && readGuidOk && readDevOk && extCrcOk && remOk && xBitCleared) {
            ++g_passed;
            printStr("[Test 3] PASS: MountMgr C:/E: + GUID + Nvme0:\\(0x"); printHex32(crcTag);
            printStr(") + \\\\?\\Volume{..}\\(0x"); printHex32(crcGuid);
            printStr(") + X:\\Ext4(12KB=0x"); printHex32(crcExt);
            printStr(") FreeMB="); printDec(totFree / (1024ULL * 1024ULL)); printStr("\r\n");
        } else {
            ++g_failed;
            printStr("[Test 3] FAIL: qDos="); printDec(qDosOk);
            printStr(" volInfo="); printDec(volInfoOk);
            printStr(" space="); printDec(spaceOk);
            printStr(" guid="); printDec(guidOk);
            printStr(" tag="); printDec(readTagOk);
            printStr(" guidRd="); printDec(readGuidOk);
            printStr(" devRd="); printDec(readDevOk);
            printStr(" extRd="); printDec(extCrcOk);
            printStr(" rem="); printDec(remOk && xBitCleared); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 4] Raw Partition Bounds Security, FSCTL_GET_NTFS_VOLUME_DATA & Extents
    // ------------------------------------------------------------------------
    {
        uint8_t sec0[512]{};
        micant::abi::MicaStorageOpReq r0{};
        r0.op             = micant::abi::MICA_STOR_OP_RAW_VOLUME_READ;
        r0.diskOrVolIndex = 1u;
        r0.lbaOrOffset    = 0ULL;
        r0.countOrLen     = 1u;
        r0.userOutPtr     = reinterpret_cast<uint64_t>(sec0);
        r0.userOutCap     = sizeof(sec0);
        bool vbrOk = StorageStackOpMica(&r0) != 0 &&
                     sec0[3] == 'N' && sec0[4] == 'T' && sec0[5] == 'F' && sec0[6] == 'S' &&
                     sec0[510] == 0x55u && sec0[511] == 0xAAu;

        // Out-of-bounds read past Volume 1 partition end MUST be rejected!
        micant::abi::MicaStorageOpReq rOob{};
        rOob.op             = micant::abi::MICA_STOR_OP_RAW_VOLUME_READ;
        rOob.diskOrVolIndex = 1u;
        rOob.lbaOrOffset    = 200000ULL;
        rOob.countOrLen     = 1u;
        rOob.userOutPtr     = reinterpret_cast<uint64_t>(sec0);
        rOob.userOutCap     = sizeof(sec0);
        bool oobBlocked = (StorageStackOpMica(&rOob) == 0);

        micant::abi::MicaNtfsVolumeData nd{};
        micant::abi::MicaStorageOpReq fReq{};
        fReq.op             = micant::abi::MICA_STOR_OP_STORAGE_IOCTL;
        fReq.diskOrVolIndex = 1u;
        fReq.ioctlCode      = micant::abi::MICA_FSCTL_GET_NTFS_VOLUME_DATA;
        fReq.userOutPtr     = reinterpret_cast<uint64_t>(&nd);
        fReq.userOutCap     = static_cast<uint32_t>(sizeof(nd));
        bool ntfsDataOk = StorageStackOpMica(&fReq) != 0 &&
                          nd.bytesPerSector == 512u && nd.bytesPerCluster == 4096u &&
                          nd.mftStartLcn == 4ULL && nd.majorVersion == 3u && nd.minorVersion == 1u &&
                          nd.freeClusters > 0ULL;

        uint32_t dirty = 0xFFFFFFFFu;
        micant::abi::MicaStorageOpReq dtyReq{};
        dtyReq.op             = micant::abi::MICA_STOR_OP_STORAGE_IOCTL;
        dtyReq.diskOrVolIndex = 1u;
        dtyReq.ioctlCode      = micant::abi::MICA_FSCTL_IS_VOLUME_DIRTY;
        dtyReq.userOutPtr     = reinterpret_cast<uint64_t>(&dirty);
        dtyReq.userOutCap     = sizeof(dirty);
        bool dirtyOk = StorageStackOpMica(&dtyReq) != 0 && dirty == 0u;

        micant::abi::MicaStorageDiskExtent ext{};
        micant::abi::MicaStorageOpReq extReq{};
        extReq.op             = micant::abi::MICA_STOR_OP_STORAGE_IOCTL;
        extReq.diskOrVolIndex = 1u;
        extReq.ioctlCode      = micant::abi::MICA_IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS;
        extReq.userOutPtr     = reinterpret_cast<uint64_t>(&ext);
        extReq.userOutCap     = static_cast<uint32_t>(sizeof(ext));
        bool extOk = StorageStackOpMica(&extReq) != 0 &&
                     ext.numberOfDiskExtents == 1u && ext.diskNumber == 0u &&
                     ext.startingOffset == 2048ULL * 512ULL;

        if (vbrOk && oobBlocked && ntfsDataOk && dirtyOk && extOk) {
            ++g_passed;
            printStr("[Test 4] PASS: Volume1 RawVBR='NTFS    ' + OOB_BLOCKED + FSCTL_NTFS_DATA(v3.1 Clust=4096 Free=");
            printDec(nd.freeClusters); printStr(" MFT=LCN4 ExtentOff=1MB)\r\n");
        } else {
            ++g_failed;
            printStr("[Test 4] FAIL: vbr="); printDec(vbrOk);
            printStr(" oob="); printDec(oobBlocked);
            printStr(" ntfs="); printDec(ntfsDataOk);
            printStr(" dirty="); printDec(dirtyOk);
            printStr(" ext="); printDec(extOk); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 5] Dynamic Ring-0 PE32+ storport.sys + partmgr.sys + mountmgr.sys
    // ------------------------------------------------------------------------
    {
        bool spLoad = LoadDriverMica("\\Windows\\System32\\drivers\\storport.sys", "storport.sys") != 0;
        micant::abi::MicaStorPortAuditReply spRep{};
        bool spIoctl = spLoad && sendDevIoctl("\\Device\\StorPort", micant::abi::MICA_IOCTL_STORPORT_AUDIT, &spRep, sizeof(spRep));
        bool spUnload = spLoad && (UnloadDriverMica("storport.sys") != 0);

        bool pmLoad = LoadDriverMica("\\Windows\\System32\\drivers\\partmgr.sys", "partmgr.sys") != 0;
        micant::abi::MicaPartMgrAuditReply pmRep{};
        bool pmIoctl = pmLoad && sendDevIoctl("\\Device\\PartMgr", micant::abi::MICA_IOCTL_PARTMGR_AUDIT, &pmRep, sizeof(pmRep));
        bool pmUnload = pmLoad && (UnloadDriverMica("partmgr.sys") != 0);

        bool mmLoad = LoadDriverMica("\\Windows\\System32\\drivers\\mountmgr.sys", "mountmgr.sys") != 0;
        micant::abi::MicaMountMgrAuditReply mmRep{};
        bool mmIoctl = mmLoad && sendDevIoctl("\\Device\\MountPointManager", micant::abi::MICA_IOCTL_MOUNTMGR_AUDIT, &mmRep, sizeof(mmRep));
        bool mmUnload = mmLoad && (UnloadDriverMica("mountmgr.sys") != 0);

        bool spOk = spIoctl && spUnload && spRep.magic == micant::abi::MICA_STORAGE_59_MAGIC &&
                    spRep.miniportRegistered == 1u && spRep.disk0InquiryOk == 1u &&
                    spRep.disk0CapOk == 1u && spRep.disk0GptSigOk == 1u && spRep.disk1CapOk == 1u;
        bool pmOk = pmIoctl && pmUnload && pmRep.magic == micant::abi::MICA_STORAGE_59_MAGIC &&
                    pmRep.disk0Style == micant::abi::MICA_PART_STYLE_GPT &&
                    pmRep.disk0PrimaryCrcOk == 1u && pmRep.disk0EntriesCrcOk == 1u &&
                    pmRep.disk0BackupGptOk == 1u && pmRep.disk0Part1StartLba == 2048ULL &&
                    pmRep.disk1Ext4MagicOk == 1u;
        bool mmOk = mmIoctl && mmUnload && mmRep.magic == micant::abi::MICA_STORAGE_59_MAGIC &&
                    mmRep.vol1FsType == micant::abi::MICA_FS_TYPE_NTFS &&
                    mmRep.vol2FsType == micant::abi::MICA_FS_TYPE_EXT4 &&
                    mmRep.vol1ClusterSize == 4096u &&
                    mmRep.dynamicMountRegOk == 1u && mmRep.dynamicMountQueryOk == 1u;

        if (spOk && pmOk && mmOk) {
            ++g_passed;
            printStr("[Test 5] PASS: Dynamic Ring-0 storport.sys(0x"); printHex64(spRep.driverSelfBaseVa);
            printStr(" SRBs="); printDec(spRep.srbExecuted);
            printStr(") + partmgr.sys(GPT+Ext4) + mountmgr.sys(Vol1/2) Loaded & Unloaded Cleanly\r\n");
        } else {
            ++g_failed;
            printStr("[Test 5] FAIL: sp="); printDec(spOk);
            printStr(" pm="); printDec(pmOk);
            printStr(" mm="); printDec(mmOk); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 6] Dynamic Ring-0 PE32+ ntfs.sys Live VBR + MFT #0/#3 USA + Cc
    // ------------------------------------------------------------------------
    {
        bool ntLoad = LoadDriverMica("\\Windows\\System32\\drivers\\ntfs.sys", "ntfs.sys") != 0;
        micant::abi::MicaNtfsDriverAuditReply ntRep{};
        bool ntIoctl = ntLoad && sendDevIoctl("\\Device\\Ntfs", micant::abi::MICA_IOCTL_NTFS_AUDIT, &ntRep, sizeof(ntRep));
        bool ntUnload = ntLoad && (UnloadDriverMica("ntfs.sys") != 0);

        bool ntOk = ntIoctl && ntUnload &&
                    ntRep.magic == micant::abi::MICA_STORAGE_59_MAGIC &&
                    ntRep.vbrOemNtfsOk == 1u && ntRep.mft0FileSigOk == 1u &&
                    ntRep.mft3VolumeSigOk == 1u && ntRep.bytesPerCluster == 4096u &&
                    ntRep.ccBindOk == 1u && ntRep.partStartLba == 2048ULL &&
                    ntRep.mftStartLcn == 4ULL && ntRep.majorVer == 3u && ntRep.minorVer == 1u &&
                    strStartsWith(ntRep.volLabel, "MicaNT_");

        if (ntOk) {
            ++g_passed;
            printStr("[Test 6] PASS: Dynamic Ring-0 ntfs.sys (\\Device\\Ntfs Base=0x");
            printHex64(ntRep.driverSelfBaseVa);
            printStr(") VBR+MFT#0+MFT#3($Volume v3.1 '"); printStr(ntRep.volLabel);
            printStr("')+Cc + Clean Unload\r\n");
        } else {
            ++g_failed;
            printStr("[Test 6] FAIL: load="); printDec(ntLoad);
            printStr(" vbr="); printDec(ntRep.vbrOemNtfsOk);
            printStr(" mft0="); printDec(ntRep.mft0FileSigOk);
            printStr(" mft3="); printDec(ntRep.mft3VolumeSigOk);
            printStr(" cc="); printDec(ntRep.ccBindOk); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 7] Ring-0 124-Export WDK Storage Audit (\Device\MicaDiag 0x00220098)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaStorWdkAuditReply wRep{};
        bool wOk = sendDevIoctl("\\Device\\MicaDiag", micant::abi::MICA_IOCTL_DIAG_STOR_AUDIT, &wRep, sizeof(wRep)) &&
                   wRep.magic == micant::abi::MICA_STORAGE_59_MAGIC &&
                   wRep.wdkExportsVerified == 6u &&
                   wRep.miniportRegUnregOk == 1u &&
                   wRep.srbExecOk == 1u &&
                   wRep.partTableOk == 1u &&
                   wRep.volMountQueryOk == 1u &&
                   wRep.disk0Sectors == 131072ULL &&
                   wRep.part1StartLba == 2048ULL &&
                   wRep.activeMiniportsAfter == 0u &&
                   wRep.vol1ClusterSize == 4096u;

        if (wOk) {
            ++g_passed;
            printStr("[Test 7] PASS: Ring-0 124-Export WDK Storage Audit (6/6 Stor/Io* Exports + Disk0=");
            printDec(wRep.disk0Sectors); printStr("s Part1=LBA2048 Clust=4096)\r\n");
        } else {
            ++g_failed;
            printStr("[Test 7] FAIL: exp="); printDec(wRep.wdkExportsVerified);
            printStr(" reg="); printDec(wRep.miniportRegUnregOk);
            printStr(" srb="); printDec(wRep.srbExecOk);
            printStr(" pt="); printDec(wRep.partTableOk);
            printStr(" vol="); printDec(wRep.volMountQueryOk); printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 8] Child-Exit Auto-Reclaim of Temporary DOS Aliases + Zero-Leak Audit
    // ------------------------------------------------------------------------
    {
        wchar_t childCmd[] = L"C:\\Windows\\System32\\win32_storage_stack_test.exe --leak-alias-child";
        ProcessInformation pi{};
        bool spawned = CreateProcessW(
            L"C:\\Windows\\System32\\win32_storage_stack_test.exe",
            childCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi
        ) != 0;
        uint32_t childExit = 0u;
        if (spawned) {
            (void)WaitForSingleObject(pi.hProcess, 5000u);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hProcess);
            if (pi.hThread) CloseHandle(pi.hThread);
        }

        micant::abi::MicaStorageTelemetry tel{};
        bool telOk = QueryStorageStackTelemetryMica(&tel) != 0;
        uint32_t finalMask = GetLogicalDrives();
        bool yCleared = ((finalMask & (1u << 24)) == 0u);

        bool zeroLeak = spawned && childExit == 0x5901u && telOk && yCleared &&
                        tel.magic == micant::abi::MICA_STORAGE_59_MAGIC &&
                        tel.wdkExportsTotal == 124u &&
                        tel.registeredDisks == 2u &&
                        tel.registeredMiniports == 0u &&
                        tel.mountedVolumes == 2u &&
                        tel.activeDosAliases == 0u &&
                        tel.reclaimedDosAliases >= 2u &&
                        tel.gptPrimaryValidCount >= 1u &&
                        tel.gptBackupValidCount >= 1u &&
                        tel.rawBoundsBlocks >= 1u &&
                        tel.storWdkCalls >= 15ULL;

        if (zeroLeak) {
            ++g_passed;
            printStr("[Test 8] PASS: Auto-Reclaim(2 aliases on PID exit) + Zero-Leak Audit (WDK=");
            printDec(tel.wdkExportsTotal);
            printStr(" Disks="); printDec(tel.registeredDisks);
            printStr(" Vols="); printDec(tel.mountedVolumes);
            printStr(" Mini="); printDec(tel.registeredMiniports);
            printStr(" Aliases="); printDec(tel.activeDosAliases);
            printStr(" Reclaimed="); printDec(tel.reclaimedDosAliases);
            printStr(" SRBs="); printDec(tel.storportSrbCount);
            printStr(" WdkCalls="); printDec(tel.storWdkCalls); printStr(")\r\n");
        } else {
            ++g_failed;
            printStr("[Test 8] FAIL: child=0x"); printHex32(childExit);
            printStr(" wdk="); printDec(tel.wdkExportsTotal);
            printStr(" mini="); printDec(tel.registeredMiniports);
            printStr(" aliases="); printDec(tel.activeDosAliases);
            printStr(" recl="); printDec(tel.reclaimedDosAliases); printStr("\r\n");
        }
    }

    printStr("-----------------------------------------------------------------\r\n");
    printStr("Milestone 59 Layered Storage Stack Suite: ");
    printDec(g_passed); printStr("/8 ");
    printStr((g_passed == 8u && g_failed == 0u) ? "ALL PASS!\r\n" : "FAILED!\r\n");
    ExitProcess((g_passed == 8u && g_failed == 0u) ? 0u : 1u);
}
