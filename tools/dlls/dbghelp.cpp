/**
 * @file dbghelp.cpp
 * @brief Sovereign Windows NT Debug Help & Symbol/Stack Diagnostics DLL
 *        (C:\Windows\System32\dbghelp.dll) for MicaNT (Milestone 70).
 *
 * Freestanding ISO C++23. -Wall -Wextra -Werror. ZERO direct `syscall` instructions!
 * Dynamically imports strictly from kernel32.dll via real PE32+ IAT chaining:
 *   App -> dbghelp.dll (IAT) -> kernel32.dll (IAT) -> ntdll.dll -> Ring-0 ntoskrnl.exe!
 *
 * Implements:
 *   - Live PE32+ Export-Directory Symbol Resolution across all loaded modules
 *     (`SymInitialize/W`, `SymCleanup`, `SymSetOptions`, `SymGetOptions`,
 *      `SymLoadModuleEx/W`, `SymUnloadModule64`, `SymGetModuleInfo64`,
 *      `SymFromAddr/W`, `SymFromName/W`)
 *   - Authentic x64 `.pdata` Stack Walking (`StackWalk64`,
 *     `SymFunctionTableAccess64`, `SymGetModuleBase64` over `RtlLookupFunctionEntry`
 *     & `RtlVirtualUnwind`)
 *   - Clean-Room C++ Symbol Undecorator (`UnDecorateSymbolName` supporting MSVC
 *     `?...@@...` & Itanium `_Z...` mangled identifiers)
 *   - Genuine 5-Stream Windows `MDMP` Minidump Generation (`MiniDumpWriteDump`
 *     backed by Ring-0 `MiniDumpWriteDumpMica` streamed into caller's `hFile`)
 *   - Authentic PE32+ Image Helpers (`ImageNtHeader`, `ImageDirectoryEntryToData`,
 *     `ImageRvaToVa`)
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/seh.hpp"
#include "micant/shared/abi/dbg_etw.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

struct K32ModInfo {
    void*    lpBaseOfDll;
    uint32_t SizeOfImage;
    uint32_t pad0;
    void*    EntryPoint;
};

__declspec(dllimport) int32_t  K32EnumProcessModules(void* hProc, void** mods, uint32_t cb, uint32_t* needed) noexcept;
__declspec(dllimport) int32_t  K32GetModuleInformation(void* hProc, void* hMod, K32ModInfo* mi, uint32_t cb) noexcept;
__declspec(dllimport) uint32_t K32GetModuleBaseNameA(void* hProc, void* hMod, char* name, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t K32GetModuleFileNameExA(void* hProc, void* hMod, char* path, uint32_t sz) noexcept;
__declspec(dllimport) const micant::abi::MicaRuntimeFunction* RtlLookupFunctionEntry(uint64_t controlPc, uint64_t* imageBase, void* historyTable) noexcept;
__declspec(dllimport) void*    RtlVirtualUnwind(uint32_t handlerType, uint64_t imageBase, uint64_t controlPc, const micant::abi::MicaRuntimeFunction* fn, micant::abi::MicaContext64* ctx, void** handlerData, uint64_t* establisherFrame, void* ctxPtrs) noexcept;
__declspec(dllimport) int32_t  MiniDumpWriteDumpMica(micant::abi::MicaCrashDumpReq* req) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* fn, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t attr, void* tmpl) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* nRead, void* ov) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* nWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* fn) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t err) noexcept;

// ============================================================================
// Binary-Exact Win64 DbgHelp Structures (static_assert verified!)
// ============================================================================
struct DbgSymbolInfoA {
    uint32_t SizeOfStruct;
    uint32_t TypeIndex;
    uint64_t Reserved[2];
    uint32_t Index;
    uint32_t Size;
    uint64_t ModBase;
    uint32_t Flags;
    uint32_t pad0;
    uint64_t Value;
    uint64_t Address;
    uint32_t Register;
    uint32_t Scope;
    uint32_t Tag;
    uint32_t NameLen;
    uint32_t MaxNameLen;
    char     Name[1];
};
static_assert(sizeof(DbgSymbolInfoA) == 88 && offsetof(DbgSymbolInfoA, Name) == 84);

struct DbgSymbolInfoW {
    uint32_t SizeOfStruct;
    uint32_t TypeIndex;
    uint64_t Reserved[2];
    uint32_t Index;
    uint32_t Size;
    uint64_t ModBase;
    uint32_t Flags;
    uint32_t pad0;
    uint64_t Value;
    uint64_t Address;
    uint32_t Register;
    uint32_t Scope;
    uint32_t Tag;
    uint32_t NameLen;
    uint32_t MaxNameLen;
    wchar_t  Name[1];
};
static_assert(sizeof(DbgSymbolInfoW) == 88 && offsetof(DbgSymbolInfoW, Name) == 84);

struct DbgAddress64 {
    uint64_t Offset;
    uint16_t Segment;
    uint16_t pad0;
    uint32_t Mode; // 3 = AddrModeFlat
};
static_assert(sizeof(DbgAddress64) == 16);

struct DbgStackFrame64 {
    DbgAddress64 AddrPC;      // 0
    DbgAddress64 AddrReturn;  // 16
    DbgAddress64 AddrFrame;   // 32
    DbgAddress64 AddrStack;   // 48
    DbgAddress64 AddrBStore;  // 64
    void*        FuncTableEntry; // 80
    uint64_t     Params[4];   // 88..119
    int32_t      Far;         // 120
    int32_t      Virtual;     // 124
    uint64_t     Reserved[3]; // 128..151
    uint8_t      KdHelp[112]; // 152..263
};
static_assert(sizeof(DbgStackFrame64) == 264);

struct DbgImageHlpModule64 {
    uint32_t SizeOfStruct;         // 0
    uint32_t pad0;                 // 4
    uint64_t BaseOfImage;          // 8
    uint32_t ImageSize;            // 16
    uint32_t TimeDateStamp;        // 20
    uint32_t CheckSum;             // 24
    uint32_t NumSyms;              // 28
    uint32_t SymType;              // 32 (4 = SymExport)
    char     ModuleName[32];       // 36
    char     ImageName[256];       // 68
    char     LoadedImageName[256]; // 324
    char     LoadedPdbName[256];   // 580
    uint32_t CVSig;                // 836
    char     CVData[780];          // 840
    uint32_t PdbSig;               // 1620
    uint8_t  PdbSig70[16];         // 1624
    uint32_t PdbAge;               // 1640
    int32_t  PdbUnmatched;         // 1644
    int32_t  DbgUnmatched;         // 1648
    int32_t  LineNumbers;          // 1652
    int32_t  GlobalSymbols;        // 1656
    int32_t  TypeInfo;             // 1660
    int32_t  SourceIndexed;        // 1664
    int32_t  Publics;              // 1668
    uint32_t MachineType;          // 1672
    uint32_t Reserved;             // 1676
};
static_assert(sizeof(DbgImageHlpModule64) == 1680 && offsetof(DbgImageHlpModule64, ModuleName) == 36);

#pragma pack(push, 1)
struct PeExportDir {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
};
struct PeSecHdr {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t pad[3];
    uint32_t Characteristics;
};
#pragma pack(pop)

// ============================================================================
// Internal Loaded Module Table & PE32+ Export Directory Resolver
// ============================================================================
struct DbgLoadedMod {
    bool     inUse;
    uint64_t baseVa;
    uint32_t imageSize;
    uint32_t numExports;
    char     shortName[32];
    char     fullPath[128];
};

static uint32_t     s_symOptions = 0x00000006u; // SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS
static bool         s_symInited  = false;
static DbgLoadedMod s_mods[32]{};

static char toLow(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; }

static size_t slen(const char* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) ++n;
    return n;
}

static bool seqI(const char* a, const char* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (toLow(a[i]) != toLow(b[i])) return false; ++i; }
    return a[i] == '\0' && b[i] == '\0';
}

static bool seqExact(const char* a, const char* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == '\0' && b[i] == '\0';
}

static void scopy(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static const PeExportDir* getPeExportDir(uint64_t baseVa, uint32_t imageSize, uint32_t& outExpRva, uint32_t& outExpSize) noexcept {
    outExpRva = outExpSize = 0u;
    if (baseVa == 0ULL || imageSize < 0x100u) return nullptr;
    const auto* b = reinterpret_cast<const uint8_t*>(baseVa);
    if (b[0] != 'M' || b[1] != 'Z') return nullptr;
    uint32_t lfanew = *reinterpret_cast<const uint32_t*>(b + 0x3Cu);
    if (lfanew + 0x108u > imageSize || b[lfanew] != 'P' || b[lfanew + 1u] != 'E') return nullptr;
    uint16_t magic = *reinterpret_cast<const uint16_t*>(b + lfanew + 24u);
    uint32_t ddOff = (magic == 0x020Bu) ? (lfanew + 24u + 112u) : (lfanew + 24u + 96u);
    if (ddOff + 8u > imageSize) return nullptr;
    uint32_t expRva  = *reinterpret_cast<const uint32_t*>(b + ddOff + 0u);
    uint32_t expSize = *reinterpret_cast<const uint32_t*>(b + ddOff + 4u);
    if (expRva == 0u || expSize < sizeof(PeExportDir) || expRva + sizeof(PeExportDir) > imageSize) return nullptr;
    outExpRva  = expRva;
    outExpSize = expSize;
    return reinterpret_cast<const PeExportDir*>(b + expRva);
}

static void stripExtAndPath(const char* inName, char* outShort, size_t cap) noexcept {
    const char* last = inName ? inName : "";
    for (size_t i = 0u; inName && inName[i]; ++i) {
        if (inName[i] == '\\' || inName[i] == '/') last = inName + i + 1u;
    }
    size_t i = 0u;
    while (last[i] && last[i] != '.' && i + 1u < cap) { outShort[i] = last[i]; ++i; }
    outShort[i] = '\0';
}

static void refreshProcessModules(void* hProcess) noexcept {
    void* mods[32]{};
    uint32_t needed = 0u;
    if (!K32EnumProcessModules(hProcess, mods, sizeof(mods), &needed)) return;
    uint32_t cnt = needed / static_cast<uint32_t>(sizeof(void*));
    if (cnt > 32u) cnt = 32u;
    for (size_t i = 0u; i < 32u; ++i) s_mods[i].inUse = false;
    for (uint32_t i = 0u; i < cnt; ++i) {
        K32ModInfo mi{};
        if (!K32GetModuleInformation(hProcess, mods[i], &mi, sizeof(mi))) continue;
        char baseA[64]{}, pathA[128]{};
        (void)K32GetModuleBaseNameA(hProcess, mods[i], baseA, sizeof(baseA));
        (void)K32GetModuleFileNameExA(hProcess, mods[i], pathA, sizeof(pathA));
        auto& dm = s_mods[i];
        dm.inUse     = true;
        dm.baseVa    = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
        dm.imageSize = mi.SizeOfImage;
        uint32_t er = 0u, es = 0u;
        const auto* ed = getPeExportDir(dm.baseVa, dm.imageSize, er, es);
        dm.numExports = ed ? ed->NumberOfNames : 0u;
        stripExtAndPath(baseA, dm.shortName, sizeof(dm.shortName));
        scopy(dm.fullPath, sizeof(dm.fullPath), pathA);
    }
}

static const DbgLoadedMod* findModForAddr(uint64_t addr) noexcept {
    for (size_t i = 0u; i < 32u; ++i) {
        if (s_mods[i].inUse && addr >= s_mods[i].baseVa && addr < s_mods[i].baseVa + s_mods[i].imageSize) {
            return &s_mods[i];
        }
    }
    return nullptr;
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

// ============================================================================
// Exported Win64 DbgHelp APIs (0 Direct Syscalls!)
// ============================================================================
__declspec(dllexport) uint32_t SymSetOptions(uint32_t SymOptions) noexcept {
    s_symOptions = SymOptions;
    return s_symOptions;
}

__declspec(dllexport) uint32_t SymGetOptions() noexcept {
    return s_symOptions;
}

__declspec(dllexport) int32_t SymInitialize(void* hProcess, const char* /*UserSearchPath*/, int32_t fInvadeProcess) noexcept {
    s_symInited = true;
    for (size_t i = 0u; i < 32u; ++i) s_mods[i].inUse = false;
    if (fInvadeProcess != 0) {
        refreshProcessModules(hProcess ? hProcess : reinterpret_cast<void*>(-1));
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SymInitializeW(void* hProcess, const wchar_t* /*UserSearchPath*/, int32_t fInvadeProcess) noexcept {
    return SymInitialize(hProcess, nullptr, fInvadeProcess);
}

__declspec(dllexport) int32_t SymCleanup(void* /*hProcess*/) noexcept {
    s_symInited = false;
    for (size_t i = 0u; i < 32u; ++i) s_mods[i].inUse = false;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) uint64_t SymLoadModuleEx(
    void* /*hProcess*/, void* /*hFile*/, const char* ImageName, const char* ModuleName,
    uint64_t BaseOfDll, uint32_t DllSize, void* /*Data*/, uint32_t /*Flags*/
) noexcept {
    if (BaseOfDll == 0ULL) { SetLastError(87u); return 0ULL; }
    for (size_t i = 0u; i < 32u; ++i) {
        if (s_mods[i].inUse && s_mods[i].baseVa == BaseOfDll) return BaseOfDll;
    }
    for (size_t i = 0u; i < 32u; ++i) {
        if (!s_mods[i].inUse) {
            auto& dm = s_mods[i];
            dm.inUse     = true;
            dm.baseVa    = BaseOfDll;
            dm.imageSize = DllSize ? DllSize : 65536u;
            uint32_t er = 0u, es = 0u;
            const auto* ed = getPeExportDir(dm.baseVa, dm.imageSize, er, es);
            dm.numExports = ed ? ed->NumberOfNames : 0u;
            stripExtAndPath(ModuleName ? ModuleName : ImageName, dm.shortName, sizeof(dm.shortName));
            scopy(dm.fullPath, sizeof(dm.fullPath), ImageName ? ImageName : "");
            SetLastError(0u);
            return BaseOfDll;
        }
    }
    SetLastError(8u);
    return 0ULL;
}

__declspec(dllexport) uint64_t SymLoadModuleExW(
    void* hProcess, void* hFile, const wchar_t* ImageName, const wchar_t* ModuleName,
    uint64_t BaseOfDll, uint32_t DllSize, void* Data, uint32_t Flags
) noexcept {
    char imgA[128]{}, modA[64]{};
    if (ImageName) {
        size_t i = 0u;
        while (ImageName[i] && i + 1u < sizeof(imgA)) { imgA[i] = static_cast<char>(ImageName[i] & 0x7Fu); ++i; }
    }
    if (ModuleName) {
        size_t i = 0u;
        while (ModuleName[i] && i + 1u < sizeof(modA)) { modA[i] = static_cast<char>(ModuleName[i] & 0x7Fu); ++i; }
    }
    return SymLoadModuleEx(hProcess, hFile, imgA[0] ? imgA : nullptr, modA[0] ? modA : nullptr, BaseOfDll, DllSize, Data, Flags);
}

__declspec(dllexport) int32_t SymUnloadModule64(void* /*hProcess*/, uint64_t BaseOfDll) noexcept {
    for (size_t i = 0u; i < 32u; ++i) {
        if (s_mods[i].inUse && s_mods[i].baseVa == BaseOfDll) {
            s_mods[i].inUse = false;
            SetLastError(0u);
            return 1;
        }
    }
    SetLastError(87u);
    return 0;
}

__declspec(dllexport) int32_t SymGetModuleInfo64(void* hProcess, uint64_t qwAddr, DbgImageHlpModule64* ModuleInfo) noexcept {
    if (!ModuleInfo || ModuleInfo->SizeOfStruct < 128u) { SetLastError(87u); return 0; }
    const auto* dm = findModForAddr(qwAddr);
    if (!dm) {
        refreshProcessModules(hProcess ? hProcess : reinterpret_cast<void*>(-1));
        dm = findModForAddr(qwAddr);
    }
    if (!dm) { SetLastError(126u); return 0; }
    uint32_t sz = ModuleInfo->SizeOfStruct;
    memset(ModuleInfo, 0, (sz <= sizeof(DbgImageHlpModule64)) ? sz : sizeof(DbgImageHlpModule64));
    ModuleInfo->SizeOfStruct = sz;
    ModuleInfo->BaseOfImage  = dm->baseVa;
    ModuleInfo->ImageSize    = dm->imageSize;
    ModuleInfo->NumSyms      = dm->numExports;
    ModuleInfo->SymType      = 4u; // SymExport
    scopy(ModuleInfo->ModuleName, sizeof(ModuleInfo->ModuleName), dm->shortName);
    if (sz >= offsetof(DbgImageHlpModule64, LoadedImageName)) {
        scopy(ModuleInfo->ImageName, sizeof(ModuleInfo->ImageName), dm->fullPath);
    }
    if (sz >= sizeof(DbgImageHlpModule64)) {
        scopy(ModuleInfo->LoadedImageName, sizeof(ModuleInfo->LoadedImageName), dm->fullPath);
        ModuleInfo->MachineType = 0x8664u;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SymFromAddr(
    void* hProcess, uint64_t Address, uint64_t* Displacement, DbgSymbolInfoA* Symbol
) noexcept {
    if (!Symbol || Symbol->SizeOfStruct < sizeof(DbgSymbolInfoA)) { SetLastError(87u); return 0; }
    const auto* dm = findModForAddr(Address);
    if (!dm) {
        refreshProcessModules(hProcess ? hProcess : reinterpret_cast<void*>(-1));
        dm = findModForAddr(Address);
    }
    if (!dm) { SetLastError(487u); return 0; }

    uint64_t targetRva = Address - dm->baseVa;
    uint32_t bestRva   = 0u;
    const char* bestName = nullptr;
    uint32_t bestIdx = 0u;

    uint32_t er = 0u, es = 0u;
    const auto* ed = getPeExportDir(dm->baseVa, dm->imageSize, er, es);
    if (ed && ed->NumberOfNames > 0u &&
        ed->AddressOfFunctions < dm->imageSize &&
        ed->AddressOfNames < dm->imageSize &&
        ed->AddressOfNameOrdinals < dm->imageSize) {
        const auto* base = reinterpret_cast<const uint8_t*>(dm->baseVa);
        const auto* funcs = reinterpret_cast<const uint32_t*>(base + ed->AddressOfFunctions);
        const auto* names = reinterpret_cast<const uint32_t*>(base + ed->AddressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(base + ed->AddressOfNameOrdinals);
        for (uint32_t i = 0u; i < ed->NumberOfNames; ++i) {
            uint16_t ord = ords[i];
            if (ord >= ed->NumberOfFunctions) continue;
            uint32_t fnRva = funcs[ord];
            // Skip export forwarder strings inside the export directory range
            if (fnRva >= er && fnRva < er + es) continue;
            if (fnRva <= targetRva && fnRva >= bestRva) {
                uint32_t nameRva = names[i];
                if (nameRva < dm->imageSize) {
                    bestRva  = fnRva;
                    bestName = reinterpret_cast<const char*>(base + nameRva);
                    bestIdx  = i + 1u;
                }
            }
        }
    }

    char fallback[48]{};
    if (!bestName) {
        scopy(fallback, sizeof(fallback), dm->shortName[0] ? dm->shortName : "module");
        bestName = fallback;
        bestRva  = 0u;
    }

    uint64_t symVa = dm->baseVa + bestRva;
    if (Displacement) *Displacement = Address - symVa;
    Symbol->ModBase = dm->baseVa;
    Symbol->Address = symVa;
    Symbol->Index   = bestIdx;
    Symbol->Flags   = 0x00000800u; // SYMFLAG_EXPORT
    Symbol->Tag     = 5u;          // SymTagFunction
    uint32_t maxLen = Symbol->MaxNameLen ? Symbol->MaxNameLen : 1u;
    size_t nLen = slen(bestName);
    if (nLen + 1u > maxLen) nLen = maxLen - 1u;
    for (size_t i = 0u; i < nLen; ++i) Symbol->Name[i] = bestName[i];
    Symbol->Name[nLen] = '\0';
    Symbol->NameLen = static_cast<uint32_t>(nLen);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SymFromAddrW(
    void* hProcess, uint64_t Address, uint64_t* Displacement, DbgSymbolInfoW* Symbol
) noexcept {
    if (!Symbol || Symbol->SizeOfStruct < sizeof(DbgSymbolInfoW)) { SetLastError(87u); return 0; }
    alignas(8) uint8_t tmp[sizeof(DbgSymbolInfoA) + 256u]{};
    auto* sa = reinterpret_cast<DbgSymbolInfoA*>(tmp);
    sa->SizeOfStruct = sizeof(DbgSymbolInfoA);
    sa->MaxNameLen   = 255u;
    if (!SymFromAddr(hProcess, Address, Displacement, sa)) return 0;
    Symbol->ModBase = sa->ModBase;
    Symbol->Address = sa->Address;
    Symbol->Index   = sa->Index;
    Symbol->Flags   = sa->Flags;
    Symbol->Tag     = sa->Tag;
    uint32_t maxLen = Symbol->MaxNameLen ? Symbol->MaxNameLen : 1u;
    uint32_t nLen = sa->NameLen;
    if (nLen + 1u > maxLen) nLen = maxLen - 1u;
    for (uint32_t i = 0u; i < nLen; ++i) Symbol->Name[i] = static_cast<wchar_t>(static_cast<uint8_t>(sa->Name[i]));
    Symbol->Name[nLen] = L'\0';
    Symbol->NameLen = nLen;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SymFromName(void* hProcess, const char* Name, DbgSymbolInfoA* Symbol) noexcept {
    if (!Name || !Name[0] || !Symbol || Symbol->SizeOfStruct < sizeof(DbgSymbolInfoA)) { SetLastError(87u); return 0; }
    if (!s_mods[0].inUse) refreshProcessModules(hProcess ? hProcess : reinterpret_cast<void*>(-1));

    char modFilter[32]{};
    const char* symWant = Name;
    for (size_t i = 0u; Name[i]; ++i) {
        if (Name[i] == '!') {
            size_t ml = (i < sizeof(modFilter) - 1u) ? i : (sizeof(modFilter) - 1u);
            for (size_t k = 0u; k < ml; ++k) modFilter[k] = Name[k];
            modFilter[ml] = '\0';
            symWant = Name + i + 1u;
            break;
        }
    }

    for (size_t m = 0u; m < 32u; ++m) {
        if (!s_mods[m].inUse) continue;
        if (modFilter[0] && !seqI(s_mods[m].shortName, modFilter)) continue;
        uint32_t er = 0u, es = 0u;
        const auto* ed = getPeExportDir(s_mods[m].baseVa, s_mods[m].imageSize, er, es);
        if (!ed || ed->NumberOfNames == 0u) continue;
        const auto* base = reinterpret_cast<const uint8_t*>(s_mods[m].baseVa);
        const auto* funcs = reinterpret_cast<const uint32_t*>(base + ed->AddressOfFunctions);
        const auto* names = reinterpret_cast<const uint32_t*>(base + ed->AddressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(base + ed->AddressOfNameOrdinals);
        for (uint32_t i = 0u; i < ed->NumberOfNames; ++i) {
            uint32_t nameRva = names[i];
            if (nameRva >= s_mods[m].imageSize) continue;
            const char* expName = reinterpret_cast<const char*>(base + nameRva);
            if (seqExact(expName, symWant)) {
                uint16_t ord = ords[i];
                if (ord >= ed->NumberOfFunctions) continue;
                uint32_t fnRva = funcs[ord];
                if (fnRva >= er && fnRva < er + es) continue;
                Symbol->ModBase = s_mods[m].baseVa;
                Symbol->Address = s_mods[m].baseVa + fnRva;
                Symbol->Index   = i + 1u;
                Symbol->Flags   = 0x00000800u;
                Symbol->Tag     = 5u;
                uint32_t maxLen = Symbol->MaxNameLen ? Symbol->MaxNameLen : 1u;
                size_t nLen = slen(expName);
                if (nLen + 1u > maxLen) nLen = maxLen - 1u;
                for (size_t k = 0u; k < nLen; ++k) Symbol->Name[k] = expName[k];
                Symbol->Name[nLen] = '\0';
                Symbol->NameLen = static_cast<uint32_t>(nLen);
                SetLastError(0u);
                return 1;
            }
        }
    }
    SetLastError(126u);
    return 0;
}

__declspec(dllexport) void* SymFunctionTableAccess64(void* /*hProcess*/, uint64_t AddrBase) noexcept {
    uint64_t imgBase = 0ULL;
    return const_cast<micant::abi::MicaRuntimeFunction*>(RtlLookupFunctionEntry(AddrBase, &imgBase, nullptr));
}

__declspec(dllexport) uint64_t SymGetModuleBase64(void* hProcess, uint64_t qwAddr) noexcept {
    const auto* dm = findModForAddr(qwAddr);
    if (!dm) {
        refreshProcessModules(hProcess ? hProcess : reinterpret_cast<void*>(-1));
        dm = findModForAddr(qwAddr);
    }
    return dm ? dm->baseVa : 0ULL;
}

__declspec(dllexport) int32_t StackWalk64(
    uint32_t MachineType,
    void* /*hProcess*/,
    void* /*hThread*/,
    DbgStackFrame64* StackFrame,
    void* ContextRecord,
    void* /*ReadMemoryRoutine*/,
    void* /*FunctionTableAccessRoutine*/,
    void* /*GetModuleBaseRoutine*/,
    void* /*TranslateAddress*/
) noexcept {
    if (MachineType != 0x8664u || !StackFrame || !ContextRecord) { SetLastError(87u); return 0; }
    auto* ctx = static_cast<micant::abi::MicaContext64*>(ContextRecord);

    uint64_t stackBase = 0ULL, stackLimit = 0ULL;
#if defined(__x86_64__)
    __asm__ __volatile__("mov %%gs:0x08, %0" : "=r"(stackBase));
    __asm__ __volatile__("mov %%gs:0x10, %0" : "=r"(stackLimit));
#endif
    if (stackBase <= stackLimit || stackBase - stackLimit > 0x01000000ULL) {
        stackLimit = (ctx->rsp > 0x20000ULL) ? (ctx->rsp - 0x1000ULL) : 0x1000ULL;
        stackBase  = ctx->rsp + 0x40000ULL;
    }

    // First call with uninitialized AddrPC -> report initial captured PC
    if (StackFrame->AddrPC.Offset == 0ULL) {
        if (ctx->rip < 0x10000ULL || ctx->rip >= 0x0000800000000000ULL) return 0;
        StackFrame->AddrPC.Offset    = ctx->rip;
        StackFrame->AddrPC.Mode      = 3u;
        StackFrame->AddrStack.Offset = ctx->rsp;
        StackFrame->AddrStack.Mode   = 3u;
        StackFrame->AddrFrame.Offset = ctx->rbp;
        StackFrame->AddrFrame.Mode   = 3u;
        uint64_t imgBase = 0ULL;
        StackFrame->FuncTableEntry = const_cast<micant::abi::MicaRuntimeFunction*>(
            RtlLookupFunctionEntry(ctx->rip, &imgBase, nullptr));
        return 1;
    }

    // Unwind one frame using authentic x64 .pdata RtlVirtualUnwind
    uint64_t imgBase = 0ULL;
    const auto* fn = RtlLookupFunctionEntry(ctx->rip, &imgBase, nullptr);
    if (fn != nullptr) {
        void* hData = nullptr;
        uint64_t estFrame = 0ULL;
        (void)RtlVirtualUnwind(0u, imgBase, ctx->rip, fn, ctx, &hData, &estFrame, nullptr);
    } else {
        if (ctx->rsp < stackLimit || ctx->rsp + 8ULL > stackBase || (ctx->rsp & 7ULL) != 0ULL) return 0;
        ctx->rip = *reinterpret_cast<const uint64_t*>(ctx->rsp);
        ctx->rsp += 8ULL;
    }

    if (ctx->rip < 0x10000ULL || ctx->rip >= 0x0000800000000000ULL) return 0;
    StackFrame->AddrPC.Offset     = ctx->rip;
    StackFrame->AddrPC.Mode       = 3u;
    StackFrame->AddrStack.Offset  = ctx->rsp;
    StackFrame->AddrStack.Mode    = 3u;
    StackFrame->AddrFrame.Offset  = ctx->rbp;
    StackFrame->AddrFrame.Mode    = 3u;
    StackFrame->AddrReturn.Offset = (ctx->rsp >= stackLimit && ctx->rsp + 8ULL <= stackBase)
                                    ? *reinterpret_cast<const uint64_t*>(ctx->rsp) : 0ULL;
    StackFrame->AddrReturn.Mode   = 3u;
    StackFrame->FuncTableEntry    = const_cast<micant::abi::MicaRuntimeFunction*>(
        RtlLookupFunctionEntry(ctx->rip, &imgBase, nullptr));
    return 1;
}

// Clean-room C++ Symbol Undecorator (MSVC `?name@ns@@...` & Itanium `_Z<len><name>...`)
__declspec(dllexport) uint32_t UnDecorateSymbolName(
    const char* name, char* outputString, uint32_t maxStringLength, uint32_t /*flags*/
) noexcept {
    if (!name || !outputString || maxStringLength < 2u) { SetLastError(87u); return 0u; }
    uint32_t pos = 0u;
    auto emit = [&](char c) noexcept { if (pos + 1u < maxStringLength) outputString[pos++] = c; };
    auto emitStr = [&](const char* s) noexcept { while (*s) emit(*s++); };

    if (name[0] == '?') {
        // MSVC decorated name: ?func@Class@Ns@@...
        const char* segs[8]{};
        size_t segLens[8]{};
        size_t nSegs = 0u;
        const char* p = name + 1;
        while (*p && *p != '@' && nSegs < 8u) {
            const char* start = p;
            while (*p && *p != '@') ++p;
            segs[nSegs] = start;
            segLens[nSegs] = static_cast<size_t>(p - start);
            ++nSegs;
            if (*p == '@') ++p;
            if (*p == '@') break; // '@@' terminates qualified name
        }
        for (size_t i = nSegs; i > 0u; --i) {
            for (size_t k = 0u; k < segLens[i - 1u]; ++k) emit(segs[i - 1u][k]);
            if (i > 1u) emitStr("::");
        }
        emitStr("(void)");
    } else if (name[0] == '_' && name[1] == 'Z') {
        // Itanium C++ ABI: _Z[N]<len><ident>...[E]...
        const char* p = name + 2;
        bool nested = (*p == 'N');
        if (nested) ++p;
        bool first = true;
        while (*p >= '0' && *p <= '9') {
            uint32_t len = 0u;
            while (*p >= '0' && *p <= '9') { len = len * 10u + static_cast<uint32_t>(*p - '0'); ++p; }
            if (!first) emitStr("::");
            first = false;
            for (uint32_t i = 0u; i < len && *p; ++i) emit(*p++);
            if (!nested) break;
        }
        emitStr("()");
    } else {
        emitStr(name);
    }
    outputString[pos] = '\0';
    SetLastError(0u);
    return pos;
}

__declspec(dllexport) int32_t MiniDumpWriteDump(
    void* /*hProcess*/, uint32_t ProcessId, void* hFile, uint32_t DumpType,
    void* /*ExceptionParam*/, void* /*UserStreamParam*/, void* /*CallbackParam*/
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { SetLastError(6u); return 0; }
    static constexpr char kTmpA[]    = "C:\\Windows\\Minidump\\_dbghelp70.dmp";
    static constexpr wchar_t kTmpW[] = L"C:\\Windows\\Minidump\\_dbghelp70.dmp";
    micant::abi::MicaCrashDumpReq req{};
    req.targetPid     = ProcessId;
    req.exceptionCode = 0x00000000u;
    req.dumpFlags     = DumpType;
    scopy(req.ntfsPath, sizeof(req.ntfsPath), kTmpA);
    if (!MiniDumpWriteDumpMica(&req) || req.outBytesWritten == 0u) {
        return 0;
    }

    // Stream authentic Ring-0 5-stream MDMP dump bytes into caller's hFile & clean temp file!
    void* hTmp = CreateFileW(kTmpW, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (!hTmp || hTmp == reinterpret_cast<void*>(-1)) return 0;
    uint8_t chunk[1024]{};
    uint32_t totalWritten = 0u;
    bool copyOk = true;
    while (true) {
        uint32_t nr = 0u;
        if (!ReadFile(hTmp, chunk, sizeof(chunk), &nr, nullptr) || nr == 0u) break;
        uint32_t nw = 0u;
        if (!WriteFile(hFile, chunk, nr, &nw, nullptr) || nw != nr) { copyOk = false; break; }
        totalWritten += nw;
    }
    CloseHandle(hTmp);
    (void)DeleteFileW(kTmpW);
    if (!copyOk || totalWritten < sizeof(micant::abi::MicaMdmpHeader)) {
        SetLastError(29u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* ImageNtHeader(void* Base) noexcept {
    if (!Base) return nullptr;
    auto* b = static_cast<uint8_t*>(Base);
    if (b[0] != 'M' || b[1] != 'Z') return nullptr;
    uint32_t lfanew = *reinterpret_cast<const uint32_t*>(b + 0x3Cu);
    if (lfanew > 0x1000u || b[lfanew] != 'P' || b[lfanew + 1u] != 'E') return nullptr;
    return b + lfanew;
}

__declspec(dllexport) void* ImageDirectoryEntryToData(
    void* Base, uint8_t /*MappedAsImage*/, uint16_t DirectoryEntry, uint32_t* Size
) noexcept {
    if (Size) *Size = 0u;
    auto* nt = static_cast<uint8_t*>(ImageNtHeader(Base));
    if (!nt || DirectoryEntry >= 16u) return nullptr;
    uint16_t magic = *reinterpret_cast<const uint16_t*>(nt + 24u);
    uint32_t ddOff = (magic == 0x020Bu) ? (24u + 112u) : (24u + 96u);
    uint32_t rva   = *reinterpret_cast<const uint32_t*>(nt + ddOff + DirectoryEntry * 8u);
    uint32_t sz    = *reinterpret_cast<const uint32_t*>(nt + ddOff + DirectoryEntry * 8u + 4u);
    if (rva == 0u || sz == 0u) return nullptr;
    if (Size) *Size = sz;
    return static_cast<uint8_t*>(Base) + rva;
}

__declspec(dllexport) void* ImageRvaToVa(void* NtHeaders, void* Base, uint32_t Rva, void** /*LastRvaSection*/) noexcept {
    if (!NtHeaders || !Base) return nullptr;
    auto* nt = static_cast<const uint8_t*>(NtHeaders);
    uint16_t numSec  = *reinterpret_cast<const uint16_t*>(nt + 6u);
    uint16_t optSize = *reinterpret_cast<const uint16_t*>(nt + 20u);
    const auto* secs = reinterpret_cast<const PeSecHdr*>(nt + 24u + optSize);
    for (uint16_t i = 0u; i < numSec; ++i) {
        uint32_t vEnd = secs[i].VirtualAddress + (secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData);
        if (Rva >= secs[i].VirtualAddress && Rva < vEnd) {
            return static_cast<uint8_t*>(Base) + secs[i].PointerToRawData + (Rva - secs[i].VirtualAddress);
        }
    }
    return nullptr;
}

} // extern "C"
