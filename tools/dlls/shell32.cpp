/**
 * @file shell32.cpp
 * @brief Sovereign Windows Shell API DLL (shell32.dll) for MicaNT System32 (Milestone 60).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through kernel32.dll + ole32.dll IAT!
 *
 * Implements authentic Win32 Shell APIs:
 *   - CommandLineToArgvW (exact Windows quote/backslash rules, single LocalAlloc block)
 *   - SHGetFolderPathW / SHGetFolderPathA (canonical Windows CSIDL paths)
 *   - SHGetKnownFolderPath (canonical 128-bit FOLDERID GUIDs, CoTaskMemAlloc-backed)
 *   - ShellExecuteW / ShellExecuteA / ShellExecuteExW / ShellExecuteExA (real CreateProcessW!)
 *   - SHFileOperationW / SHFileOperationA (FO_MOVE / FO_COPY / FO_DELETE / FO_RENAME on live NTFS/Ext4)
 */

#include <cstdint>
#include <cstddef>

extern "C" {

struct ShProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*   LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void*   CoTaskMemAlloc(size_t cb) noexcept;
__declspec(dllimport) int32_t IsEqualGUID(const void* rguid1, const void* rguid2) noexcept;
__declspec(dllimport) int32_t CreateProcessW(
    const wchar_t* lpApplicationName, wchar_t* lpCommandLine,
    void* lpProcessAttributes, void* lpThreadAttributes,
    int32_t bInheritHandles, uint32_t dwCreationFlags,
    void* lpEnvironment, const wchar_t* lpCurrentDirectory,
    void* lpStartupInfo, ShProcessInfo* lpProcessInformation
) noexcept;
__declspec(dllimport) int32_t CloseHandle(void* hObject) noexcept;
__declspec(dllimport) int32_t CopyFileW(const wchar_t* lpExistingFileName, const wchar_t* lpNewFileName, int32_t bFailIfExists) noexcept;
__declspec(dllimport) int32_t DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t MoveFileW(const wchar_t* lpExistingFileName, const wchar_t* lpNewFileName) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

namespace {

struct ShGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};

struct ShellExecuteInfoW {
    uint32_t       cbSize;
    uint32_t       fMask;
    void*          hwnd;
    const wchar_t* lpVerb;
    const wchar_t* lpFile;
    const wchar_t* lpParameters;
    const wchar_t* lpDirectory;
    int32_t        nShow;
    uint32_t       pad0;
    void*          hInstApp;
    void*          lpIDList;
    const wchar_t* lpClass;
    void*          hkeyClass;
    uint32_t       dwHotKey;
    uint32_t       pad1;
    void*          hIconOrMonitor;
    void*          hProcess;
};

struct ShellExecuteInfoA {
    uint32_t    cbSize;
    uint32_t    fMask;
    void*       hwnd;
    const char* lpVerb;
    const char* lpFile;
    const char* lpParameters;
    const char* lpDirectory;
    int32_t     nShow;
    uint32_t    pad0;
    void*       hInstApp;
    void*       lpIDList;
    const char* lpClass;
    void*       hkeyClass;
    uint32_t    dwHotKey;
    uint32_t    pad1;
    void*       hIconOrMonitor;
    void*       hProcess;
};

struct ShFileOpStructW {
    void*          hwnd;
    uint32_t       wFunc;
    uint32_t       pad0;
    const wchar_t* pFrom;
    const wchar_t* pTo;
    uint16_t       fFlags;
    uint16_t       pad1;
    int32_t        fAnyOperationsAborted;
    void*          hNameMappings;
    const wchar_t* lpszProgressTitle;
};

struct ShFileOpStructA {
    void*       hwnd;
    uint32_t    wFunc;
    uint32_t    pad0;
    const char* pFrom;
    const char* pTo;
    uint16_t    fFlags;
    uint16_t    pad1;
    int32_t     fAnyOperationsAborted;
    void*       hNameMappings;
    const char* lpszProgressTitle;
};

static constexpr uint32_t SH_FO_MOVE   = 1u;
static constexpr uint32_t SH_FO_COPY   = 2u;
static constexpr uint32_t SH_FO_DELETE = 3u;
static constexpr uint32_t SH_FO_RENAME = 4u;
static constexpr uint32_t SEE_MASK_NOCLOSEPROCESS_FLAG = 0x00000040u;

static constexpr ShGuid FOLDERID_WINDOWS_VAL = {
    0xF38BF404u, 0x1D43u, 0x42F2u, {0x93u, 0x05u, 0x67u, 0xDEu, 0x0Bu, 0x28u, 0xFCu, 0x23u}
};
static constexpr ShGuid FOLDERID_SYSTEM_VAL = {
    0x1AC14E77u, 0x02E7u, 0x4E5Du, {0xB7u, 0x44u, 0x2Eu, 0xB1u, 0xAEu, 0x51u, 0x98u, 0xB7u}
};
static constexpr ShGuid FOLDERID_PROFILE_VAL = {
    0x5E6C858Fu, 0x0E22u, 0x4760u, {0x9Au, 0xFEu, 0xEAu, 0x33u, 0x17u, 0xB6u, 0x71u, 0x73u}
};
static constexpr ShGuid FOLDERID_DESKTOP_VAL = {
    0xB4BFCC3Au, 0xDB2Cu, 0x424Cu, {0xB0u, 0x29u, 0x7Fu, 0xE9u, 0x9Au, 0x87u, 0xC6u, 0x41u}
};
static constexpr ShGuid FOLDERID_DOCUMENTS_VAL = {
    0xFDD39AD0u, 0x238Fu, 0x46AFu, {0xADu, 0xB4u, 0x6Cu, 0x85u, 0x48u, 0x03u, 0x69u, 0xC7u}
};
static constexpr ShGuid FOLDERID_ROAMINGAPPDATA_VAL = {
    0x3EB685DBu, 0x65F9u, 0x4CF6u, {0xA0u, 0x3Au, 0xE3u, 0xEFu, 0x65u, 0x72u, 0x9Fu, 0x3Du}
};

static size_t shWcsLen(const wchar_t* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) ++n;
    return n;
}

static void shAsciiToWide(const char* src, wchar_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(src[i]));
            ++i;
        }
    }
    dst[i] = 0;
}

static const wchar_t* shResolveCsidlPath(int csidl) noexcept {
    switch (csidl & 0x00FF) {
        case 0x0024: return L"C:\\Windows";
        case 0x0025: return L"C:\\Windows\\System32";
        case 0x0028: return L"C:\\Users\\Administrator";
        case 0x0010: return L"C:\\Users\\Administrator\\Desktop";
        case 0x0005: return L"C:\\Users\\Administrator\\Documents";
        case 0x001A: return L"C:\\Users\\Administrator\\AppData\\Roaming";
        case 0x001C: return L"C:\\Users\\Administrator\\AppData\\Local";
        case 0x0026: return L"C:\\Program Files";
        case 0x002B: return L"C:\\MicaNT";
        default:     return nullptr;
    }
}

static bool shBuildExecPaths(
    const wchar_t* lpFile,
    const wchar_t* lpParameters,
    wchar_t* appPathOut,
    size_t appCap,
    wchar_t* cmdLineOut,
    size_t cmdCap
) noexcept {
    if (!lpFile || !lpFile[0]) return false;
    bool hasSlashOrColon = false;
    for (size_t i = 0u; lpFile[i]; ++i) {
        if (lpFile[i] == L'\\' || lpFile[i] == L'/' || lpFile[i] == L':') {
            hasSlashOrColon = true;
            break;
        }
    }
    size_t pos = 0u;
    if (!hasSlashOrColon) {
        const wchar_t* pfx = L"C:\\Windows\\System32\\";
        for (size_t i = 0u; pfx[i] && pos + 1u < appCap; ++i) appPathOut[pos++] = pfx[i];
    }
    for (size_t i = 0u; lpFile[i] && pos + 1u < appCap; ++i) appPathOut[pos++] = lpFile[i];
    appPathOut[pos] = 0;

    size_t cpos = 0u;
    for (size_t i = 0u; appPathOut[i] && cpos + 1u < cmdCap; ++i) cmdLineOut[cpos++] = appPathOut[i];
    if (lpParameters && lpParameters[0] && cpos + 2u < cmdCap) {
        cmdLineOut[cpos++] = L' ';
        for (size_t i = 0u; lpParameters[i] && cpos + 1u < cmdCap; ++i) cmdLineOut[cpos++] = lpParameters[i];
    }
    cmdLineOut[cpos] = 0;
    return true;
}

// Pass 1 counts argv & chars; Pass 2 fills argv pointers & string buffer identically!
static void shParseCmdLineW(
    const wchar_t* cmd,
    int* outArgc,
    size_t* outTotalChars,
    wchar_t** argvOut,
    wchar_t* strOut
) noexcept {
    int argc = 0;
    size_t chars = 0u;
    const wchar_t* p = cmd;

    // Skip leading spaces/tabs
    while (*p == L' ' || *p == L'\t') ++p;

    while (*p != 0) {
        if (argvOut && strOut) argvOut[argc] = strOut + chars;
        ++argc;

        bool inQuotes = false;
        while (*p != 0) {
            if (!inQuotes && (*p == L' ' || *p == L'\t')) break;

            if (*p == L'\\') {
                size_t bsCount = 0u;
                while (*p == L'\\') { ++bsCount; ++p; }
                if (*p == L'"') {
                    size_t emitBs = bsCount / 2u;
                    for (size_t k = 0u; k < emitBs; ++k) {
                        if (strOut) strOut[chars] = L'\\';
                        ++chars;
                    }
                    if ((bsCount & 1u) != 0u) {
                        if (strOut) strOut[chars] = L'"';
                        ++chars;
                        ++p;
                    } else {
                        // Even backslashes before quote: quote toggles quote state
                        if (inQuotes && p[1] == L'"') {
                            if (strOut) strOut[chars] = L'"';
                            ++chars;
                            p += 2;
                        } else {
                            inQuotes = !inQuotes;
                            ++p;
                        }
                    }
                } else {
                    for (size_t k = 0u; k < bsCount; ++k) {
                        if (strOut) strOut[chars] = L'\\';
                        ++chars;
                    }
                }
            } else if (*p == L'"') {
                if (inQuotes && p[1] == L'"') {
                    if (strOut) strOut[chars] = L'"';
                    ++chars;
                    p += 2;
                } else {
                    inQuotes = !inQuotes;
                    ++p;
                }
            } else {
                if (strOut) strOut[chars] = *p;
                ++chars;
                ++p;
            }
        }
        if (strOut) strOut[chars] = 0;
        ++chars;
        while (*p == L' ' || *p == L'\t') ++p;
    }

    if (argvOut) argvOut[argc] = nullptr;
    if (outArgc) *outArgc = argc;
    if (outTotalChars) *outTotalChars = chars;
}

} // namespace

__declspec(dllexport) wchar_t** CommandLineToArgvW(const wchar_t* lpCmdLine, int* pNumArgs) noexcept {
    if (!pNumArgs) return nullptr;
    *pNumArgs = 0;
    const wchar_t* src = (lpCmdLine && lpCmdLine[0]) ? lpCmdLine : L"app.exe";

    int argc = 0;
    size_t totalChars = 0u;
    shParseCmdLineW(src, &argc, &totalChars, nullptr, nullptr);

    size_t ptrBytes = (static_cast<size_t>(argc) + 1u) * sizeof(wchar_t*);
    size_t strBytes = (totalChars + 1u) * sizeof(wchar_t);
    auto* block = static_cast<uint8_t*>(LocalAlloc(0x0040u /*LMEM_ZEROINIT*/, ptrBytes + strBytes));
    if (!block) return nullptr;

    auto** argv = reinterpret_cast<wchar_t**>(block);
    auto* strBuf = reinterpret_cast<wchar_t*>(block + ptrBytes);
    shParseCmdLineW(src, &argc, &totalChars, argv, strBuf);
    *pNumArgs = argc;
    return argv;
}

__declspec(dllexport) int SHGetFolderPathW(
    void* /*hwnd*/,
    int csidl,
    void* /*hToken*/,
    unsigned long /*dwFlags*/,
    wchar_t* pszPath
) noexcept {
    if (!pszPath) return static_cast<int>(0x80070057u); // E_INVALIDARG
    const wchar_t* path = shResolveCsidlPath(csidl);
    if (!path) return static_cast<int>(0x80070057u);
    size_t i = 0u;
    while (path[i] && i + 1u < 260u) {
        pszPath[i] = path[i];
        ++i;
    }
    pszPath[i] = 0;
    return 0; // S_OK
}

__declspec(dllexport) int SHGetFolderPathA(
    void* hwnd,
    int csidl,
    void* hToken,
    unsigned long dwFlags,
    char* pszPath
) noexcept {
    if (!pszPath) return static_cast<int>(0x80070057u);
    wchar_t wbuf[260]{};
    int hr = SHGetFolderPathW(hwnd, csidl, hToken, dwFlags, wbuf);
    if (hr < 0) return hr;
    size_t i = 0u;
    while (wbuf[i] && i + 1u < 260u) {
        pszPath[i] = (wbuf[i] < 128) ? static_cast<char>(wbuf[i]) : '?';
        ++i;
    }
    pszPath[i] = '\0';
    return 0;
}

__declspec(dllexport) int SHGetKnownFolderPath(
    const void* rfid,
    unsigned long /*dwFlags*/,
    void* /*hToken*/,
    wchar_t** ppszPath
) noexcept {
    if (!rfid || !ppszPath) return static_cast<int>(0x80070057u);
    *ppszPath = nullptr;
    const wchar_t* path = nullptr;
    if (IsEqualGUID(rfid, &FOLDERID_WINDOWS_VAL))             path = L"C:\\Windows";
    else if (IsEqualGUID(rfid, &FOLDERID_SYSTEM_VAL))         path = L"C:\\Windows\\System32";
    else if (IsEqualGUID(rfid, &FOLDERID_PROFILE_VAL))        path = L"C:\\Users\\Administrator";
    else if (IsEqualGUID(rfid, &FOLDERID_DESKTOP_VAL))        path = L"C:\\Users\\Administrator\\Desktop";
    else if (IsEqualGUID(rfid, &FOLDERID_DOCUMENTS_VAL))      path = L"C:\\Users\\Administrator\\Documents";
    else if (IsEqualGUID(rfid, &FOLDERID_ROAMINGAPPDATA_VAL)) path = L"C:\\Users\\Administrator\\AppData\\Roaming";
    if (!path) return static_cast<int>(0x80070002u); // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)

    size_t len = shWcsLen(path);
    auto* mem = static_cast<wchar_t*>(CoTaskMemAlloc((len + 1u) * sizeof(wchar_t)));
    if (!mem) return static_cast<int>(0x8007000Eu); // E_OUTOFMEMORY
    for (size_t i = 0u; i <= len; ++i) mem[i] = path[i];
    *ppszPath = mem;
    return 0; // S_OK
}

__declspec(dllexport) bool ShellExecuteExW(void* pExecInfoRaw) noexcept {
    auto* sei = static_cast<ShellExecuteInfoW*>(pExecInfoRaw);
    if (!sei || !sei->lpFile) return false;
    sei->hProcess = nullptr;
    sei->hInstApp = reinterpret_cast<void*>(2);

    wchar_t appPath[260]{};
    wchar_t cmdLine[512]{};
    if (!shBuildExecPaths(sei->lpFile, sei->lpParameters, appPath, 260u, cmdLine, 512u)) return false;

    ShProcessInfo pi{};
    if (!CreateProcessW(appPath, cmdLine, nullptr, nullptr, 0, 0u, nullptr, sei->lpDirectory, nullptr, &pi)) {
        sei->hInstApp = reinterpret_cast<void*>(2); // ERROR_FILE_NOT_FOUND
        return false;
    }
    if ((sei->fMask & SEE_MASK_NOCLOSEPROCESS_FLAG) != 0u) {
        sei->hProcess = pi.hProcess;
    } else if (pi.hProcess) {
        CloseHandle(pi.hProcess);
    }
    if (pi.hThread) CloseHandle(pi.hThread);
    sei->hInstApp = reinterpret_cast<void*>(42); // > 32 = Win32 success!
    return true;
}

__declspec(dllexport) bool ShellExecuteExA(void* pExecInfoRaw) noexcept {
    auto* seiA = static_cast<ShellExecuteInfoA*>(pExecInfoRaw);
    if (!seiA || !seiA->lpFile) return false;
    wchar_t wFile[260]{}, wParams[260]{}, wDir[260]{};
    shAsciiToWide(seiA->lpFile, wFile, 260u);
    shAsciiToWide(seiA->lpParameters, wParams, 260u);
    shAsciiToWide(seiA->lpDirectory, wDir, 260u);

    ShellExecuteInfoW seiW{};
    seiW.cbSize       = sizeof(ShellExecuteInfoW);
    seiW.fMask        = seiA->fMask;
    seiW.hwnd         = seiA->hwnd;
    seiW.lpFile       = wFile;
    seiW.lpParameters = seiA->lpParameters ? wParams : nullptr;
    seiW.lpDirectory  = seiA->lpDirectory ? wDir : nullptr;
    seiW.nShow        = seiA->nShow;
    bool ok = ShellExecuteExW(&seiW);
    seiA->hInstApp = seiW.hInstApp;
    seiA->hProcess = seiW.hProcess;
    return ok;
}

__declspec(dllexport) void* ShellExecuteW(
    void* hwnd,
    const wchar_t* lpOperation,
    const wchar_t* lpFile,
    const wchar_t* lpParameters,
    const wchar_t* lpDirectory,
    int nShowCmd
) noexcept {
    ShellExecuteInfoW sei{};
    sei.cbSize       = sizeof(ShellExecuteInfoW);
    sei.fMask        = 0u;
    sei.hwnd         = hwnd;
    sei.lpVerb       = lpOperation;
    sei.lpFile       = lpFile;
    sei.lpParameters = lpParameters;
    sei.lpDirectory  = lpDirectory;
    sei.nShow        = nShowCmd;
    (void)ShellExecuteExW(&sei);
    return sei.hInstApp;
}

__declspec(dllexport) void* ShellExecuteA(
    void* hwnd,
    const char* lpOperation,
    const char* lpFile,
    const char* lpParameters,
    const char* lpDirectory,
    int nShowCmd
) noexcept {
    wchar_t wOp[64]{}, wFile[260]{}, wParams[260]{}, wDir[260]{};
    shAsciiToWide(lpOperation, wOp, 64u);
    shAsciiToWide(lpFile, wFile, 260u);
    shAsciiToWide(lpParameters, wParams, 260u);
    shAsciiToWide(lpDirectory, wDir, 260u);
    return ShellExecuteW(
        hwnd,
        lpOperation ? wOp : nullptr,
        lpFile ? wFile : nullptr,
        lpParameters ? wParams : nullptr,
        lpDirectory ? wDir : nullptr,
        nShowCmd
    );
}

__declspec(dllexport) void* SHBrowseForFolderA(void*) noexcept { return nullptr; }
__declspec(dllexport) void* SHBrowseForFolderW(void*) noexcept { return nullptr; }

__declspec(dllexport) int SHFileOperationW(void* lpFileOpRaw) noexcept {
    auto* op = static_cast<ShFileOpStructW*>(lpFileOpRaw);
    if (!op || !op->pFrom || !op->pFrom[0]) return 87; // ERROR_INVALID_PARAMETER
    op->fAnyOperationsAborted = 0;

    int32_t ok = 0;
    switch (op->wFunc) {
        case SH_FO_COPY:
            if (!op->pTo || !op->pTo[0]) return 87;
            ok = CopyFileW(op->pFrom, op->pTo, 0);
            break;
        case SH_FO_DELETE:
            ok = DeleteFileW(op->pFrom);
            break;
        case SH_FO_MOVE:
        case SH_FO_RENAME:
            if (!op->pTo || !op->pTo[0]) return 87;
            ok = MoveFileW(op->pFrom, op->pTo);
            break;
        default:
            return 87;
    }
    if (ok) return 0;
    uint32_t err = GetLastError();
    return err ? static_cast<int>(err) : 1;
}

__declspec(dllexport) int SHFileOperationA(void* lpFileOpRaw) noexcept {
    auto* opA = static_cast<ShFileOpStructA*>(lpFileOpRaw);
    if (!opA || !opA->pFrom || !opA->pFrom[0]) return 87;
    wchar_t wFrom[262]{}, wTo[262]{};
    shAsciiToWide(opA->pFrom, wFrom, 260u);
    if (opA->pTo) shAsciiToWide(opA->pTo, wTo, 260u);

    ShFileOpStructW opW{};
    opW.hwnd   = opA->hwnd;
    opW.wFunc  = opA->wFunc;
    opW.pFrom  = wFrom;
    opW.pTo    = opA->pTo ? wTo : nullptr;
    opW.fFlags = opA->fFlags;
    int rc = SHFileOperationW(&opW);
    opA->fAnyOperationsAborted = opW.fAnyOperationsAborted;
    return rc;
}

} // extern "C"
