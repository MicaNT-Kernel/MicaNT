/**
 * @file wow64cpu.cpp
 * @brief Sovereign Clean-Room Windows NT x64 Hardware WoW64 CPU Transition Layer
 *        (C:\Windows\System32\wow64cpu.dll, Milestone 65).
 *
 * Mapped below 4 GiB (0x78000000) inside every 32-bit WoW64 process's private uPml4[0].
 * Executes in native 64-bit Long Mode (CS=0x0033) immediately after 32-bit Compatibility Mode
 * (CS=0x0023) jumps through Heaven's Gate (`call *%fs:0xC0` -> `ljmp 0x33:Wow64CpuEntry64`),
 * switches RSP to the 64-bit stack (TEB64.StackBase), thunks <4 GiB 32-bit buffers/handles
 * through the 64-bit PML4[1] bounce window (0x80'00400000) into 64-bit ntdll.dll syscalls,
 * restores the 32-bit stack, and executes `lretq` (CS=0x0023) back to 32-bit Compatibility Mode!
 *
 * Freestanding ISO C++23. ZERO direct `syscall` instructions (imports strictly ntdll.dll IAT!).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/cc.hpp"

extern "C" {

struct UnicodeString64 {
    uint16_t length;
    uint16_t maximumLength;
    wchar_t* buffer;
};

struct ObjectAttributes64 {
    uint32_t         length;
    uint32_t         pad0;
    void*            rootDirectory;
    UnicodeString64* objectName;
    uint32_t         attributes;
    uint32_t         pad1;
    void*            securityDescriptor;
    void*            securityQualityOfService;
};

struct IoStatusBlock64 {
    uint64_t status;
    uint64_t information;
};

__declspec(dllimport) uint64_t NtTerminateProcess(void* proc, uint32_t exitCode) noexcept;
__declspec(dllimport) uint64_t NtClose(void* handle) noexcept;
__declspec(dllimport) uint64_t NtDeleteFile(ObjectAttributes64* objAttr) noexcept;
__declspec(dllimport) uint64_t NtCreateFile(
    void** fileHandle, uint32_t desiredAccess, ObjectAttributes64* objAttr,
    IoStatusBlock64* iosb, void* allocSize, uint32_t fileAttrs, uint32_t shareAccess,
    uint32_t createDisp, uint32_t createOpts, void* eaBuf, uint32_t eaLen
) noexcept;
__declspec(dllimport) uint64_t NtReadFile(
    void* fileHandle, void* ev, void* apc, void* apcCtx, IoStatusBlock64* iosb,
    void* buf, uint32_t len, void* byteOff, uint32_t* key
) noexcept;
__declspec(dllimport) uint64_t NtWriteFile(
    void* fileHandle, void* ev, void* apc, void* apcCtx, IoStatusBlock64* iosb,
    const void* buf, uint32_t len, void* byteOff, uint32_t* key
) noexcept;
__declspec(dllimport) uint64_t NtFlushBuffersFile(void* fileHandle) noexcept;
__declspec(dllimport) uint64_t NtSetFilePointerMica(micant::abi::MicaSetFilePointerReq* req) noexcept;
__declspec(dllimport) uint64_t NtDelayExecution(uint32_t alertable, uint64_t delayMs) noexcept;
__declspec(dllimport) uint64_t NtQueryPerformanceCounter(uint64_t* outCounter, uint64_t* outFreq) noexcept;
__declspec(dllimport) uint64_t NtQueryInformationProcess(void* proc, uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen) noexcept;
__declspec(dllimport) uint64_t NtDeviceIoControlFile(void* reqStruct) noexcept;
__declspec(dllimport) uint64_t NtCreateEvent(void** outH, uint32_t access, ObjectAttributes64* oa, uint32_t eventType, uint32_t initState) noexcept;
__declspec(dllimport) uint64_t NtSetEvent(void* h, int32_t* prevState) noexcept;
__declspec(dllimport) uint64_t NtWaitForSingleObject(void* h, bool alertable, uint64_t* timeoutMs) noexcept;
__declspec(dllimport) uint32_t LdrResolveApiSetNameMica(const char* contractName, char* outHostDll, uint32_t outCap) noexcept;
__declspec(dllimport) uint64_t NtQueryWow64Telemetry(micant::abi::MicaWow64Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtWow64MemoryControl(micant::abi::MicaWow64MemReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtWow64FsRedirControl(uint32_t action, uint64_t newVal, uint64_t* outPrev) noexcept;

static inline void copyBytes(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static inline void zeroBytes(void* dst, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = 0u;
}

static inline uint32_t mapNtStatusToWin32(uint64_t st) noexcept {
    uint32_t s = static_cast<uint32_t>(st);
    if (s == 0u) return 0u;
    if (s == 0xC0000034u || s == 0xC000000Fu) return 2u;   // ERROR_FILE_NOT_FOUND
    if (s == 0xC000003Au) return 3u;                       // ERROR_PATH_NOT_FOUND
    if (s == 0xC0000022u) return 5u;                       // ERROR_ACCESS_DENIED
    if (s == 0xC0000008u) return 6u;                       // ERROR_INVALID_HANDLE
    if (s == 0xC000000Du) return 87u;                      // ERROR_INVALID_PARAMETER
    if (s == 0xC0000005u) return 998u;                     // ERROR_NOACCESS
    return 1u;
}

static inline uint8_t* getBounce64() noexcept {
    return reinterpret_cast<uint8_t*>(micant::abi::WOW64_BOUNCE64_VA);
}

static inline void* thunkHandle32To64(uint64_t rawH) noexcept {
    uint32_t h32 = static_cast<uint32_t>(rawH);
    if (h32 == 0xFFFFFFFFu) return reinterpret_cast<void*>(~0ULL);
    if (h32 == 0xFFFFFFFEu) return reinterpret_cast<void*>(~1ULL);
    return reinterpret_cast<void*>(static_cast<uint64_t>(h32));
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

__declspec(dllexport) uint64_t Wow64SystemServiceEx(micant::abi::MicaWow64CallFrame* f) noexcept {
    if (!f) return 0xC000000DULL;
    f->result    = 0ULL;
    f->lastError = 0u;
    uint8_t* bounce = getBounce64();

    switch (f->op) {
        case micant::abi::WOW64_OP_TERMINATE_PROCESS: {
            (void)NtTerminateProcess(reinterpret_cast<void*>(~0ULL), static_cast<uint32_t>(f->arg0));
            return 0ULL;
        }
        case micant::abi::WOW64_OP_WRITE_FILE: {
            void* hFile = thunkHandle32To64(f->arg0);
            const uint8_t* src32 = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg1)));
            uint32_t totalLen = static_cast<uint32_t>(f->arg2);
            auto* outW32 = reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg3)));
            if (!src32 && totalLen > 0u) { f->lastError = 87u; return 0ULL; }
            uint32_t writtenTotal = 0u;
            uint32_t offset = 0u;
            do {
                uint32_t chunk = totalLen - offset;
                if (chunk > 32768u) chunk = 32768u;
                if (chunk > 0u) copyBytes(bounce, src32 + offset, chunk);
                IoStatusBlock64 iosb{};
                uint64_t st = NtWriteFile(hFile, nullptr, nullptr, nullptr, &iosb, bounce, chunk, nullptr, nullptr);
                if (st != 0ULL) {
                    f->lastError = mapNtStatusToWin32(st);
                    if (outW32) *outW32 = writtenTotal;
                    f->result = 0ULL;
                    return 0ULL;
                }
                uint32_t w = static_cast<uint32_t>(iosb.information);
                writtenTotal += w;
                offset += chunk;
                if (w < chunk) break;
            } while (offset < totalLen);
            if (outW32) *outW32 = writtenTotal;
            f->result = 1ULL;
            return 1ULL;
        }
        case micant::abi::WOW64_OP_READ_FILE: {
            void* hFile = thunkHandle32To64(f->arg0);
            uint8_t* dst32 = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg1)));
            uint32_t totalLen = static_cast<uint32_t>(f->arg2);
            auto* outR32 = reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg3)));
            if (!dst32 && totalLen > 0u) { f->lastError = 87u; return 0ULL; }
            uint32_t readTotal = 0u;
            uint32_t chunk = (totalLen > 32768u) ? 32768u : totalLen;
            IoStatusBlock64 iosb{};
            uint64_t st = NtReadFile(hFile, nullptr, nullptr, nullptr, &iosb, bounce, chunk, nullptr, nullptr);
            if (st != 0ULL && static_cast<uint32_t>(st) != 0x80000005u) {
                f->lastError = mapNtStatusToWin32(st);
                if (outR32) *outR32 = 0u;
                f->result = 0ULL;
                return 0ULL;
            }
            readTotal = static_cast<uint32_t>(iosb.information);
            if (readTotal > totalLen) readTotal = totalLen;
            if (readTotal > 0u) copyBytes(dst32, bounce, readTotal);
            if (outR32) *outR32 = readTotal;
            f->result = 1ULL;
            return 1ULL;
        }
        case micant::abi::WOW64_OP_CREATE_FILE_W: {
            const uint16_t* path32 = reinterpret_cast<const uint16_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0)));
            uint32_t desiredAccess = static_cast<uint32_t>(f->arg1);
            uint32_t createDisp    = static_cast<uint32_t>(f->arg2);
            uint32_t flagsAttrs    = static_cast<uint32_t>(f->arg3);
            if (!path32) { f->lastError = 87u; f->result = 0xFFFFFFFFULL; return 0xFFFFFFFFULL; }
            auto* wBounce = reinterpret_cast<wchar_t*>(bounce);
            size_t len = 0u;
            while (len < 255u && path32[len] != 0u) {
                wBounce[len] = static_cast<wchar_t>(path32[len]);
                ++len;
            }
            wBounce[len] = L'\0';
            UnicodeString64 us{ static_cast<uint16_t>(len * 2u), static_cast<uint16_t>((len + 1u) * 2u), wBounce };
            ObjectAttributes64 oa{};
            oa.length = sizeof(oa);
            oa.objectName = &us;
            IoStatusBlock64 iosb{};
            void* hOut = nullptr;
            uint64_t st = NtCreateFile(&hOut, desiredAccess, &oa, &iosb, nullptr, flagsAttrs, 0u, createDisp, 0u, nullptr, 0u);
            if (st != 0ULL || !hOut) {
                f->lastError = mapNtStatusToWin32(st);
                f->result = 0xFFFFFFFFULL;
                return 0xFFFFFFFFULL;
            }
            f->result = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hOut));
            return f->result;
        }
        case micant::abi::WOW64_OP_CLOSE_HANDLE: {
            uint64_t st = NtClose(thunkHandle32To64(f->arg0));
            f->lastError = mapNtStatusToWin32(st);
            f->result = (st == 0ULL) ? 1ULL : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_DELETE_FILE_W: {
            const uint16_t* path32 = reinterpret_cast<const uint16_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0)));
            if (!path32) { f->lastError = 87u; return 0ULL; }
            auto* wBounce = reinterpret_cast<wchar_t*>(bounce);
            size_t len = 0u;
            while (len < 255u && path32[len] != 0u) {
                wBounce[len] = static_cast<wchar_t>(path32[len]);
                ++len;
            }
            wBounce[len] = L'\0';
            UnicodeString64 us{ static_cast<uint16_t>(len * 2u), static_cast<uint16_t>((len + 1u) * 2u), wBounce };
            ObjectAttributes64 oa{};
            oa.length = sizeof(oa);
            oa.objectName = &us;
            uint64_t st = NtDeleteFile(&oa);
            f->lastError = mapNtStatusToWin32(st);
            f->result = (st == 0ULL) ? 1ULL : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_SET_FILE_POINTER: {
            auto* req = reinterpret_cast<micant::abi::MicaSetFilePointerReq*>(bounce);
            zeroBytes(req, sizeof(*req));
            req->fileHandle     = static_cast<uint64_t>(static_cast<uint32_t>(f->arg0));
            req->distanceToMove = static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(f->arg1)));
            req->moveMethod     = static_cast<uint32_t>(f->arg2);
            uint64_t st = NtSetFilePointerMica(req);
            if (st != 0ULL) {
                f->lastError = mapNtStatusToWin32(st);
                f->result = 0xFFFFFFFFULL;
                return 0xFFFFFFFFULL;
            }
            f->result = req->outNewPosition;
            return f->result;
        }
        case micant::abi::WOW64_OP_FLUSH_FILE: {
            uint64_t st = NtFlushBuffersFile(thunkHandle32To64(f->arg0));
            f->lastError = mapNtStatusToWin32(st);
            f->result = (st == 0ULL) ? 1ULL : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_VIRTUAL_ALLOC: {
            auto* req = reinterpret_cast<micant::abi::MicaWow64MemReq*>(bounce);
            zeroBytes(req, sizeof(*req));
            req->action    = micant::abi::WOW64_MEM_ALLOC;
            req->addr32    = static_cast<uint32_t>(f->arg0);
            req->size      = static_cast<uint32_t>(f->arg1);
            req->allocType = static_cast<uint32_t>(f->arg2);
            req->protect   = static_cast<uint32_t>(f->arg3);
            uint64_t st = NtWow64MemoryControl(req, sizeof(*req));
            if (st != 0ULL) { f->lastError = 8u; f->result = 0ULL; return 0ULL; }
            f->result = req->outBase32;
            return f->result;
        }
        case micant::abi::WOW64_OP_VIRTUAL_FREE: {
            auto* req = reinterpret_cast<micant::abi::MicaWow64MemReq*>(bounce);
            zeroBytes(req, sizeof(*req));
            req->action    = micant::abi::WOW64_MEM_FREE;
            req->addr32    = static_cast<uint32_t>(f->arg0);
            req->size      = static_cast<uint32_t>(f->arg1);
            req->allocType = static_cast<uint32_t>(f->arg2);
            uint64_t st = NtWow64MemoryControl(req, sizeof(*req));
            f->result = (st == 0ULL) ? 1ULL : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_VIRTUAL_PROTECT: {
            auto* req = reinterpret_cast<micant::abi::MicaWow64MemReq*>(bounce);
            zeroBytes(req, sizeof(*req));
            req->action  = micant::abi::WOW64_MEM_PROTECT;
            req->addr32  = static_cast<uint32_t>(f->arg0);
            req->size    = static_cast<uint32_t>(f->arg1);
            req->protect = static_cast<uint32_t>(f->arg2);
            uint64_t st = NtWow64MemoryControl(req, sizeof(*req));
            if (st == 0ULL && f->arg3 != 0ULL) {
                auto* outOld = reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg3)));
                *outOld = req->outOldProtect;
            }
            f->result = (st == 0ULL) ? 1ULL : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_VIRTUAL_QUERY: {
            auto* req = reinterpret_cast<micant::abi::MicaWow64MemReq*>(bounce);
            zeroBytes(req, sizeof(*req));
            req->action = micant::abi::WOW64_MEM_QUERY;
            req->addr32 = static_cast<uint32_t>(f->arg0);
            uint64_t st = NtWow64MemoryControl(req, sizeof(*req));
            if (st != 0ULL || f->arg1 == 0ULL) { f->result = 0ULL; return 0ULL; }
            auto* mbi32 = reinterpret_cast<micant::abi::MicaMemoryBasicInfo32*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg1)));
            mbi32->baseAddress       = req->outBase32;
            mbi32->allocationBase    = req->outBase32;
            mbi32->allocationProtect = req->outProtect;
            mbi32->regionSize        = req->outRegionSize;
            mbi32->state             = req->outState;
            mbi32->protect           = req->outProtect;
            mbi32->type              = req->outType;
            f->result = sizeof(micant::abi::MicaMemoryBasicInfo32);
            return f->result;
        }
        case micant::abi::WOW64_OP_SLEEP_EX: {
            uint64_t st = NtDelayExecution(static_cast<uint32_t>(f->arg1), static_cast<uint64_t>(static_cast<uint32_t>(f->arg0)));
            f->result = st;
            return f->result;
        }
        case micant::abi::WOW64_OP_QPC: {
            auto* bCtr  = reinterpret_cast<uint64_t*>(bounce);
            auto* bFreq = reinterpret_cast<uint64_t*>(bounce + 8u);
            *bCtr = 0ULL; *bFreq = 0ULL;
            uint64_t st = NtQueryPerformanceCounter(bCtr, bFreq);
            if (st == 0ULL) {
                if (f->arg0 != 0ULL) *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0))) = *bCtr;
                if (f->arg1 != 0ULL) *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg1))) = *bFreq;
                f->result = 1ULL;
            }
            return f->result;
        }
        case micant::abi::WOW64_OP_LOAD_LIBRARY_W: {
            const uint16_t* nameW = reinterpret_cast<const uint16_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0)));
            if (!nameW) { f->lastError = 87u; return 0ULL; }
            auto* req = reinterpret_cast<micant::abi::MicaWow64MemReq*>(bounce);
            zeroBytes(req, sizeof(*req));
            req->action = micant::abi::WOW64_MEM_LOAD_DLL32;
            size_t i = 0u;
            while (i + 1u < sizeof(req->dllName) && nameW[i] != 0u) {
                req->dllName[i] = (nameW[i] < 128u) ? static_cast<char>(nameW[i]) : '?';
                ++i;
            }
            req->dllName[i] = '\0';
            uint64_t st = NtWow64MemoryControl(req, sizeof(*req));
            f->result = (st == 0ULL) ? req->outBase32 : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_FS_REDIR_CTRL: {
            auto* bPrev = reinterpret_cast<uint64_t*>(bounce);
            *bPrev = 0ULL;
            uint64_t st = NtWow64FsRedirControl(static_cast<uint32_t>(f->arg0), f->arg1, bPrev);
            if (st != 0ULL) { f->lastError = mapNtStatusToWin32(st); f->result = ~0ULL; return f->result; }
            f->result = *bPrev;
            return f->result;
        }
        case micant::abi::WOW64_OP_IS_WOW64_PROC: {
            auto* bPeb32 = reinterpret_cast<uint64_t*>(bounce);
            *bPeb32 = 0ULL;
            uint64_t st = NtQueryInformationProcess(
                thunkHandle32To64(f->arg0),
                micant::abi::MICA_PROCESS_WOW64_INFORMATION,
                bPeb32, sizeof(*bPeb32), nullptr
            );
            if (st != 0ULL) { f->lastError = mapNtStatusToWin32(st); f->result = 0ULL; return 0ULL; }
            f->result = *bPeb32;
            return f->result;
        }
        case micant::abi::WOW64_OP_DEVICE_IO_CONTROL: {
            const char* devA = reinterpret_cast<const char*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0)));
            uint32_t ioctl   = static_cast<uint32_t>(f->arg1);
            const void* in32 = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg2)));
            uint32_t inLen   = static_cast<uint32_t>(f->arg3);
            void* out32      = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg4)));
            uint32_t outLen  = static_cast<uint32_t>(f->arg5);
            if (!devA || inLen > 4096u || outLen > 4096u) { f->result = ~0ULL; return f->result; }

            auto* req = reinterpret_cast<micant::abi::MicaDeviceIoControlReq*>(bounce);
            uint8_t* inBounce  = bounce + 256u;
            uint8_t* outBounce = bounce + 4352u;
            zeroBytes(req, sizeof(*req));
            for (size_t i = 0; devA[i] && i + 1u < sizeof(req->deviceName); ++i) req->deviceName[i] = devA[i];
            req->ioControlCode = ioctl;
            req->inputLength   = inLen;
            req->inputPtr      = (inLen > 0u && in32) ? reinterpret_cast<uint64_t>(inBounce) : 0ULL;
            req->outputLength  = outLen;
            req->outputPtr     = (outLen > 0u && out32) ? reinterpret_cast<uint64_t>(outBounce) : 0ULL;
            if (inLen > 0u && in32) copyBytes(inBounce, in32, inLen);
            if (outLen > 0u) zeroBytes(outBounce, outLen);

            uint64_t st = NtDeviceIoControlFile(req);
            if (st != 0ULL) {
                f->lastError = mapNtStatusToWin32(st);
                f->result = ~0ULL;
                return f->result;
            }
            uint32_t retBytes = req->outBytesReturned;
            if (retBytes > outLen) retBytes = outLen;
            if (retBytes > 0u && out32) copyBytes(out32, outBounce, retBytes);
            f->result = retBytes;
            return f->result;
        }
        case micant::abi::WOW64_OP_RESOLVE_APISET: {
            const char* nameA = reinterpret_cast<const char*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0)));
            char* outHost32   = reinterpret_cast<char*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg1)));
            uint32_t cap      = static_cast<uint32_t>(f->arg2);
            if (!nameA || !outHost32 || cap < 8u || cap > 256u) return 0ULL;
            char* hostB = reinterpret_cast<char*>(bounce);
            zeroBytes(hostB, cap);
            uint32_t ok = LdrResolveApiSetNameMica(nameA, hostB, cap);
            if (ok) copyBytes(outHost32, hostB, cap);
            f->result = ok;
            return ok;
        }
        case micant::abi::WOW64_OP_CREATE_EVENT_W: {
            void* hEv = nullptr;
            uint64_t st = NtCreateEvent(&hEv, 0x1F0003u, nullptr, (f->arg0 != 0ULL) ? 0u : 1u, (f->arg1 != 0ULL) ? 1u : 0u);
            f->result = (st == 0ULL && hEv) ? reinterpret_cast<uintptr_t>(hEv) : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_SET_EVENT: {
            uint64_t st = NtSetEvent(thunkHandle32To64(f->arg0), nullptr);
            f->result = (st == 0ULL) ? 1ULL : 0ULL;
            return f->result;
        }
        case micant::abi::WOW64_OP_WAIT_SINGLE: {
            uint64_t ms = static_cast<uint32_t>(f->arg1);
            f->result = NtWaitForSingleObject(thunkHandle32To64(f->arg0), false, &ms);
            return f->result;
        }
        case micant::abi::WOW64_OP_QUERY_TELEMETRY: {
            auto* bTel = reinterpret_cast<micant::abi::MicaWow64Telemetry*>(bounce);
            zeroBytes(bTel, sizeof(*bTel));
            uint64_t st = NtQueryWow64Telemetry(bTel, sizeof(*bTel));
            if (st == 0ULL && f->arg0 != 0ULL) {
                copyBytes(reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(f->arg0))), bTel, sizeof(*bTel));
                f->result = 1ULL;
            }
            return f->result;
        }
        default:
            f->lastError = 120u; // ERROR_CALL_NOT_IMPLEMENTED
            return 0ULL;
    }
}

/**
 * @brief Authentic Heaven's Gate 64-bit Landing Pad (CS=0x0033)!
 *        Reached from 32-bit Compatibility Mode (`call *%fs:0xC0` -> `ljmp 0x33:Wow64CpuEntry64`):
 *          - ECX = 32-bit pointer to MicaWow64CallFrame
 *          - ESP = 32-bit stack pointer with 4-byte return EIP at [ESP]
 *        Switches RSP to 64-bit TEB64.StackBase, runs Wow64SystemServiceEx(frame),
 *        restores 32-bit ESP, and transitions back to CS=0x0023 via `lretq`!
 */
__declspec(dllexport) __attribute__((naked)) void Wow64CpuEntry64() noexcept {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movl %%esp, %%r12d\n\t"      // Save zero-extended 32-bit ESP in R12
        "movl %%ecx, %%ecx\n\t"       // Zero-extend 32-bit frame* into RCX (arg1)
        "movq %%gs:0x08, %%rsp\n\t"   // Switch to native 64-bit stack (TEB64.StackBase)
        "andq $-16, %%rsp\n\t"        // Enforce 16-byte stack alignment
        "pushq %%r12\n\t"             // Save 32-bit ESP on 64-bit stack
        "pushq %%r13\n\t"             // Keep 16-byte alignment before 32B shadow space
        "subq $32, %%rsp\n\t"         // Win64 ABI 32-byte home space
        "callq Wow64SystemServiceEx\n\t"
        "addq $32, %%rsp\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "movq %%r12, %%rsp\n\t"       // Restore 32-bit ESP ([RSP] = 32-bit return EIP)
        "movl (%%rsp), %%edx\n\t"     // Load zero-extended 32-bit return EIP into RDX
        "addq $4, %%rsp\n\t"          // Pop 4-byte 32-bit return address
        "pushq $0x0023\n\t"           // Push SELECTOR_UCODE32 (32-bit Compatibility Mode CS!)
        "pushq %%rdx\n\t"             // Push 32-bit return EIP
        ".byte 0x48, 0xCB\n\t"        // lretq -> hardware return to CS=0x0023!
        ::: "memory"
    );
#endif
}

} // extern "C"
