/**
 * @file ntdll.cpp
 * @brief Sovereign NT Layer DLL (ntdll.dll) for MicaNT System32.
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * Sole Ring 3 -> Ring 0 native syscall gateway for all Win32 subsystem DLLs
 * (kernel32.dll -> ntdll.dll -> KiSystemCall64Entry):
 *   0x01 = NtTerminateProcess
 *   0x08 = NtShutdownSystem
 *   0x0F = NtClose
 *   0x11 = NtQuerySystemInformation
 *   0x18 = NtAllocateVirtualMemory
 *   0x1B = NtFreeVirtualMemory
 *   0x23 = NtQueryVirtualMemory
 *   0x24 = NtReadFile  (live NTFS 3.1 AHCI DMA)
 *   0x25 = NtWriteFile (console / file write)
 *   0x26 = NtIcmpSendEcho
 *   0x46 = NtYieldExecution
 *   0x52 = NtCreateFile (live NTFS 3.1 file open)
 *   0x80 = NtGdiGetVideoInfo
 *   0x81 = NtGdiPresentSurface
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/sched.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/io.hpp"

extern "C" {

// ============================================================================
// 0. Canonical NT Native Types & Freestanding Memory Primitives
// ============================================================================

struct UnicodeString {
    uint16_t length{0};
    uint16_t maximumLength{0};
    wchar_t* buffer{nullptr};
};

struct ObjectAttributes {
    uint32_t       length{0};
    void*          rootDirectory{nullptr};
    UnicodeString* objectName{nullptr};
    uint32_t       attributes{0};
    void*          securityDescriptor{nullptr};
    void*          securityQualityOfService{nullptr};
};

struct IoStatusBlock {
    uint64_t status{0};
    uint64_t information{0};
};

static constexpr uint64_t NT_STATUS_SUCCESS                 = 0x00000000ULL;
static constexpr uint64_t NT_STATUS_UNSUCCESSFUL            = 0xC0000001ULL;
static constexpr uint64_t NT_STATUS_INVALID_PARAMETER       = 0xC000000DULL;
static constexpr uint64_t NT_STATUS_NO_MEMORY               = 0xC0000017ULL;
static constexpr uint64_t NT_STATUS_OBJECT_NAME_NOT_FOUND   = 0xC0000034ULL;

// Low-level x86_64 fast syscall dispatcher (RAX=SSN, RDX=arg1, R8=arg2, R9=arg3)
static inline uint64_t NtSyscall3(
    uint64_t ssn,
    uint64_t arg1 = 0,
    uint64_t arg2 = 0,
    uint64_t arg3 = 0
) noexcept {
#if defined(__x86_64__)
    register uint64_t r_rax __asm__("rax") = ssn;
    register uint64_t r_rdx __asm__("rdx") = arg1;
    register uint64_t r_r8  __asm__("r8")  = arg2;
    register uint64_t r_r9  __asm__("r9")  = arg3;
    __asm__ __volatile__(
        "syscall"
        : "+r"(r_rax)
        : "r"(r_rdx), "r"(r_r8), "r"(r_r9)
        : "rcx", "r11", "memory"
    );
    return r_rax;
#else
    (void)ssn; (void)arg1; (void)arg2; (void)arg3;
    return 0;
#endif
}

// Freestanding memory primitives exported by ntdll
__declspec(dllexport) void* memset(void* dest, int c, size_t n) noexcept {
    auto d = static_cast<char*>(dest);
    while (n--) *d++ = static_cast<char>(c);
    return dest;
}

__declspec(dllexport) void* memcpy(void* dest, const void* src, size_t n) noexcept {
    auto d = static_cast<char*>(dest);
    auto s = static_cast<const char*>(src);
    while (n--) *d++ = *s++;
    return dest;
}

__declspec(dllexport) void* memmove(void* dest, const void* src, size_t n) noexcept {
    auto d = static_cast<char*>(dest);
    const char* s = static_cast<const char*>(src);
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n;
        auto s_end = s + n;
        while (n--) *--d = *--s_end;
    }
    return dest;
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

// ============================================================================
// 1. Native NT Fast Syscall Gateways (Ring 3 -> Ring 0 KiSystemCall64)
// ============================================================================

__declspec(dllexport) uint64_t NtTerminateProcess(
    void* processHandle,
    uint64_t exitStatus
) noexcept {
    return NtSyscall3(0x01, reinterpret_cast<uint64_t>(processHandle), exitStatus, 0);
}

__declspec(dllexport) uint64_t NtShutdownSystem(uint32_t action) noexcept {
    return NtSyscall3(0x08, action, 0, 0);
}

__declspec(dllexport) uint64_t NtClose(void* handle) noexcept {
    return NtSyscall3(0x0F, reinterpret_cast<uint64_t>(handle), 0, 0);
}

__declspec(dllexport) uint64_t NtDeleteFile(ObjectAttributes* objectAttributes) noexcept {
    if (!objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(0x36, reinterpret_cast<uint64_t>(objectAttributes->objectName->buffer), 0, 0);
}

__declspec(dllexport) uint64_t NtRemoveDirectoryFile(ObjectAttributes* objectAttributes) noexcept {
    if (!objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(0x36, reinterpret_cast<uint64_t>(objectAttributes->objectName->buffer), 1, 0);
}

__declspec(dllexport) uint64_t NtRenameFile(ObjectAttributes* srcAttributes, ObjectAttributes* dstAttributes) noexcept {
    if (!srcAttributes || !srcAttributes->objectName || !srcAttributes->objectName->buffer ||
        !dstAttributes || !dstAttributes->objectName || !dstAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x37,
        reinterpret_cast<uint64_t>(srcAttributes->objectName->buffer),
        reinterpret_cast<uint64_t>(dstAttributes->objectName->buffer),
        0
    );
}

__declspec(dllexport) uint64_t NtQuerySystemInformation(
    uint32_t infoClass,
    void* infoBuffer,
    uint32_t length,
    uint32_t* /*returnLength*/
) noexcept {
    return NtSyscall3(0x11, infoClass, reinterpret_cast<uint64_t>(infoBuffer), length);
}

__declspec(dllexport) uint64_t NtAllocateVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    uint64_t /*zeroBits*/,
    size_t* regionSize,
    uint32_t allocationType,
    uint32_t protect
) noexcept {
    if (!baseAddress || !regionSize) return NT_STATUS_INVALID_PARAMETER;
    uint64_t reqBase = reinterpret_cast<uint64_t>(*baseAddress);
    size_t reqSize = (*regionSize != 0) ? *regionSize : 4096;
    uint64_t packedFlags = (static_cast<uint64_t>(protect) << 32) | static_cast<uint64_t>(allocationType);
    uint64_t allocVa = NtSyscall3(0x18, reqBase, reqSize, packedFlags);
    if (allocVa == 0) {
        return NT_STATUS_NO_MEMORY;
    }
    *baseAddress = reinterpret_cast<void*>(allocVa);
    *regionSize = (reqSize + 4095ULL) & ~4095ULL;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtFreeVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t freeType
) noexcept {
    if (!baseAddress) return NT_STATUS_INVALID_PARAMETER;
    uint64_t base = reinterpret_cast<uint64_t>(*baseAddress);
    size_t sz = regionSize ? *regionSize : 0;
    return NtSyscall3(0x1B, base, sz, freeType);
}

__declspec(dllexport) uint64_t NtQueryVirtualMemory(
    void* /*processHandle*/,
    void* baseAddress,
    uint32_t infoClass,
    void* memoryInformation,
    size_t memoryInformationLength,
    size_t* returnLength
) noexcept {
    if (infoClass == 0 && memoryInformation != nullptr) {
        if (memoryInformationLength < sizeof(micant::abi::MicaMemoryBasicInfo)) {
            return NT_STATUS_INVALID_PARAMETER;
        }
        uint64_t st = NtSyscall3(
            0x23,
            reinterpret_cast<uint64_t>(baseAddress),
            0,
            reinterpret_cast<uint64_t>(memoryInformation)
        );
        if (st == NT_STATUS_SUCCESS && returnLength) {
            *returnLength = sizeof(micant::abi::MicaMemoryBasicInfo);
        }
        return st;
    }
    return NtSyscall3(0x23, reinterpret_cast<uint64_t>(baseAddress), infoClass, 0);
}

__declspec(dllexport) uint64_t NtProtectVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t newProtect,
    uint32_t* oldProtect
) noexcept {
    if (!baseAddress || !regionSize || !oldProtect || *baseAddress == nullptr || *regionSize == 0) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaProtectVmReq req{};
    req.baseAddress = reinterpret_cast<uint64_t>(*baseAddress);
    req.regionSize  = *regionSize;
    req.newProtect  = newProtect;
    uint64_t st = NtSyscall3(0x50, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *oldProtect = req.outOldProtect;
    }
    return st;
}

__declspec(dllexport) uint64_t NtCreateSection(
    void** sectionHandle,
    uint32_t /*desiredAccess*/,
    ObjectAttributes* objectAttributes,
    uint64_t* maximumSize,
    uint32_t sectionPageProtection,
    uint32_t allocationAttributes,
    void* fileHandle
) noexcept {
    if (!sectionHandle) return NT_STATUS_INVALID_PARAMETER;
    *sectionHandle = nullptr;
    micant::abi::MicaCreateSectionReq req{};
    req.fileHandle           = reinterpret_cast<uint64_t>(fileHandle);
    req.maximumSize          = maximumSize ? *maximumSize : 0ULL;
    req.pageProtection       = sectionPageProtection;
    req.allocationAttributes = allocationAttributes ? allocationAttributes : micant::abi::MICA_SEC_COMMIT;
    if (objectAttributes && objectAttributes->objectName && objectAttributes->objectName->buffer) {
        const wchar_t* ws = objectAttributes->objectName->buffer;
        size_t n = 0;
        while (ws[n] != 0 && n + 1 < sizeof(req.name)) {
            req.name[n] = (ws[n] < 128) ? static_cast<char>(ws[n]) : '?';
            ++n;
        }
        req.name[n] = '\0';
    }
    uint64_t st = NtSyscall3(0x4A, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *sectionHandle = reinterpret_cast<void*>(req.outSectionHandle);
    }
    return st;
}

__declspec(dllexport) uint64_t NtOpenSection(
    void** sectionHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!sectionHandle || !objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    *sectionHandle = nullptr;
    char nameBuf[64]{};
    const wchar_t* ws = objectAttributes->objectName->buffer;
    size_t n = 0;
    while (ws[n] != 0 && n + 1 < sizeof(nameBuf)) {
        nameBuf[n] = (ws[n] < 128) ? static_cast<char>(ws[n]) : '?';
        ++n;
    }
    nameBuf[n] = '\0';
    uint64_t outH = 0;
    uint64_t st = NtSyscall3(
        0x3A,
        reinterpret_cast<uint64_t>(nameBuf),
        desiredAccess,
        reinterpret_cast<uint64_t>(&outH)
    );
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *sectionHandle = reinterpret_cast<void*>(outH);
    }
    return st;
}

__declspec(dllexport) uint64_t NtMapViewOfSection(
    void* sectionHandle,
    void* /*processHandle*/,
    void** baseAddress,
    uint64_t /*zeroBits*/,
    size_t /*commitSize*/,
    uint64_t* sectionOffset,
    size_t* viewSize,
    uint32_t /*inheritDisposition*/,
    uint32_t /*allocationType*/,
    uint32_t win32Protect
) noexcept {
    if (!sectionHandle || !baseAddress) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaMapViewReq req{};
    req.sectionHandle = reinterpret_cast<uint64_t>(sectionHandle);
    req.baseAddress   = reinterpret_cast<uint64_t>(*baseAddress);
    req.sectionOffset = sectionOffset ? *sectionOffset : 0ULL;
    req.viewSize      = viewSize ? static_cast<uint64_t>(*viewSize) : 0ULL;
    req.win32Protect  = win32Protect;
    uint64_t st = NtSyscall3(0x28, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *baseAddress = reinterpret_cast<void*>(req.outBaseAddress);
        if (viewSize) *viewSize = static_cast<size_t>(req.outViewSize);
    }
    return st;
}

__declspec(dllexport) uint64_t NtUnmapViewOfSection(
    void* /*processHandle*/,
    void* baseAddress
) noexcept {
    if (!baseAddress) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x2A, reinterpret_cast<uint64_t>(baseAddress), 0, 0);
}

__declspec(dllexport) uint64_t NtCreateFile(
    void** fileHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    IoStatusBlock* ioStatusBlock,
    void* /*allocationSize*/,
    uint32_t /*fileAttributes*/,
    uint32_t /*shareAccess*/,
    uint32_t createDisposition,
    uint32_t createOptions,
    void* /*eaBuffer*/,
    uint32_t /*eaLength*/
) noexcept {
    if (!fileHandle || !objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    const wchar_t* wpath = objectAttributes->objectName->buffer;
    uint32_t dispFlags = createDisposition | ((createOptions & 0x00000001u) ? 0x10000u : 0u);
    uint64_t h = NtSyscall3(
        0x52,
        reinterpret_cast<uint64_t>(wpath),
        desiredAccess,
        dispFlags
    );
    if ((h >> 32) == 0xFFFFFFFFu && h != ~0ULL) {
        uint32_t ntErr = static_cast<uint32_t>(h);
        *fileHandle = nullptr;
        if (ioStatusBlock) {
            ioStatusBlock->status = ntErr;
            ioStatusBlock->information = 0;
        }
        return ntErr;
    }
    if (h == 0 || h == ~0ULL) {
        *fileHandle = nullptr;
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_OBJECT_NAME_NOT_FOUND;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *fileHandle = reinterpret_cast<void*>(h);
    if (ioStatusBlock) {
        ioStatusBlock->status = NT_STATUS_SUCCESS;
        ioStatusBlock->information = 1; // FILE_OPENED
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtReadFile(
    void* fileHandle,
    void* /*event*/,
    void* /*apcRoutine*/,
    void* /*apcContext*/,
    IoStatusBlock* ioStatusBlock,
    void* buffer,
    uint32_t length,
    void* /*byteOffset*/,
    uint32_t* /*key*/
) noexcept {
    if (!buffer) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t raw = NtSyscall3(
        0x24,
        reinterpret_cast<uint64_t>(fileHandle),
        reinterpret_cast<uint64_t>(buffer),
        length
    );
    if ((raw >> 32) == 0xFFFFFFFEULL) {
        if (ioStatusBlock) {
            ioStatusBlock->status = micant::abi::MICA_STATUS_MORE_DATA;
            ioStatusBlock->information = raw & 0xFFFFFFFFULL;
        }
        return micant::abi::MICA_STATUS_MORE_DATA;
    }
    int64_t res = static_cast<int64_t>(raw);
    if (res < 0) {
        uint64_t errSt = ((raw >> 32) == 0xFFFFFFFFULL && (static_cast<uint32_t>(raw) & 0x80000000u))
            ? static_cast<uint64_t>(static_cast<uint32_t>(raw))
            : NT_STATUS_UNSUCCESSFUL;
        if (ioStatusBlock) {
            ioStatusBlock->status = errSt;
            ioStatusBlock->information = 0;
        }
        return errSt;
    }
    if (ioStatusBlock) {
        ioStatusBlock->status = NT_STATUS_SUCCESS;
        ioStatusBlock->information = static_cast<uint64_t>(res);
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtWriteFile(
    void* fileHandle,
    void* /*event*/,
    void* /*apcRoutine*/,
    void* /*apcContext*/,
    IoStatusBlock* ioStatusBlock,
    const void* buffer,
    uint32_t length,
    void* /*byteOffset*/,
    uint32_t* /*key*/
) noexcept {
    if (!buffer) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t raw = NtSyscall3(
        0x25,
        reinterpret_cast<uint64_t>(buffer),
        length,
        reinterpret_cast<uint64_t>(fileHandle)
    );
    int64_t res = static_cast<int64_t>(raw);
    if (res < 0) {
        uint64_t errSt = ((raw >> 32) == 0xFFFFFFFFULL && (static_cast<uint32_t>(raw) & 0x80000000u))
            ? static_cast<uint64_t>(static_cast<uint32_t>(raw))
            : NT_STATUS_UNSUCCESSFUL;
        if (ioStatusBlock) {
            ioStatusBlock->status = errSt;
            ioStatusBlock->information = 0;
        }
        return errSt;
    }
    if (ioStatusBlock) {
        ioStatusBlock->status = NT_STATUS_SUCCESS;
        ioStatusBlock->information = static_cast<uint64_t>(res);
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtIcmpSendEcho(
    uint32_t destIp,
    const void* buffer,
    uint32_t size,
    uint32_t /*timeoutMs*/
) noexcept {
    return NtSyscall3(0x26, destIp, reinterpret_cast<uint64_t>(buffer), size);
}

__declspec(dllexport) uint64_t NtYieldExecution() noexcept {
    return NtSyscall3(0x46, 0, 0, 0);
}

__declspec(dllexport) uint64_t NtWaitForSingleObject(
    void* handle,
    bool /*alertable*/,
    uint64_t* timeoutMs
) noexcept {
    uint64_t t = timeoutMs ? *timeoutMs : 0xFFFFFFFFULL;
    return NtSyscall3(0x04, reinterpret_cast<uint64_t>(handle), t, 0);
}

__declspec(dllexport) uint64_t NtQueryInformationProcess(
    void* processHandle,
    uint32_t processInfoClass,
    void* processInfoBuf,
    uint32_t processInfoLen,
    uint32_t* /*returnLength*/
) noexcept {
    if (!processInfoBuf || processInfoLen < sizeof(uint32_t)) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x19,
        reinterpret_cast<uint64_t>(processHandle),
        processInfoClass,
        reinterpret_cast<uint64_t>(processInfoBuf)
    );
}

__declspec(dllexport) uint64_t NtQueryDirectoryFile(
    void* fileHandle,
    IoStatusBlock* ioStatusBlock,
    void* fileInformation,
    uint32_t length
) noexcept {
    if (!fileInformation || length == 0) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t st = NtSyscall3(
        0x35,
        reinterpret_cast<uint64_t>(fileHandle),
        reinterpret_cast<uint64_t>(fileInformation),
        length
    );
    if (ioStatusBlock) {
        ioStatusBlock->status = st;
        ioStatusBlock->information = (st == NT_STATUS_SUCCESS) ? length : 0;
    }
    return st;
}

__declspec(dllexport) uint64_t NtCreateUserProcess(
    void** processHandle,
    void** threadHandle,
    ObjectAttributes* imagePathAttr,
    uint64_t* outPid
) noexcept {
    if (!imagePathAttr || !imagePathAttr->objectName || !imagePathAttr->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    const wchar_t* wpath = imagePathAttr->objectName->buffer;
    // Optional command line passed via rootDirectory & optional MicaStartupStdio via securityDescriptor
    uint64_t cmdLineW = reinterpret_cast<uint64_t>(imagePathAttr->rootDirectory);
    uint64_t stdioPtr = reinterpret_cast<uint64_t>(imagePathAttr->securityDescriptor);
    uint64_t childPid = NtSyscall3(0x58, reinterpret_cast<uint64_t>(wpath), cmdLineW, stdioPtr);
    if ((childPid >> 32) == 0xFFFFFFFFu && childPid != ~0ULL) {
        if (processHandle) *processHandle = nullptr;
        if (threadHandle)  *threadHandle  = nullptr;
        if (outPid)        *outPid        = 0;
        return static_cast<uint32_t>(childPid);
    }
    if (childPid == 0 || childPid == ~0ULL) {
        if (processHandle) *processHandle = nullptr;
        if (threadHandle)  *threadHandle  = nullptr;
        if (outPid)        *outPid        = 0;
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (processHandle) *processHandle = reinterpret_cast<void*>(childPid);
    if (threadHandle)  *threadHandle  = reinterpret_cast<void*>(childPid + 100);
    if (outPid)        *outPid        = childPid;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtGdiGetVideoInfo(void* videoInfo) noexcept {
    return NtSyscall3(0x80, reinterpret_cast<uint64_t>(videoInfo), 0, 0);
}

__declspec(dllexport) uint64_t NtGdiPresentSurface(const void* params) noexcept {
    return NtSyscall3(0x81, reinterpret_cast<uint64_t>(params), 0, 0);
}

__declspec(dllexport) uint64_t NtUserGetMessage(
    void* msgOut,
    void* hwnd,
    uint32_t filterMin,
    uint32_t filterMax
) noexcept {
    uint64_t packedFilter = (static_cast<uint64_t>(filterMax) << 32) | filterMin;
    return NtSyscall3(0x82, reinterpret_cast<uint64_t>(msgOut), reinterpret_cast<uint64_t>(hwnd), packedFilter);
}

__declspec(dllexport) uint64_t NtUserCreateWindow(const void* createReq) noexcept {
    return NtSyscall3(0x83, reinterpret_cast<uint64_t>(createReq), 0, 0);
}

__declspec(dllexport) uint64_t NtUserDestroyWindow(void* hwnd) noexcept {
    return NtSyscall3(0x84, reinterpret_cast<uint64_t>(hwnd), 0, 0);
}

__declspec(dllexport) uint64_t NtUserPeekMessage(
    void* msgOut,
    void* hwnd,
    uint32_t removeFlags
) noexcept {
    return NtSyscall3(0x85, reinterpret_cast<uint64_t>(msgOut), reinterpret_cast<uint64_t>(hwnd), removeFlags);
}

struct NtCreateThreadParams {
    uint64_t startAddress;
    uint64_t parameter;
    uint64_t exitThunkAddress;
    uint32_t preferredCore;
    uint32_t outThreadId;
    uint64_t outThreadHandle;
};

__declspec(dllexport) uint64_t NtCreateThreadEx(
    void** threadHandle,
    uint64_t startAddress,
    uint64_t parameter,
    uint64_t exitThunkAddress,
    uint32_t preferredCore,
    uint32_t* outThreadId
) noexcept {
    if (!threadHandle || startAddress == 0) return NT_STATUS_INVALID_PARAMETER;
    NtCreateThreadParams params{};
    params.startAddress = startAddress;
    params.parameter = parameter;
    params.exitThunkAddress = exitThunkAddress;
    params.preferredCore = preferredCore;
    params.outThreadId = 0;
    params.outThreadHandle = 0;
    uint64_t st = NtSyscall3(0x59, reinterpret_cast<uint64_t>(&params), 0, 0);
    if (st != NT_STATUS_SUCCESS || params.outThreadHandle == 0) {
        *threadHandle = nullptr;
        if (outThreadId) *outThreadId = 0;
        return (st != NT_STATUS_SUCCESS) ? st : NT_STATUS_UNSUCCESSFUL;
    }
    *threadHandle = reinterpret_cast<void*>(params.outThreadHandle);
    if (outThreadId) *outThreadId = params.outThreadId;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint32_t NtGetCurrentProcessorNumber() noexcept {
    return static_cast<uint32_t>(NtSyscall3(0x5A, 0, 0, 0));
}

__declspec(dllexport) uint64_t NtTerminateThread(
    void* threadHandle,
    uint64_t exitStatus
) noexcept {
    return NtSyscall3(0x5B, reinterpret_cast<uint64_t>(threadHandle), exitStatus, 0);
}

__declspec(dllexport) uint64_t NtQueryInformationThread(
    void* threadHandle,
    uint32_t threadInfoClass,
    void* threadInfoBuf,
    uint32_t threadInfoLen,
    uint32_t* /*returnLength*/
) noexcept {
    if (!threadInfoBuf || threadInfoLen < sizeof(uint32_t)) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x5C,
        reinterpret_cast<uint64_t>(threadHandle),
        threadInfoClass,
        reinterpret_cast<uint64_t>(threadInfoBuf)
    );
}

// ============================================================================
// 1b. Native NT Configuration Manager (Registry) Syscall Gateways (0x70..0x77)
// ============================================================================

struct NtRegKeyReq {
    uint64_t rootHandle;
    uint64_t subKeyAsciiPtr;
    uint64_t outHandle;
    uint32_t outDisposition;
    uint32_t reserved;
};

struct NtRegValueReq {
    uint64_t hKey;
    uint64_t valueNameAsciiPtr;
    uint64_t dataPtr;
    uint32_t type;
    uint32_t dataLen;
};

struct NtRegEnumReq {
    uint64_t hKey;
    uint32_t index;
    uint32_t outType;
    uint64_t outNamePtr;
    uint32_t nameCap;
    uint32_t dataLen;
    uint64_t outDataPtr;
};

__declspec(dllexport) uint64_t NtOpenKey(
    void** keyHandle,
    void* rootHandle,
    const char* subKeyAscii
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegKeyReq req{};
    req.rootHandle = reinterpret_cast<uint64_t>(rootHandle);
    req.subKeyAsciiPtr = reinterpret_cast<uint64_t>(subKeyAscii);
    uint64_t st = NtSyscall3(0x70, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS || req.outHandle == 0) {
        *keyHandle = nullptr;
        return (st != NT_STATUS_SUCCESS) ? st : NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *keyHandle = reinterpret_cast<void*>(req.outHandle);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtCreateKey(
    void** keyHandle,
    void* rootHandle,
    const char* subKeyAscii,
    uint32_t* outDisposition
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegKeyReq req{};
    req.rootHandle = reinterpret_cast<uint64_t>(rootHandle);
    req.subKeyAsciiPtr = reinterpret_cast<uint64_t>(subKeyAscii);
    uint64_t st = NtSyscall3(0x71, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS || req.outHandle == 0) {
        *keyHandle = nullptr;
        return (st != NT_STATUS_SUCCESS) ? st : NT_STATUS_UNSUCCESSFUL;
    }
    *keyHandle = reinterpret_cast<void*>(req.outHandle);
    if (outDisposition) *outDisposition = req.outDisposition;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtQueryValueKey(
    void* keyHandle,
    const char* valueNameAscii,
    uint32_t* outType,
    void* dataBuf,
    uint32_t* inOutDataLen
) noexcept {
    if (!keyHandle || !inOutDataLen) return NT_STATUS_INVALID_PARAMETER;
    NtRegValueReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.valueNameAsciiPtr = reinterpret_cast<uint64_t>(valueNameAscii);
    req.dataPtr = reinterpret_cast<uint64_t>(dataBuf);
    req.type = 0;
    req.dataLen = *inOutDataLen;
    uint64_t st = NtSyscall3(0x72, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS) return st;
    if (outType) *outType = req.type;
    *inOutDataLen = req.dataLen;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtSetValueKey(
    void* keyHandle,
    const char* valueNameAscii,
    uint32_t type,
    const void* dataBuf,
    uint32_t dataLen
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegValueReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.valueNameAsciiPtr = reinterpret_cast<uint64_t>(valueNameAscii);
    req.dataPtr = reinterpret_cast<uint64_t>(dataBuf);
    req.type = type;
    req.dataLen = dataLen;
    return NtSyscall3(0x73, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtDeleteValueKey(
    void* keyHandle,
    const char* valueNameAscii
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegValueReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.valueNameAsciiPtr = reinterpret_cast<uint64_t>(valueNameAscii);
    return NtSyscall3(0x74, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtEnumerateValueKey(
    void* keyHandle,
    uint32_t index,
    char* outNameBuf,
    uint32_t nameCap,
    uint32_t* outType,
    void* outDataBuf,
    uint32_t* inOutDataLen
) noexcept {
    if (!keyHandle || !outNameBuf) return NT_STATUS_INVALID_PARAMETER;
    NtRegEnumReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.index = index;
    req.outNamePtr = reinterpret_cast<uint64_t>(outNameBuf);
    req.nameCap = nameCap;
    req.outDataPtr = reinterpret_cast<uint64_t>(outDataBuf);
    req.dataLen = inOutDataLen ? *inOutDataLen : 0;
    uint64_t st = NtSyscall3(0x75, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS) return st;
    if (outType) *outType = req.outType;
    if (inOutDataLen) *inOutDataLen = req.dataLen;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtEnumerateKey(
    void* keyHandle,
    uint32_t index,
    char* outNameBuf,
    uint32_t nameCap
) noexcept {
    if (!keyHandle || !outNameBuf) return NT_STATUS_INVALID_PARAMETER;
    NtRegEnumReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.index = index;
    req.outNamePtr = reinterpret_cast<uint64_t>(outNameBuf);
    req.nameCap = nameCap;
    return NtSyscall3(0x76, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtFlushKey(void* keyHandle) noexcept {
    return NtSyscall3(0x77, reinterpret_cast<uint64_t>(keyHandle), 0, 0);
}

// ============================================================================
// 1c. Native NT Bare-Metal Network Socket Syscalls (0x90..0x95 -> e1000 DMA)
// ============================================================================

struct NtNetConnectReq {
    uint64_t hSocket;
    uint32_t ipv4NetOrder;
    uint16_t portHostOrder;
    uint16_t reserved;
};

struct NtNetIoReq {
    uint64_t hSocket;
    uint64_t bufPtr;
    uint32_t length;
    int32_t  outBytes;
};

struct NtNetUdpReq {
    uint64_t hSocket;
    uint32_t ipv4NetOrder;
    uint16_t portHostOrder;
    uint16_t reserved;
    uint64_t bufPtr;
    uint32_t length;
    int32_t  outBytes;
};

struct NtNetDnsReq {
    uint64_t hostnamePtr;
    uint32_t dnsServerIpNet;
    uint16_t dnsPortHost;
    uint16_t reserved;
    uint64_t outResultPtr;
};

__declspec(dllexport) uint64_t NtNetQueryAdapterInfo(void* outInfoBuf, uint32_t bufLen) noexcept {
    return NtSyscall3(0x90, reinterpret_cast<uint64_t>(outInfoBuf), bufLen, 0);
}

__declspec(dllexport) uint64_t NtNetSocketCreate(void** outSocketHandle) noexcept {
    if (!outSocketHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t h = NtSyscall3(0x91, 1, 0, 0);
    if (h == 0) {
        *outSocketHandle = nullptr;
        return NT_STATUS_UNSUCCESSFUL;
    }
    *outSocketHandle = reinterpret_cast<void*>(h);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtNetSocketCreateTyped(void** outSocketHandle, uint32_t sockType) noexcept {
    if (!outSocketHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t h = NtSyscall3(0x91, sockType, 0, 0);
    if (h == 0) {
        *outSocketHandle = nullptr;
        return NT_STATUS_UNSUCCESSFUL;
    }
    *outSocketHandle = reinterpret_cast<void*>(h);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtNetSocketConnect(void* hSocket, uint32_t ipv4NetOrder, uint16_t portHostOrder) noexcept {
    NtNetConnectReq req{reinterpret_cast<uint64_t>(hSocket), ipv4NetOrder, portHostOrder, 0};
    return NtSyscall3(0x92, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) int32_t NtNetSocketSend(void* hSocket, const void* buf, uint32_t len) noexcept {
    NtNetIoReq req{reinterpret_cast<uint64_t>(hSocket), reinterpret_cast<uint64_t>(buf), len, -1};
    uint64_t st = NtSyscall3(0x93, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytes : -1;
}

__declspec(dllexport) int32_t NtNetSocketRecv(void* hSocket, void* buf, uint32_t maxLen) noexcept {
    NtNetIoReq req{reinterpret_cast<uint64_t>(hSocket), reinterpret_cast<uint64_t>(buf), maxLen, -1};
    uint64_t st = NtSyscall3(0x94, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytes : -1;
}

__declspec(dllexport) uint64_t NtNetSocketClose(void* hSocket) noexcept {
    return NtSyscall3(0x95, reinterpret_cast<uint64_t>(hSocket), 0, 0);
}

__declspec(dllexport) int32_t NtNetUdpSendTo(
    void* hSocket, uint32_t ipv4NetOrder, uint16_t portHostOrder, const void* buf, uint32_t len
) noexcept {
    NtNetUdpReq req{
        reinterpret_cast<uint64_t>(hSocket), ipv4NetOrder, portHostOrder, 0,
        reinterpret_cast<uint64_t>(buf), len, -1
    };
    uint64_t st = NtSyscall3(0x96, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytes : -1;
}

__declspec(dllexport) int32_t NtNetUdpRecvFrom(
    void* hSocket, void* buf, uint32_t maxLen, uint32_t* outIpNet, uint16_t* outPortHost
) noexcept {
    NtNetUdpReq req{
        reinterpret_cast<uint64_t>(hSocket), 0, 0, 0,
        reinterpret_cast<uint64_t>(buf), maxLen, -1
    };
    uint64_t st = NtSyscall3(0x97, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS) return -1;
    if (outIpNet) *outIpNet = req.ipv4NetOrder;
    if (outPortHost) *outPortHost = req.portHostOrder;
    return req.outBytes;
}

__declspec(dllexport) uint64_t NtNetDnsResolve(
    const char* hostname, uint32_t dnsServerIpNet, uint16_t dnsPortHost, void* outResult
) noexcept {
    if (!hostname || !outResult) return NT_STATUS_INVALID_PARAMETER;
    NtNetDnsReq req{
        reinterpret_cast<uint64_t>(hostname), dnsServerIpNet, dnsPortHost, 0,
        reinterpret_cast<uint64_t>(outResult)
    };
    return NtSyscall3(0x98, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtNetDhcpRenew(void* outAdapterInfo, uint32_t bufLen) noexcept {
    return NtSyscall3(0x99, reinterpret_cast<uint64_t>(outAdapterInfo), bufLen, 0);
}

struct NtNetAcceptReq {
    uint64_t hListenSocket;
    uint64_t outClientSocket;
    uint32_t outPeerIpNet;
    uint16_t outPeerPortHost;
    uint16_t reserved;
};

__declspec(dllexport) uint64_t NtNetSocketBind(void* hSocket, uint16_t localPortHost) noexcept {
    return NtSyscall3(0x9A, reinterpret_cast<uint64_t>(hSocket), localPortHost, 0);
}

__declspec(dllexport) uint64_t NtNetSocketListen(void* hSocket, uint32_t backlog) noexcept {
    return NtSyscall3(0x9B, reinterpret_cast<uint64_t>(hSocket), backlog, 0);
}

__declspec(dllexport) uint64_t NtNetSocketAccept(
    void* hListenSocket, void** outClientSocket, uint32_t* outPeerIpNet, uint16_t* outPeerPortHost
) noexcept {
    if (!hListenSocket || !outClientSocket) return NT_STATUS_INVALID_PARAMETER;
    NtNetAcceptReq req{reinterpret_cast<uint64_t>(hListenSocket), 0, 0, 0, 0};
    uint64_t st = NtSyscall3(0x9C, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS || req.outClientSocket == 0) {
        *outClientSocket = nullptr;
        return st ? st : 0x00000103ULL; // STATUS_PENDING (no inbound connection yet)
    }
    *outClientSocket = reinterpret_cast<void*>(req.outClientSocket);
    if (outPeerIpNet) *outPeerIpNet = req.outPeerIpNet;
    if (outPeerPortHost) *outPeerPortHost = req.outPeerPortHost;
    return NT_STATUS_SUCCESS;
}

// ============================================================================
// 1d. Native NT Bare-Metal Audio DMA Syscalls (0xA0..0xA3 -> Intel AC'97 DMA)
// ============================================================================

struct NtAudioWriteReq {
    uint64_t hStream;
    uint64_t pcmBufPtr;
    uint32_t byteLength;
    int32_t  outBytesWritten;
};

__declspec(dllexport) uint64_t NtAudioQueryDevice(void* outInfoBuf, uint32_t bufLen) noexcept {
    return NtSyscall3(0xA0, reinterpret_cast<uint64_t>(outInfoBuf), bufLen, 0);
}

__declspec(dllexport) uint64_t NtAudioOpenStream(
    void** outStreamHandle, uint32_t sampleRate, uint32_t channels, uint32_t bitsPerSample
) noexcept {
    if (!outStreamHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t h = NtSyscall3(0xA1, sampleRate, channels, bitsPerSample);
    if (h == 0) {
        *outStreamHandle = nullptr;
        return NT_STATUS_UNSUCCESSFUL;
    }
    *outStreamHandle = reinterpret_cast<void*>(h);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) int32_t NtAudioWritePcm(void* hStream, const void* pcmBuf, uint32_t byteLen) noexcept {
    NtAudioWriteReq req{
        reinterpret_cast<uint64_t>(hStream),
        reinterpret_cast<uint64_t>(pcmBuf),
        byteLen,
        -1
    };
    uint64_t st = NtSyscall3(0xA2, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytesWritten : -1;
}

__declspec(dllexport) uint64_t NtAudioCloseStream(void* hStream) noexcept {
    return NtSyscall3(0xA3, reinterpret_cast<uint64_t>(hStream), 0, 0);
}

// ============================================================================
// 2. RTL Runtime Library Functions
// ============================================================================

__declspec(dllexport) void RtlInitUnicodeString(UnicodeString* dest, const wchar_t* source) noexcept {
    if (!dest) return;
    dest->buffer = const_cast<wchar_t*>(source);
    if (!source) {
        dest->length = 0;
        dest->maximumLength = 0;
        return;
    }
    uint16_t len = 0;
    while (source[len] != L'\0') len++;
    dest->length = static_cast<uint16_t>(len * sizeof(wchar_t));
    dest->maximumLength = static_cast<uint16_t>((len + 1) * sizeof(wchar_t));
}

__declspec(dllexport) void RtlZeroMemory(void* dest, size_t length) noexcept {
    memset(dest, 0, length);
}

__declspec(dllexport) void RtlCopyMemory(void* dest, const void* src, size_t length) noexcept {
    memcpy(dest, src, length);
}

__declspec(dllexport) void RtlMoveMemory(void* dest, const void* src, size_t length) noexcept {
    memmove(dest, src, length);
}

__declspec(dllexport) bool RtlEqualUnicodeString(const UnicodeString* s1, const UnicodeString* s2, bool caseInSensitive) noexcept {
    if (!s1 || !s2) return s1 == s2;
    if (s1->length != s2->length) return false;
    size_t chars = s1->length / sizeof(wchar_t);
    for (size_t i = 0; i < chars; ++i) {
        wchar_t c1 = s1->buffer[i];
        wchar_t c2 = s2->buffer[i];
        if (caseInSensitive) {
            if (c1 >= L'A' && c1 <= L'Z') c1 += (L'a' - L'A');
            if (c2 >= L'A' && c2 <= L'Z') c2 += (L'a' - L'A');
        }
        if (c1 != c2) return false;
    }
    return true;
}

// Sovereign Static Heap Pool (64 KB)
static uint8_t s_heapStorage[65536];
static size_t s_heapOffset = 0;

__declspec(dllexport) void* RtlAllocateHeap(void* /*heapHandle*/, uint32_t /*flags*/, size_t size) noexcept {
    size_t aligned = (size + 15) & ~15ULL;
    if (s_heapOffset + aligned <= sizeof(s_heapStorage)) {
        void* ptr = &s_heapStorage[s_heapOffset];
        s_heapOffset += aligned;
        return ptr;
    }
    return nullptr;
}

__declspec(dllexport) bool RtlFreeHeap(void* /*heapHandle*/, uint32_t /*flags*/, void* /*baseAddress*/) noexcept {
    return true;
}

// ============================================================================
// 3. Native PE32+ Runtime Loader (LdrLoadDll / LdrGetDllHandle / LdrGetProcedureAddress)
// ============================================================================

__declspec(dllexport) void LdrInitializeThunk() noexcept {}

__declspec(dllexport) uint64_t LdrLoadDll(
    const wchar_t* /*pathToFile*/,
    uint32_t /*flags*/,
    UnicodeString* moduleFileName,
    void** outModuleHandle
) noexcept {
    if (!moduleFileName || !moduleFileName->buffer || !outModuleHandle) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t baseVa = NtSyscall3(0x60, reinterpret_cast<uint64_t>(moduleFileName->buffer), 0, 0);
    if (baseVa == 0) {
        *outModuleHandle = nullptr;
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *outModuleHandle = reinterpret_cast<void*>(baseVa);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t LdrGetDllHandle(
    const wchar_t* /*dllPath*/,
    uint32_t* /*dllCharacteristics*/,
    UnicodeString* dllName,
    void** outModuleHandle
) noexcept {
    if (!dllName || !dllName->buffer || !outModuleHandle) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t baseVa = NtSyscall3(0x60, reinterpret_cast<uint64_t>(dllName->buffer), 1, 0);
    if (baseVa == 0) {
        *outModuleHandle = nullptr;
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *outModuleHandle = reinterpret_cast<void*>(baseVa);
    return NT_STATUS_SUCCESS;
}

// Pure Ring-3 PE32+ Export Directory Table (EAT) walker — zero syscall required!
__declspec(dllexport) uint64_t LdrGetProcedureAddress(
    void* moduleBase,
    const char* procedureName,
    uint32_t /*ordinal*/,
    void** outProcedureAddress
) noexcept {
    if (!moduleBase || !procedureName || !outProcedureAddress) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    *outProcedureAddress = nullptr;

    const auto* base = static_cast<const uint8_t*>(moduleBase);
    uint16_t mz = *reinterpret_cast<const uint16_t*>(base);
    if (mz != 0x5A4Du) return NT_STATUS_UNSUCCESSFUL;

    int32_t lfanew = *reinterpret_cast<const int32_t*>(base + 0x3C);
    if (lfanew <= 0 || lfanew > 0x10000) return NT_STATUS_UNSUCCESSFUL;

    uint32_t peSig = *reinterpret_cast<const uint32_t*>(base + lfanew);
    if (peSig != 0x00004550u) return NT_STATUS_UNSUCCESSFUL;

    // OptionalHeader64 starts at lfanew + 24; DataDirectory[0] (Export Table) is at +112 (0x70)
    uint16_t optMagic = *reinterpret_cast<const uint16_t*>(base + lfanew + 24);
    if (optMagic != 0x020Bu) return NT_STATUS_UNSUCCESSFUL;

    uint32_t exportRva = *reinterpret_cast<const uint32_t*>(base + lfanew + 24 + 112);
    if (exportRva == 0) return NT_STATUS_OBJECT_NAME_NOT_FOUND;

    struct PeExportDir {
        uint32_t characteristics;
        uint32_t timeDateStamp;
        uint16_t majorVersion;
        uint16_t minorVersion;
        uint32_t name;
        uint32_t base;
        uint32_t numberOfFunctions;
        uint32_t numberOfNames;
        uint32_t addressOfFunctions;
        uint32_t addressOfNames;
        uint32_t addressOfNameOrdinals;
    };

    const auto* exp = reinterpret_cast<const PeExportDir*>(base + exportRva);
    if (exp->numberOfNames == 0 || exp->addressOfNames == 0 ||
        exp->addressOfNameOrdinals == 0 || exp->addressOfFunctions == 0) {
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }

    const auto* names = reinterpret_cast<const uint32_t*>(base + exp->addressOfNames);
    const auto* ords  = reinterpret_cast<const uint16_t*>(base + exp->addressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const uint32_t*>(base + exp->addressOfFunctions);

    for (uint32_t i = 0; i < exp->numberOfNames; ++i) {
        const char* cand = reinterpret_cast<const char*>(base + names[i]);
        size_t k = 0;
        while (cand[k] && procedureName[k] && cand[k] == procedureName[k]) ++k;
        if (cand[k] == '\0' && procedureName[k] == '\0') {
            uint16_t ordIdx = ords[i];
            if (ordIdx >= exp->numberOfFunctions) return NT_STATUS_OBJECT_NAME_NOT_FOUND;
            uint32_t fnRva = funcs[ordIdx];
            if (fnRva == 0) return NT_STATUS_OBJECT_NAME_NOT_FOUND;
            *outProcedureAddress = const_cast<uint8_t*>(base + fnRva);
            return NT_STATUS_SUCCESS;
        }
    }
    return NT_STATUS_OBJECT_NAME_NOT_FOUND;
}

// ============================================================================
// 4. Runtime Kernel Driver Loading & Device I/O (SSNs 0x7A, 0x7B)
// ============================================================================

__declspec(dllexport) uint64_t NtLoadDriver(const char* ntfsPath, const char* shortName) noexcept {
    if (!ntfsPath) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7A, reinterpret_cast<uint64_t>(ntfsPath), reinterpret_cast<uint64_t>(shortName), 0);
}

__declspec(dllexport) uint64_t NtDeviceIoControlFile(void* reqStruct) noexcept {
    if (!reqStruct) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7B, reinterpret_cast<uint64_t>(reqStruct), 0, 0);
}

__declspec(dllexport) uint64_t NtUnloadDriver(const char* driverName) noexcept {
    if (!driverName) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7C, reinterpret_cast<uint64_t>(driverName), 0, 0);
}

// ============================================================================
// 5. Hardware Performance Counter, HAL Security Telemetry & NT Exception Dispatch
//    (SSNs 0x31, 0x43, 0x44, 0x7D)
// ============================================================================

using VectoredHandlerFn = int32_t (*)(micant::abi::MicaExceptionPointers*);
static constexpr size_t MAX_VEH_HANDLERS = 8;
static VectoredHandlerFn s_vehHandlers[MAX_VEH_HANDLERS]{};

__declspec(dllexport) uint64_t NtQueryPerformanceCounter(
    uint64_t* performanceCounter,
    uint64_t* performanceFrequency
) noexcept {
    if (!performanceCounter) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaPerfCounterOut out{};
    uint64_t st = NtSyscall3(0x31, reinterpret_cast<uint64_t>(&out), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *performanceCounter = out.counter;
        if (performanceFrequency) *performanceFrequency = out.frequency;
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryHalSecurityInfo(void* infoBuf, uint32_t infoLen) noexcept {
    if (!infoBuf || infoLen < sizeof(micant::abi::MicaHalSecurityInfo)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7D, reinterpret_cast<uint64_t>(infoBuf), infoLen, 0);
}

__declspec(dllexport) uint64_t NtContinue(void* contextRecord, uint32_t testAlert) noexcept {
    if (!contextRecord) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x43, reinterpret_cast<uint64_t>(contextRecord), testAlert, 0);
}

__declspec(dllexport) void KiUserExceptionDispatcher(
    micant::abi::MicaExceptionRecord* excRec,
    micant::abi::MicaContext64* ctx
) noexcept {
    if (excRec && ctx) {
        micant::abi::MicaExceptionPointers ep{excRec, ctx};
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            VectoredHandlerFn fn = s_vehHandlers[i];
            if (fn) {
                int32_t action = fn(&ep);
                if (action == micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION) {
                    NtContinue(ctx, 0);
                }
            }
        }
    }
    uint32_t code = excRec ? excRec->exceptionCode : micant::abi::MICA_STATUS_ACCESS_VIOLATION;
    NtTerminateProcess(nullptr, code);
}

__declspec(dllexport) void* RtlAddVectoredExceptionHandler(uint32_t first, void* handler) noexcept {
    if (!handler) return nullptr;
    auto fn = reinterpret_cast<VectoredHandlerFn>(handler);
    size_t slot = MAX_VEH_HANDLERS;
    if (first != 0) {
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            if (!s_vehHandlers[i]) { slot = i; break; }
        }
        if (slot < MAX_VEH_HANDLERS && slot > 0) {
            for (size_t k = slot; k > 0; --k) s_vehHandlers[k] = s_vehHandlers[k - 1];
            slot = 0;
        }
    } else {
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            if (!s_vehHandlers[i]) { slot = i; break; }
        }
    }
    if (slot >= MAX_VEH_HANDLERS) return nullptr;
    s_vehHandlers[slot] = fn;
    // Register ntdll!KiUserExceptionDispatcher in current process's Ring-0 slot (SSN 0x44)
    NtSyscall3(0x44, reinterpret_cast<uint64_t>(&KiUserExceptionDispatcher), 0, 0);
    return reinterpret_cast<void*>(slot + 1ULL);
}

__declspec(dllexport) uint32_t RtlRemoveVectoredExceptionHandler(void* handle) noexcept {
    uint64_t raw = reinterpret_cast<uint64_t>(handle);
    if (raw == 0 || raw > MAX_VEH_HANDLERS) return 0;
    size_t slot = static_cast<size_t>(raw - 1ULL);
    if (!s_vehHandlers[slot]) return 0;
    s_vehHandlers[slot] = nullptr;
    bool anyLeft = false;
    for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
        if (s_vehHandlers[i]) { anyLeft = true; break; }
    }
    if (!anyLeft) {
        NtSyscall3(0x44, 0, 0, 0);
    }
    return 1;
}

// ============================================================================
// 8. Milestone 35: Authentic NT Object Manager (Ob) & Kernel Dispatcher (Ke)
//    Native Syscall Gateways (Events, Mutants, Semaphores, Timers, Dup/Query)
// ============================================================================

static void CopyWideObjectNameAscii(char* dst, size_t cap, ObjectAttributes* oa) noexcept {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!oa || !oa->objectName || !oa->objectName->buffer) return;
    const wchar_t* src = oa->objectName->buffer;
    size_t maxChars = oa->objectName->length / sizeof(wchar_t);
    size_t i = 0;
    while (i + 1 < cap && src[i] != 0 && (maxChars == 0 || i < maxChars)) {
        dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
        ++i;
    }
    dst[i] = '\0';
}

__declspec(dllexport) uint64_t NtCreateEvent(
    void** eventHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    uint32_t eventType,
    uint32_t initialState
) noexcept {
    if (!eventHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateEventReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.eventType        = eventType;
    req.initialState     = initialState;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x48, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *eventHandle = reinterpret_cast<void*>(req.outHandle);
    } else {
        *eventHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtOpenEvent(
    void** eventHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!eventHandle || !objectAttributes) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaOpenSyncObjReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.expectedKind     = 1u;
    req.handleAttributes = objectAttributes->attributes;
    uint64_t st = NtSyscall3(0x40, reinterpret_cast<uint64_t>(&req), 0, 0);
    *eventHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtSetEvent(void* eventHandle, int32_t* previousState) noexcept {
    return NtSyscall3(0x0E, reinterpret_cast<uint64_t>(eventHandle), reinterpret_cast<uint64_t>(previousState), 0);
}

__declspec(dllexport) uint64_t NtResetEvent(void* eventHandle, int32_t* previousState) noexcept {
    return NtSyscall3(0x49, reinterpret_cast<uint64_t>(eventHandle), reinterpret_cast<uint64_t>(previousState), 0);
}

__declspec(dllexport) uint64_t NtCreateMutant(
    void** mutantHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    uint32_t initialOwner
) noexcept {
    if (!mutantHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateMutantReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.initialOwner     = initialOwner;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x4B, reinterpret_cast<uint64_t>(&req), 0, 0);
    *mutantHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtOpenMutant(
    void** mutantHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!mutantHandle || !objectAttributes) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaOpenSyncObjReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.expectedKind     = 2u;
    req.handleAttributes = objectAttributes->attributes;
    uint64_t st = NtSyscall3(0x4C, reinterpret_cast<uint64_t>(&req), 0, 0);
    *mutantHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtReleaseMutant(void* mutantHandle, int32_t* previousCount) noexcept {
    return NtSyscall3(0x4D, reinterpret_cast<uint64_t>(mutantHandle), reinterpret_cast<uint64_t>(previousCount), 0);
}

__declspec(dllexport) uint64_t NtCreateSemaphore(
    void** semaphoreHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    int32_t initialCount,
    int32_t maximumCount
) noexcept {
    if (!semaphoreHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateSemaphoreReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.initialCount     = initialCount;
    req.maximumCount     = maximumCount;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x4E, reinterpret_cast<uint64_t>(&req), 0, 0);
    *semaphoreHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtOpenSemaphore(
    void** semaphoreHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!semaphoreHandle || !objectAttributes) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaOpenSyncObjReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.expectedKind     = 3u;
    req.handleAttributes = objectAttributes->attributes;
    uint64_t st = NtSyscall3(0x4F, reinterpret_cast<uint64_t>(&req), 0, 0);
    *semaphoreHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtReleaseSemaphore(
    void* semaphoreHandle,
    int32_t releaseCount,
    int32_t* previousCount
) noexcept {
    return NtSyscall3(
        0x51,
        reinterpret_cast<uint64_t>(semaphoreHandle),
        static_cast<uint64_t>(static_cast<uint32_t>(releaseCount)),
        reinterpret_cast<uint64_t>(previousCount)
    );
}

__declspec(dllexport) uint64_t NtCreateTimer(
    void** timerHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    uint32_t timerType
) noexcept {
    if (!timerHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateTimerReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.timerType        = timerType;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x53, reinterpret_cast<uint64_t>(&req), 0, 0);
    *timerHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtSetTimer(
    void* timerHandle,
    uint64_t dueTimeMs,
    uint32_t periodMs,
    uint32_t* previousState
) noexcept {
    micant::abi::MicaSetTimerReq req{};
    req.handle    = reinterpret_cast<uint64_t>(timerHandle);
    req.dueTimeMs = dueTimeMs;
    req.periodMs  = periodMs;
    uint64_t st = NtSyscall3(0x54, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0 && previousState) {
        *previousState = req.outPreviousState;
    }
    return st;
}

__declspec(dllexport) uint64_t NtCancelTimer(void* timerHandle, uint32_t* currentState) noexcept {
    return NtSyscall3(0x56, reinterpret_cast<uint64_t>(timerHandle), reinterpret_cast<uint64_t>(currentState), 0);
}

__declspec(dllexport) uint64_t NtDuplicateObject(
    void* sourceProcessHandle,
    void* sourceHandle,
    void* targetProcessHandle,
    void** targetHandle,
    uint32_t desiredAccess,
    uint32_t handleAttributes,
    uint32_t options
) noexcept {
    micant::abi::MicaDuplicateObjectReq req{};
    req.sourceProcessHandle = reinterpret_cast<uint64_t>(sourceProcessHandle);
    req.sourceHandle        = reinterpret_cast<uint64_t>(sourceHandle);
    req.targetProcessHandle = reinterpret_cast<uint64_t>(targetProcessHandle);
    req.desiredAccess       = desiredAccess;
    req.handleAttributes    = handleAttributes;
    req.options             = options;
    uint64_t st = NtSyscall3(0x3C, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        if (targetHandle) *targetHandle = reinterpret_cast<void*>(req.outTargetHandle);
    } else if (targetHandle) {
        *targetHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryObject(
    void* handle,
    uint32_t infoClass,
    void* infoBuf,
    uint32_t infoLen,
    uint32_t* returnLength
) noexcept {
    if (!infoBuf || infoLen == 0) return NT_STATUS_INVALID_PARAMETER;
    uint64_t st = NtSyscall3(0x10, reinterpret_cast<uint64_t>(handle), infoClass, reinterpret_cast<uint64_t>(infoBuf));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0 && returnLength) {
        *returnLength = infoLen;
    }
    return st;
}

__declspec(dllexport) uint64_t NtSetInformationObject(
    void* handle,
    uint32_t mask,
    uint32_t flags
) noexcept {
    return NtSyscall3(0x57, reinterpret_cast<uint64_t>(handle), mask, flags);
}

__declspec(dllexport) uint64_t NtWaitForMultipleObjects(
    uint32_t count,
    void* const* handles,
    uint32_t waitType,
    bool /*alertable*/,
    uint64_t* timeoutMs
) noexcept {
    if (!handles || count == 0 || count > micant::abi::MICA_MAX_WAIT_OBJECTS) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaWaitMultipleReq req{};
    req.count     = count;
    req.waitType  = waitType;
    req.timeoutMs = timeoutMs ? *timeoutMs : 0xFFFFFFFFULL;
    for (uint32_t i = 0; i < count; ++i) {
        req.handles[i] = reinterpret_cast<uint64_t>(handles[i]);
    }
    return NtSyscall3(0x5D, reinterpret_cast<uint64_t>(&req), 0, 0);
}

// ============================================================================
// 9. Milestone 36: Thread Control, Priority/Affinity & Hardware IRQL/DPC Info
// ============================================================================

__declspec(dllexport) uint64_t NtSuspendThread(void* threadHandle, uint32_t* previousSuspendCount) noexcept {
    return NtSyscall3(0x61, reinterpret_cast<uint64_t>(threadHandle), reinterpret_cast<uint64_t>(previousSuspendCount), 0);
}

__declspec(dllexport) uint64_t NtResumeThread(void* threadHandle, uint32_t* previousSuspendCount) noexcept {
    return NtSyscall3(0x62, reinterpret_cast<uint64_t>(threadHandle), reinterpret_cast<uint64_t>(previousSuspendCount), 0);
}

__declspec(dllexport) uint64_t NtSetInformationThread(
    void* threadHandle,
    uint32_t threadInfoClass,
    void* threadInfoBuf,
    uint32_t threadInfoLen
) noexcept {
    if (!threadInfoBuf || threadInfoLen < sizeof(uint32_t)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(
        0x63,
        reinterpret_cast<uint64_t>(threadHandle),
        threadInfoClass,
        reinterpret_cast<uint64_t>(threadInfoBuf)
    );
}

__declspec(dllexport) uint64_t NtQuerySchedulerIrqlInfo(void* infoBuf, uint32_t runSelfTest) noexcept {
    if (!infoBuf) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x64, reinterpret_cast<uint64_t>(infoBuf), runSelfTest, 0);
}

// ============================================================================
// 10. Milestone 37: Authentic NT IPC (NPFS Named/Anonymous Pipes & ALPC Ports)
// ============================================================================

__declspec(dllexport) uint64_t NtCreateNamedPipeFile(micant::abi::MicaCreatePipeReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x65, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtFsControlFile(micant::abi::MicaPipeFsctlReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x66, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcCreatePort(micant::abi::MicaAlpcCreatePortReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x67, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcConnectPort(micant::abi::MicaAlpcConnectPortReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x68, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcAcceptConnectPort(micant::abi::MicaAlpcAcceptPortReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x69, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcSendWaitReceivePort(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6A, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryIpcTelemetry(micant::abi::MicaIpcTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6B, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 11. Milestone 38: Authentic NT Security Reference Monitor (Se) Syscalls
// ============================================================================

__declspec(dllexport) uint64_t NtOpenProcessToken(
    void* processHandle,
    uint32_t desiredAccess,
    void** tokenHandle
) noexcept {
    if (!tokenHandle) return NT_STATUS_INVALID_PARAMETER;
    *tokenHandle = nullptr;
    micant::abi::MicaOpenTokenReq req{};
    req.processHandle = reinterpret_cast<uint64_t>(processHandle);
    req.desiredAccess = desiredAccess;
    uint64_t st = NtSyscall3(0x6C, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *tokenHandle = reinterpret_cast<void*>(req.outTokenHandle);
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryInformationToken(
    void* tokenHandle,
    uint32_t tokenInfoClass,
    void* tokenInformation,
    uint32_t tokenInformationLength,
    uint32_t* returnLength
) noexcept {
    micant::abi::MicaQueryTokenReq req{};
    req.tokenHandle = reinterpret_cast<uint64_t>(tokenHandle);
    req.infoClass   = tokenInfoClass;
    req.bufLen      = tokenInformationLength;
    req.outBufVa    = reinterpret_cast<uint64_t>(tokenInformation);
    uint64_t st = NtSyscall3(0x6D, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (returnLength) *returnLength = req.outReturnLen;
    return st;
}

__declspec(dllexport) uint64_t NtAdjustPrivilegesToken(
    micant::abi::MicaAdjustPrivilegesReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6E, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtFilterToken(
    micant::abi::MicaFilterTokenReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6F, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAccessCheck(
    micant::abi::MicaAccessCheckReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x78, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQuerySecurityTelemetry(
    micant::abi::MicaSrmTelemetry* outTel
) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x79, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 12. Milestone 39: Authentic NT I/O Completion Ports (IOCP) & Async OVERLAPPED
// ============================================================================

__declspec(dllexport) uint64_t NtCreateIoCompletion(micant::abi::MicaCreateIocpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7E, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtSetIoCompletion(micant::abi::MicaSetIocpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7F, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtRemoveIoCompletion(micant::abi::MicaRemoveIocpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA4, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAsyncIoFile(micant::abi::MicaAsyncIoReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA5, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtCancelIoFileEx(micant::abi::MicaCancelIoReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA6, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryIoTelemetry(micant::abi::MicaIoTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA7, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

} // extern "C"
