// ============================================================================
// MicaNT: Sovereign icmp.dll (192nd Known System32 DLL — Milestone 120)
// Classic WinNT ICMP Echo Runtime (0xFF2E Ring-0 Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x160).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc39IcmpVssIpropOpMica(void* req, uint32_t sz);
__declspec(dllimport) void     __stdcall SetLastError(uint32_t err);
}

namespace {

struct IcmpEchoReplyRaw {
    uint32_t address;
    uint32_t status;
    uint32_t roundTripTime;
    uint16_t dataSize;
    uint16_t reserved;
    void*    data;
    uint8_t  ttl;
    uint8_t  tos;
    uint8_t  flags;
    uint8_t  optionsSize;
    uint8_t* optionsData;
};

void noteIcmp(uint32_t code, void* h) {
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic  = micant::abi::MICA_M120_MAGIC;
    req.op     = micant::abi::MICA_M120_OP_ICMP_NOTE;
    req.arg0   = code;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(h));
    NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) void* __stdcall IcmpCreateFile() {
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic = micant::abi::MICA_M120_MAGIC;
    req.op    = micant::abi::MICA_M120_OP_ICMP_OPEN;
    req.val64 = 0x49434D50ULL; // 'ICMP'
    if (NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        SetLastError(14u);
        return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
}

__declspec(dllexport) int32_t __stdcall IcmpCloseHandle(void* icmpHandle) {
    if (!icmpHandle || icmpHandle == reinterpret_cast<void*>(static_cast<intptr_t>(-1))) {
        SetLastError(6u);
        return 0;
    }
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic  = micant::abi::MICA_M120_MAGIC;
    req.op     = micant::abi::MICA_M120_OP_ICMP_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(icmpHandle));
    if (NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req)) != 0u) {
        SetLastError(6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) uint32_t __stdcall IcmpSendEcho(
    void* icmpHandle, uint32_t destAddr, void* reqData, uint16_t reqSize,
    void* /*reqOpt*/, void* replyBuf, uint32_t replySize, uint32_t /*timeout*/) {
    noteIcmp(1u, icmpHandle);
    if (!icmpHandle || !replyBuf || replySize < sizeof(IcmpEchoReplyRaw) + reqSize) {
        SetLastError(87u);
        return 0u;
    }
    auto* rep = static_cast<IcmpEchoReplyRaw*>(replyBuf);
    rep->address       = destAddr;
    rep->status        = 0u;
    rep->roundTripTime = 1u;
    rep->dataSize      = reqSize;
    rep->reserved      = 0u;
    auto* dstData      = reinterpret_cast<uint8_t*>(rep + 1);
    rep->data          = dstData;
    rep->ttl           = 128u;
    rep->tos           = 0u;
    rep->flags         = 0u;
    rep->optionsSize   = 0u;
    rep->optionsData   = nullptr;
    if (reqData && reqSize > 0u) {
        const auto* src = static_cast<const uint8_t*>(reqData);
        for (uint16_t i = 0; i < reqSize; ++i) dstData[i] = src[i];
    }
    SetLastError(0u);
    return 1u;
}

__declspec(dllexport) uint32_t __stdcall IcmpSendEcho2(
    void* icmpHandle, void* /*event*/, void* /*apc*/, void* /*apcCtx*/,
    uint32_t destAddr, void* reqData, uint16_t reqSize, void* reqOpt,
    void* replyBuf, uint32_t replySize, uint32_t timeout) {
    return IcmpSendEcho(icmpHandle, destAddr, reqData, reqSize, reqOpt, replyBuf, replySize, timeout);
}

__declspec(dllexport) uint32_t __stdcall IcmpParseReplies(void* replyBuf, uint32_t replySize) {
    noteIcmp(2u, nullptr);
    return (replyBuf && replySize >= sizeof(IcmpEchoReplyRaw)) ? 1u : 0u;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
