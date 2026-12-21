/**
 * @file rpcrt4.cpp
 * @brief Sovereign Windows RPC Runtime DLL (rpcrt4.dll) for MicaNT System32 (Milestone 72).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through ntdll.dll & kernel32.dll IAT!
 *
 * Implements authentic Win64 RPC & UUID APIs:
 *   - Hardware-entropy UUID suite backed by Ring-0 ExUuidCreate:
 *       UuidCreate, UuidCreateSequential, UuidCreateNil, UuidToStringW/A,
 *       UuidFromStringW/A, UuidCompare, UuidEqual, UuidHash, UuidIsNil,
 *       RpcStringFreeW/A
 *   - String Binding & Binding Handle Engine:
 *       RpcStringBindingComposeW/A, RpcStringBindingParseW/A,
 *       RpcBindingFromStringBindingW/A, RpcBindingToStringBindingW/A,
 *       RpcBindingCopy, RpcBindingFree, RpcBindingSetObject, RpcBindingInqObject
 *   - Authentic Local RPC (ncalrpc) Server & Client Runtime over Ring-0 Kernel ALPC
 *     (\RPC Control\<endpoint>) with multi-core AP worker dispatch:
 *       RpcServerUseProtseqEpW/A, RpcServerRegisterIf/Ex/2, RpcServerUnregisterIf,
 *       RpcServerListen, RpcMgmtIsServerListening, RpcMgmtStopServerListening,
 *       RpcMgmtWaitServerListen, RpcEpResolveBinding, I_RpcMapWin32Status,
 *       RpcCallEndpointMica
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll (0 direct syscalls!) ---
__declspec(dllimport) uint64_t NtEventLogOpMica(micant::abi::MicaEventLogOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtAlpcCreatePort(micant::abi::MicaAlpcCreatePortReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcConnectPort(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcAcceptConnectPort(micant::abi::MicaAlpcAcceptPortReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcSendWaitReceivePort(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept;
__declspec(dllimport) uint64_t NtClose(uint64_t handle) noexcept;

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     Sleep(uint32_t ms) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;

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

static constexpr int32_t RPC_S_OK                    = 0;
static constexpr int32_t RPC_S_INVALID_STRING_BINDING= 1700;
static constexpr int32_t RPC_S_INVALID_BINDING       = 1702;
static constexpr int32_t RPC_S_PROTSEQ_NOT_SUPPORTED = 1703;
static constexpr int32_t RPC_S_INVALID_STRING_UUID   = 1705;
static constexpr int32_t RPC_S_INVALID_ENDPOINT_FMT  = 1706;
static constexpr int32_t RPC_S_ALREADY_LISTENING     = 1713;
static constexpr int32_t RPC_S_NO_PROTSEQS_REGISTERED= 1714;
static constexpr int32_t RPC_S_NOT_LISTENING         = 1715;
static constexpr int32_t RPC_S_UNKNOWN_IF            = 1717;
static constexpr int32_t RPC_S_SERVER_UNAVAILABLE    = 1722;
static constexpr int32_t RPC_S_OUT_OF_MEMORY         = 14;
static constexpr int32_t RPC_S_INVALID_ARG           = 87;

static constexpr uint32_t RPC_BINDING_MAGIC          = 0x42435052u; // 'RPCB'

using RpcDispatchFn = uint32_t (*)(
    uint32_t procNum,
    uint32_t clientPid,
    const uint8_t* inData,
    uint32_t inLen,
    uint8_t* outData,
    uint32_t* outLen
) noexcept;

struct RpcServerInterfaceSpec {
    uint32_t                 length;
    micant::abi::MicaDdkGuid interfaceUuid;
    uint16_t                 majorVer;
    uint16_t                 minorVer;
    RpcDispatchFn            dispatchFn;
};

struct RpcBindingObj {
    uint32_t                 magic;
    uint32_t                 hasObjUuid;
    micant::abi::MicaDdkGuid objUuid;
    char                     protseq[24];
    char                     netAddr[64];
    char                     endpoint[64];
    char                     options[64];
};

struct RpcRegisteredIf {
    bool                     inUse;
    micant::abi::MicaDdkGuid uuid;
    RpcDispatchFn            dispatchFn;
};

struct RpcEndpointSlot {
    bool     inUse;
    char     endpoint[64];
    char     portName[64];
    uint64_t connPortHandle;
    uint64_t srvCommHandles[16];
};

static RpcEndpointSlot g_endpoints[4]{};
static RpcRegisteredIf g_interfaces[8]{};
static volatile uint32_t g_isListening    = 0u;
static volatile uint32_t g_stopRequested  = 0u;
static void*             g_listenThread   = nullptr;
static volatile uint32_t g_callsHandled   = 0u;

static inline char rpcLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static size_t rpcStrLenA(const char* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static bool rpcStrEqIA(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (rpcLower(*a++) != rpcLower(*b++)) return false;
    }
    return *a == '\0' && *b == '\0';
}

static void rpcCopyA(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static void rpcCopyWToA(char* dst, size_t cap, const uint16_t* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = static_cast<char>(src[i] & 0x7Fu); ++i; }
    }
    dst[i] = '\0';
}

static uint16_t* rpcDupAToW(const char* s) noexcept {
    size_t n = rpcStrLenA(s);
    auto* out = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), 8u /*HEAP_ZERO_MEMORY*/, (n + 1u) * sizeof(uint16_t)));
    if (!out) return nullptr;
    for (size_t i = 0u; i < n; ++i) out[i] = static_cast<uint16_t>(static_cast<uint8_t>(s[i]));
    out[n] = 0u;
    return out;
}

static uint8_t* rpcDupAToA(const char* s) noexcept {
    size_t n = rpcStrLenA(s);
    auto* out = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, n + 1u));
    if (!out) return nullptr;
    for (size_t i = 0u; i < n; ++i) out[i] = static_cast<uint8_t>(s[i]);
    out[n] = 0u;
    return out;
}

static bool rpcGuidIsZero(const micant::abi::MicaDdkGuid& g) noexcept {
    if (g.data1 != 0u || g.data2 != 0u || g.data3 != 0u) return false;
    for (size_t i = 0u; i < 8u; ++i) if (g.data4[i] != 0u) return false;
    return true;
}

static bool rpcGuidEqual(const micant::abi::MicaDdkGuid& a, const micant::abi::MicaDdkGuid& b) noexcept {
    if (a.data1 != b.data1 || a.data2 != b.data2 || a.data3 != b.data3) return false;
    for (size_t i = 0u; i < 8u; ++i) if (a.data4[i] != b.data4[i]) return false;
    return true;
}

static void rpcFormatUuidA(const micant::abi::MicaDdkGuid& g, char out[40]) noexcept {
    static constexpr char kHex[] = "0123456789abcdef";
    size_t p = 0u;
    auto putHex = [&](uint32_t v, int digits) noexcept {
        for (int i = digits - 1; i >= 0; --i) out[p++] = kHex[(v >> (i * 4)) & 0xFu];
    };
    putHex(g.data1, 8); out[p++] = '-';
    putHex(g.data2, 4); out[p++] = '-';
    putHex(g.data3, 4); out[p++] = '-';
    putHex(g.data4[0], 2); putHex(g.data4[1], 2); out[p++] = '-';
    for (int i = 2; i < 8; ++i) putHex(g.data4[i], 2);
    out[p] = '\0';
}

static int32_t rpcHexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool rpcParseUuidA(const char* s, micant::abi::MicaDdkGuid& out) noexcept {
    if (!s) return false;
    size_t len = rpcStrLenA(s);
    if (len == 38u && s[0] == '{' && s[37] == '}') { ++s; len = 36u; }
    if (len != 36u) return false;
    if (s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;
    auto parseN = [&](size_t off, int digits, uint32_t& v) noexcept -> bool {
        uint32_t acc = 0u;
        for (int i = 0; i < digits; ++i) {
            int32_t d = rpcHexVal(s[off + static_cast<size_t>(i)]);
            if (d < 0) return false;
            acc = (acc << 4) | static_cast<uint32_t>(d);
        }
        v = acc;
        return true;
    };
    uint32_t d1 = 0u, d2 = 0u, d3 = 0u, tmp = 0u;
    if (!parseN(0u, 8, d1) || !parseN(9u, 4, d2) || !parseN(14u, 4, d3)) return false;
    micant::abi::MicaDdkGuid g{};
    g.data1 = d1; g.data2 = static_cast<uint16_t>(d2); g.data3 = static_cast<uint16_t>(d3);
    if (!parseN(19u, 2, tmp)) return false; g.data4[0] = static_cast<uint8_t>(tmp);
    if (!parseN(21u, 2, tmp)) return false; g.data4[1] = static_cast<uint8_t>(tmp);
    for (int i = 0; i < 6; ++i) {
        if (!parseN(24u + static_cast<size_t>(i) * 2u, 2, tmp)) return false;
        g.data4[2 + i] = static_cast<uint8_t>(tmp);
    }
    out = g;
    return true;
}

static bool rpcComposeBindingA(
    const char* objUuid,
    const char* protseq,
    const char* netAddr,
    const char* endpoint,
    const char* options,
    char* outBuf,
    size_t outCap
) noexcept {
    size_t pos = 0u;
    auto app = [&](const char* s) noexcept {
        if (!s) return;
        while (*s && pos + 1u < outCap) outBuf[pos++] = *s++;
    };
    auto appCh = [&](char c) noexcept {
        if (pos + 1u < outCap) outBuf[pos++] = c;
    };
    if (objUuid && objUuid[0]) { app(objUuid); appCh('@'); }
    if (protseq && protseq[0]) { app(protseq); appCh(':'); }
    if (netAddr && netAddr[0]) { app(netAddr); }
    if ((endpoint && endpoint[0]) || (options && options[0])) {
        appCh('[');
        if (endpoint && endpoint[0]) app(endpoint);
        if (options && options[0]) {
            if (endpoint && endpoint[0]) appCh(',');
            app(options);
        }
        appCh(']');
    }
    outBuf[pos] = '\0';
    return pos > 0u;
}

static bool rpcParseBindingA(
    const char* str,
    char objUuid[48],
    char protseq[24],
    char netAddr[64],
    char endpoint[64],
    char options[64]
) noexcept {
    objUuid[0] = protseq[0] = netAddr[0] = endpoint[0] = options[0] = '\0';
    if (!str || !str[0]) return false;

    const char* p = str;
    // Optional ObjUuid@
    const char* at = nullptr;
    for (const char* q = p; *q && *q != ':' && *q != '['; ++q) {
        if (*q == '@') { at = q; break; }
    }
    if (at) {
        size_t n = static_cast<size_t>(at - p);
        if (n >= 48u) return false;
        for (size_t i = 0u; i < n; ++i) objUuid[i] = p[i];
        objUuid[n] = '\0';
        p = at + 1;
    }

    // Protseq:
    const char* colon = nullptr;
    for (const char* q = p; *q && *q != '['; ++q) {
        if (*q == ':') { colon = q; break; }
    }
    if (!colon || colon == p) return false;
    {
        size_t n = static_cast<size_t>(colon - p);
        if (n >= 24u) return false;
        for (size_t i = 0u; i < n; ++i) protseq[i] = p[i];
        protseq[n] = '\0';
    }
    p = colon + 1;

    // NetworkAddr (up to '[' or NUL)
    const char* lbr = nullptr;
    for (const char* q = p; *q; ++q) {
        if (*q == '[') { lbr = q; break; }
    }
    size_t naLen = lbr ? static_cast<size_t>(lbr - p) : rpcStrLenA(p);
    if (naLen >= 64u) return false;
    for (size_t i = 0u; i < naLen; ++i) netAddr[i] = p[i];
    netAddr[naLen] = '\0';

    if (lbr) {
        const char* epStart = lbr + 1;
        const char* rbr = nullptr;
        for (const char* q = epStart; *q; ++q) {
            if (*q == ']') { rbr = q; break; }
        }
        if (!rbr) return false;
        const char* comma = nullptr;
        for (const char* q = epStart; q < rbr; ++q) {
            if (*q == ',') { comma = q; break; }
        }
        const char* epEnd = comma ? comma : rbr;
        size_t epLen = static_cast<size_t>(epEnd - epStart);
        if (epLen >= 64u) return false;
        for (size_t i = 0u; i < epLen; ++i) endpoint[i] = epStart[i];
        endpoint[epLen] = '\0';
        if (comma) {
            const char* optStart = comma + 1;
            size_t optLen = static_cast<size_t>(rbr - optStart);
            if (optLen >= 64u) return false;
            for (size_t i = 0u; i < optLen; ++i) options[i] = optStart[i];
            options[optLen] = '\0';
        }
    }
    return true;
}

static RpcDispatchFn findRegisteredDispatch(const micant::abi::MicaDdkGuid& uuid) noexcept {
    RpcDispatchFn fallback = nullptr;
    for (size_t i = 0u; i < 8u; ++i) {
        if (!g_interfaces[i].inUse) continue;
        if (rpcGuidEqual(g_interfaces[i].uuid, uuid)) return g_interfaces[i].dispatchFn;
        if (!fallback) fallback = g_interfaces[i].dispatchFn;
    }
    return rpcGuidIsZero(uuid) ? fallback : nullptr;
}

static uint32_t RpcAlpcServerThreadProc(void* /*param*/) noexcept {
    while (__atomic_load_n(&g_stopRequested, __ATOMIC_ACQUIRE) == 0u) {
        bool didWork = false;
        for (size_t e = 0u; e < 4u; ++e) {
            auto& ep = g_endpoints[e];
            if (!ep.inUse || ep.connPortHandle == 0ULL) continue;

            micant::abi::MicaAlpcMessagePacket rxPkt{};
            micant::abi::MicaAlpcSendWaitRecvReq swr{};
            swr.portHandle    = ep.connPortHandle;
            swr.flags         = micant::abi::MICA_ALPC_MSGFLG_NONBLOCK;
            swr.recvPacketVa  = reinterpret_cast<uint64_t>(&rxPkt);

            uint64_t st = NtAlpcSendWaitReceivePort(&swr);
            if (st != 0ULL) continue;
            didWork = true;

            if (rxPkt.header.type == micant::abi::MICA_LPC_CONNECTION_REQUEST) {
                size_t connSlot = 0u;
                for (size_t s = 1u; s < 16u; ++s) {
                    if (ep.srvCommHandles[s] == 0ULL) { connSlot = s; break; }
                }
                micant::abi::MicaAlpcAcceptPortReq acc{};
                acc.connectionPortHandle = ep.connPortHandle;
                acc.acceptConnection     = (connSlot != 0u) ? 1u : 0u;
                acc.messageId            = rxPkt.header.messageId;
                acc.portContext          = static_cast<uint64_t>(connSlot);
                if (NtAlpcAcceptConnectPort(&acc) == 0ULL && connSlot != 0u && acc.outServerCommHandle != 0ULL) {
                    ep.srvCommHandles[connSlot] = acc.outServerCommHandle;
                }
            } else if (rxPkt.header.type == micant::abi::MICA_LPC_REQUEST) {
                uint64_t slot = rxPkt.header.contextValue;
                uint64_t hSrv = (slot > 0ULL && slot < 16ULL) ? ep.srvCommHandles[slot] : 0ULL;

                micant::abi::MicaRpcWireMessage reqMsg{};
                micant::abi::MicaRpcWireMessage repMsg{};
                repMsg.magic     = micant::abi::MICA_RPC_WIRE_MAGIC;
                repMsg.rpcStatus = static_cast<uint32_t>(RPC_S_UNKNOWN_IF);
                repMsg.serverPid = GetCurrentProcessId();
                repMsg.serverCpu = GetCurrentProcessorNumber();
                repMsg.clientPid = rxPkt.header.clientPid;

                if (rxPkt.header.dataLength >= 48u && rxPkt.header.dataLength <= sizeof(reqMsg)) {
                    memcpy(&reqMsg, rxPkt.data, rxPkt.header.dataLength);
                    if (reqMsg.magic == micant::abi::MICA_RPC_WIRE_MAGIC) {
                        repMsg.procNum       = reqMsg.procNum;
                        repMsg.interfaceUuid = reqMsg.interfaceUuid;
                        uint32_t inLen = (reqMsg.dataLen <= micant::abi::MICA_RPC_WIRE_MAX_DATA)
                            ? reqMsg.dataLen : micant::abi::MICA_RPC_WIRE_MAX_DATA;
                        RpcDispatchFn fn = findRegisteredDispatch(reqMsg.interfaceUuid);
                        if (fn) {
                            uint32_t outLen = micant::abi::MICA_RPC_WIRE_MAX_DATA;
                            repMsg.rpcStatus = fn(reqMsg.procNum, rxPkt.header.clientPid,
                                                  reqMsg.data, inLen, repMsg.data, &outLen);
                            repMsg.dataLen = (outLen <= micant::abi::MICA_RPC_WIRE_MAX_DATA)
                                ? outLen : micant::abi::MICA_RPC_WIRE_MAX_DATA;
                            __atomic_add_fetch(&g_callsHandled, 1u, __ATOMIC_RELAXED);
                        }
                    }
                }

                if (hSrv != 0ULL) {
                    micant::abi::MicaAlpcMessagePacket txPkt{};
                    uint16_t wireBytes = static_cast<uint16_t>(48u + repMsg.dataLen);
                    txPkt.header.dataLength  = wireBytes;
                    txPkt.header.totalLength = static_cast<uint16_t>(sizeof(micant::abi::MicaAlpcPortMessage) + wireBytes);
                    txPkt.header.type        = micant::abi::MICA_LPC_REPLY;
                    txPkt.header.messageId   = rxPkt.header.messageId;
                    memcpy(txPkt.data, &repMsg, wireBytes);

                    micant::abi::MicaAlpcSendWaitRecvReq repSwr{};
                    repSwr.portHandle   = hSrv;
                    repSwr.sendPacketVa = reinterpret_cast<uint64_t>(&txPkt);
                    (void)NtAlpcSendWaitReceivePort(&repSwr);
                    // Close server comm handle after single-call reply or keep slot clean on disconnect
                    (void)NtClose(hSrv);
                    ep.srvCommHandles[slot] = 0ULL;
                }
            }
        }
        if (!didWork) Sleep(1u);
    }

    // Tear down all server comm & connection ALPC ports cleanly (zero leaks!)
    for (size_t e = 0u; e < 4u; ++e) {
        auto& ep = g_endpoints[e];
        if (!ep.inUse) continue;
        for (size_t s = 0u; s < 16u; ++s) {
            if (ep.srvCommHandles[s] != 0ULL) {
                (void)NtClose(ep.srvCommHandles[s]);
                ep.srvCommHandles[s] = 0ULL;
            }
        }
        if (ep.connPortHandle != 0ULL) {
            (void)NtClose(ep.connPortHandle);
            ep.connPortHandle = 0ULL;
        }
        ep.inUse = false;
    }
    __atomic_store_n(&g_isListening, 0u, __ATOMIC_RELEASE);
    return 0u;
}

} // namespace

// ============================================================================
// 1. Authentic Win64 UUID Suite (Backed by Ring-0 Hardware Entropy ExUuidCreate)
// ============================================================================

__declspec(dllexport) int32_t UuidCreate(micant::abi::MicaDdkGuid* Uuid) noexcept {
    if (!Uuid) return RPC_S_INVALID_ARG;
    micant::abi::MicaEventLogOpReq req{};
    req.op           = micant::abi::MICA_EVTLOG_OP_UUID_CREATE;
    req.param0       = 0u; // RFC 4122 Version 4
    req.userBufVa    = reinterpret_cast<uint64_t>(Uuid);
    req.userBufBytes = sizeof(*Uuid);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    return (st == 0ULL) ? RPC_S_OK : RPC_S_INVALID_ARG;
}

__declspec(dllexport) int32_t UuidCreateSequential(micant::abi::MicaDdkGuid* Uuid) noexcept {
    if (!Uuid) return RPC_S_INVALID_ARG;
    micant::abi::MicaEventLogOpReq req{};
    req.op           = micant::abi::MICA_EVTLOG_OP_UUID_CREATE;
    req.param0       = 1u; // Monotonic sequential
    req.userBufVa    = reinterpret_cast<uint64_t>(Uuid);
    req.userBufBytes = sizeof(*Uuid);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    return (st == 0ULL) ? RPC_S_OK : RPC_S_INVALID_ARG;
}

__declspec(dllexport) int32_t UuidCreateNil(micant::abi::MicaDdkGuid* NilUuid) noexcept {
    if (!NilUuid) return RPC_S_INVALID_ARG;
    memset(NilUuid, 0, sizeof(*NilUuid));
    return RPC_S_OK;
}

__declspec(dllexport) int32_t UuidToStringW(const micant::abi::MicaDdkGuid* Uuid, uint16_t** StringUuid) noexcept {
    if (!StringUuid) return RPC_S_INVALID_ARG;
    micant::abi::MicaDdkGuid nil{};
    char buf[40]{};
    rpcFormatUuidA(Uuid ? *Uuid : nil, buf);
    uint16_t* w = rpcDupAToW(buf);
    if (!w) return RPC_S_OUT_OF_MEMORY;
    *StringUuid = w;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t UuidToStringA(const micant::abi::MicaDdkGuid* Uuid, uint8_t** StringUuid) noexcept {
    if (!StringUuid) return RPC_S_INVALID_ARG;
    micant::abi::MicaDdkGuid nil{};
    char buf[40]{};
    rpcFormatUuidA(Uuid ? *Uuid : nil, buf);
    uint8_t* a = rpcDupAToA(buf);
    if (!a) return RPC_S_OUT_OF_MEMORY;
    *StringUuid = a;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t UuidFromStringW(const uint16_t* StringUuid, micant::abi::MicaDdkGuid* Uuid) noexcept {
    if (!Uuid) return RPC_S_INVALID_ARG;
    if (!StringUuid || StringUuid[0] == 0u) {
        memset(Uuid, 0, sizeof(*Uuid));
        return RPC_S_OK;
    }
    char buf[48]{};
    rpcCopyWToA(buf, sizeof(buf), StringUuid);
    return rpcParseUuidA(buf, *Uuid) ? RPC_S_OK : RPC_S_INVALID_STRING_UUID;
}

__declspec(dllexport) int32_t UuidFromStringA(const uint8_t* StringUuid, micant::abi::MicaDdkGuid* Uuid) noexcept {
    if (!Uuid) return RPC_S_INVALID_ARG;
    if (!StringUuid || StringUuid[0] == 0u) {
        memset(Uuid, 0, sizeof(*Uuid));
        return RPC_S_OK;
    }
    return rpcParseUuidA(reinterpret_cast<const char*>(StringUuid), *Uuid) ? RPC_S_OK : RPC_S_INVALID_STRING_UUID;
}

__declspec(dllexport) int32_t UuidCompare(
    const micant::abi::MicaDdkGuid* Uuid1,
    const micant::abi::MicaDdkGuid* Uuid2,
    int32_t* Status
) noexcept {
    if (Status) *Status = RPC_S_OK;
    micant::abi::MicaDdkGuid nil{};
    const auto& a = Uuid1 ? *Uuid1 : nil;
    const auto& b = Uuid2 ? *Uuid2 : nil;
    if (a.data1 != b.data1) return (a.data1 < b.data1) ? -1 : 1;
    if (a.data2 != b.data2) return (a.data2 < b.data2) ? -1 : 1;
    if (a.data3 != b.data3) return (a.data3 < b.data3) ? -1 : 1;
    for (size_t i = 0u; i < 8u; ++i) {
        if (a.data4[i] != b.data4[i]) return (a.data4[i] < b.data4[i]) ? -1 : 1;
    }
    return 0;
}

__declspec(dllexport) int32_t UuidEqual(
    const micant::abi::MicaDdkGuid* Uuid1,
    const micant::abi::MicaDdkGuid* Uuid2,
    int32_t* Status
) noexcept {
    return (UuidCompare(Uuid1, Uuid2, Status) == 0) ? 1 : 0;
}

__declspec(dllexport) uint16_t UuidHash(const micant::abi::MicaDdkGuid* Uuid, int32_t* Status) noexcept {
    if (Status) *Status = RPC_S_OK;
    if (!Uuid) return 0u;
    uint32_t h = Uuid->data1 ^ (static_cast<uint32_t>(Uuid->data2) << 16) ^ Uuid->data3;
    for (size_t i = 0u; i < 8u; ++i) h = (h * 33u) ^ Uuid->data4[i];
    return static_cast<uint16_t>((h ^ (h >> 16)) & 0xFFFFu);
}

__declspec(dllexport) int32_t UuidIsNil(const micant::abi::MicaDdkGuid* Uuid, int32_t* Status) noexcept {
    if (Status) *Status = RPC_S_OK;
    return (!Uuid || rpcGuidIsZero(*Uuid)) ? 1 : 0;
}

__declspec(dllexport) int32_t RpcStringFreeW(uint16_t** String) noexcept {
    if (!String) return RPC_S_INVALID_ARG;
    if (*String) {
        HeapFree(GetProcessHeap(), 0u, *String);
        *String = nullptr;
    }
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcStringFreeA(uint8_t** String) noexcept {
    if (!String) return RPC_S_INVALID_ARG;
    if (*String) {
        HeapFree(GetProcessHeap(), 0u, *String);
        *String = nullptr;
    }
    return RPC_S_OK;
}

// ============================================================================
// 2. String Binding Composition, Parsing & Binding Handle Lifecycle
// ============================================================================

__declspec(dllexport) int32_t RpcStringBindingComposeW(
    const uint16_t* ObjUuid,
    const uint16_t* Protseq,
    const uint16_t* NetworkAddr,
    const uint16_t* Endpoint,
    const uint16_t* Options,
    uint16_t** StringBinding
) noexcept {
    if (!StringBinding) return RPC_S_INVALID_ARG;
    char o[48]{}, ps[24]{}, na[64]{}, ep[64]{}, opt[64]{}, out[256]{};
    rpcCopyWToA(o, sizeof(o), ObjUuid);
    rpcCopyWToA(ps, sizeof(ps), Protseq);
    rpcCopyWToA(na, sizeof(na), NetworkAddr);
    rpcCopyWToA(ep, sizeof(ep), Endpoint);
    rpcCopyWToA(opt, sizeof(opt), Options);
    if (!rpcComposeBindingA(o, ps, na, ep, opt, out, sizeof(out))) return RPC_S_INVALID_STRING_BINDING;
    uint16_t* w = rpcDupAToW(out);
    if (!w) return RPC_S_OUT_OF_MEMORY;
    *StringBinding = w;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcStringBindingComposeA(
    const uint8_t* ObjUuid,
    const uint8_t* Protseq,
    const uint8_t* NetworkAddr,
    const uint8_t* Endpoint,
    const uint8_t* Options,
    uint8_t** StringBinding
) noexcept {
    if (!StringBinding) return RPC_S_INVALID_ARG;
    char out[256]{};
    if (!rpcComposeBindingA(
            reinterpret_cast<const char*>(ObjUuid),
            reinterpret_cast<const char*>(Protseq),
            reinterpret_cast<const char*>(NetworkAddr),
            reinterpret_cast<const char*>(Endpoint),
            reinterpret_cast<const char*>(Options),
            out, sizeof(out))) {
        return RPC_S_INVALID_STRING_BINDING;
    }
    uint8_t* a = rpcDupAToA(out);
    if (!a) return RPC_S_OUT_OF_MEMORY;
    *StringBinding = a;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcStringBindingParseW(
    const uint16_t* StringBinding,
    uint16_t** ObjUuid,
    uint16_t** Protseq,
    uint16_t** NetworkAddr,
    uint16_t** Endpoint,
    uint16_t** NetworkOptions
) noexcept {
    if (!StringBinding) return RPC_S_INVALID_STRING_BINDING;
    char inA[256]{}, o[48]{}, ps[24]{}, na[64]{}, ep[64]{}, opt[64]{};
    rpcCopyWToA(inA, sizeof(inA), StringBinding);
    if (!rpcParseBindingA(inA, o, ps, na, ep, opt)) return RPC_S_INVALID_STRING_BINDING;
    if (ObjUuid)        *ObjUuid        = rpcDupAToW(o);
    if (Protseq)        *Protseq        = rpcDupAToW(ps);
    if (NetworkAddr)    *NetworkAddr    = rpcDupAToW(na);
    if (Endpoint)       *Endpoint       = rpcDupAToW(ep);
    if (NetworkOptions) *NetworkOptions = rpcDupAToW(opt);
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcStringBindingParseA(
    const uint8_t* StringBinding,
    uint8_t** ObjUuid,
    uint8_t** Protseq,
    uint8_t** NetworkAddr,
    uint8_t** Endpoint,
    uint8_t** NetworkOptions
) noexcept {
    if (!StringBinding) return RPC_S_INVALID_STRING_BINDING;
    char o[48]{}, ps[24]{}, na[64]{}, ep[64]{}, opt[64]{};
    if (!rpcParseBindingA(reinterpret_cast<const char*>(StringBinding), o, ps, na, ep, opt)) {
        return RPC_S_INVALID_STRING_BINDING;
    }
    if (ObjUuid)        *ObjUuid        = rpcDupAToA(o);
    if (Protseq)        *Protseq        = rpcDupAToA(ps);
    if (NetworkAddr)    *NetworkAddr    = rpcDupAToA(na);
    if (Endpoint)       *Endpoint       = rpcDupAToA(ep);
    if (NetworkOptions) *NetworkOptions = rpcDupAToA(opt);
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingFromStringBindingW(const uint16_t* StringBinding, void** Binding) noexcept {
    if (!Binding) return RPC_S_INVALID_ARG;
    *Binding = nullptr;
    if (!StringBinding) return RPC_S_INVALID_STRING_BINDING;
    char inA[256]{}, o[48]{}, ps[24]{}, na[64]{}, ep[64]{}, opt[64]{};
    rpcCopyWToA(inA, sizeof(inA), StringBinding);
    if (!rpcParseBindingA(inA, o, ps, na, ep, opt)) return RPC_S_INVALID_STRING_BINDING;
    if (!rpcStrEqIA(ps, "ncalrpc") && !rpcStrEqIA(ps, "ncacn_np") && !rpcStrEqIA(ps, "ncacn_ip_tcp")) {
        return RPC_S_PROTSEQ_NOT_SUPPORTED;
    }
    auto* obj = static_cast<RpcBindingObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(RpcBindingObj)));
    if (!obj) return RPC_S_OUT_OF_MEMORY;
    obj->magic = RPC_BINDING_MAGIC;
    if (o[0]) {
        if (!rpcParseUuidA(o, obj->objUuid)) {
            HeapFree(GetProcessHeap(), 0u, obj);
            return RPC_S_INVALID_STRING_UUID;
        }
        obj->hasObjUuid = 1u;
    }
    rpcCopyA(obj->protseq, sizeof(obj->protseq), ps);
    rpcCopyA(obj->netAddr, sizeof(obj->netAddr), na);
    rpcCopyA(obj->endpoint, sizeof(obj->endpoint), ep);
    rpcCopyA(obj->options, sizeof(obj->options), opt);
    *Binding = obj;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingFromStringBindingA(const uint8_t* StringBinding, void** Binding) noexcept {
    if (!StringBinding) return RPC_S_INVALID_STRING_BINDING;
    uint16_t* w = rpcDupAToW(reinterpret_cast<const char*>(StringBinding));
    if (!w) return RPC_S_OUT_OF_MEMORY;
    int32_t st = RpcBindingFromStringBindingW(w, Binding);
    HeapFree(GetProcessHeap(), 0u, w);
    return st;
}

__declspec(dllexport) int32_t RpcBindingToStringBindingW(void* Binding, uint16_t** StringBinding) noexcept {
    if (!StringBinding) return RPC_S_INVALID_ARG;
    auto* obj = static_cast<RpcBindingObj*>(Binding);
    if (!obj || obj->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    char uuidStr[40]{}, out[256]{};
    if (obj->hasObjUuid) rpcFormatUuidA(obj->objUuid, uuidStr);
    rpcComposeBindingA(obj->hasObjUuid ? uuidStr : nullptr, obj->protseq, obj->netAddr, obj->endpoint, obj->options, out, sizeof(out));
    uint16_t* w = rpcDupAToW(out);
    if (!w) return RPC_S_OUT_OF_MEMORY;
    *StringBinding = w;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingToStringBindingA(void* Binding, uint8_t** StringBinding) noexcept {
    if (!StringBinding) return RPC_S_INVALID_ARG;
    auto* obj = static_cast<RpcBindingObj*>(Binding);
    if (!obj || obj->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    char uuidStr[40]{}, out[256]{};
    if (obj->hasObjUuid) rpcFormatUuidA(obj->objUuid, uuidStr);
    rpcComposeBindingA(obj->hasObjUuid ? uuidStr : nullptr, obj->protseq, obj->netAddr, obj->endpoint, obj->options, out, sizeof(out));
    uint8_t* a = rpcDupAToA(out);
    if (!a) return RPC_S_OUT_OF_MEMORY;
    *StringBinding = a;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingCopy(void* SourceBinding, void** DestinationBinding) noexcept {
    if (!DestinationBinding) return RPC_S_INVALID_ARG;
    auto* src = static_cast<RpcBindingObj*>(SourceBinding);
    if (!src || src->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    auto* dst = static_cast<RpcBindingObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(RpcBindingObj)));
    if (!dst) return RPC_S_OUT_OF_MEMORY;
    *dst = *src;
    *DestinationBinding = dst;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingFree(void** Binding) noexcept {
    if (!Binding || !*Binding) return RPC_S_INVALID_BINDING;
    auto* obj = static_cast<RpcBindingObj*>(*Binding);
    if (obj->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    obj->magic = 0u;
    HeapFree(GetProcessHeap(), 0u, obj);
    *Binding = nullptr;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingSetObject(void* Binding, const micant::abi::MicaDdkGuid* ObjectUuid) noexcept {
    auto* obj = static_cast<RpcBindingObj*>(Binding);
    if (!obj || obj->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    if (!ObjectUuid || rpcGuidIsZero(*ObjectUuid)) {
        memset(&obj->objUuid, 0, sizeof(obj->objUuid));
        obj->hasObjUuid = 0u;
    } else {
        obj->objUuid    = *ObjectUuid;
        obj->hasObjUuid = 1u;
    }
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcBindingInqObject(void* Binding, micant::abi::MicaDdkGuid* ObjectUuid) noexcept {
    auto* obj = static_cast<RpcBindingObj*>(Binding);
    if (!obj || obj->magic != RPC_BINDING_MAGIC || !ObjectUuid) return RPC_S_INVALID_BINDING;
    *ObjectUuid = obj->objUuid;
    return RPC_S_OK;
}

// ============================================================================
// 3. Authentic Local RPC (ncalrpc) Server & Client Runtime over Kernel ALPC
// ============================================================================

__declspec(dllexport) int32_t RpcServerUseProtseqEpW(
    const uint16_t* Protseq,
    uint32_t /*MaxCalls*/,
    const uint16_t* Endpoint,
    void* /*SecurityDescriptor*/
) noexcept {
    if (!Protseq || !Endpoint || Endpoint[0] == 0u) return RPC_S_INVALID_ARG;
    char ps[24]{}, ep[64]{};
    rpcCopyWToA(ps, sizeof(ps), Protseq);
    rpcCopyWToA(ep, sizeof(ep), Endpoint);
    if (!rpcStrEqIA(ps, "ncalrpc")) return RPC_S_PROTSEQ_NOT_SUPPORTED;

    size_t slot = 4u;
    for (size_t i = 0u; i < 4u; ++i) {
        if (g_endpoints[i].inUse && rpcStrEqIA(g_endpoints[i].endpoint, ep)) return RPC_S_OK;
        if (!g_endpoints[i].inUse && slot == 4u) slot = i;
    }
    if (slot == 4u) return RPC_S_OUT_OF_MEMORY;

    char portName[64]{};
    static constexpr char kPref[] = "\\RPC Control\\";
    size_t p = 0u;
    for (size_t k = 0u; kPref[k] && p + 1u < sizeof(portName); ++k) portName[p++] = kPref[k];
    for (size_t k = 0u; ep[k] && p + 1u < sizeof(portName); ++k) portName[p++] = ep[k];
    portName[p] = '\0';

    micant::abi::MicaAlpcCreatePortReq creq{};
    rpcCopyA(creq.portName, sizeof(creq.portName), portName);
    creq.maxMessageLength = micant::abi::MICA_ALPC_MAX_PAYLOAD;
    uint64_t st = NtAlpcCreatePort(&creq);
    if (st != 0ULL || creq.outPortHandle == 0ULL) return RPC_S_INVALID_ENDPOINT_FMT;

    auto& dst = g_endpoints[slot];
    memset(&dst, 0, sizeof(dst));
    dst.inUse          = true;
    dst.connPortHandle = creq.outPortHandle;
    rpcCopyA(dst.endpoint, sizeof(dst.endpoint), ep);
    rpcCopyA(dst.portName, sizeof(dst.portName), portName);
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcServerUseProtseqEpA(
    const uint8_t* Protseq,
    uint32_t MaxCalls,
    const uint8_t* Endpoint,
    void* SecurityDescriptor
) noexcept {
    if (!Protseq || !Endpoint) return RPC_S_INVALID_ARG;
    uint16_t* wPs = rpcDupAToW(reinterpret_cast<const char*>(Protseq));
    uint16_t* wEp = rpcDupAToW(reinterpret_cast<const char*>(Endpoint));
    int32_t st = (wPs && wEp) ? RpcServerUseProtseqEpW(wPs, MaxCalls, wEp, SecurityDescriptor) : RPC_S_OUT_OF_MEMORY;
    if (wPs) HeapFree(GetProcessHeap(), 0u, wPs);
    if (wEp) HeapFree(GetProcessHeap(), 0u, wEp);
    return st;
}

__declspec(dllexport) int32_t RpcServerRegisterIf(void* IfSpec, micant::abi::MicaDdkGuid* /*MgrTypeUuid*/, void* MgrEpv) noexcept {
    if (!IfSpec) return RPC_S_INVALID_ARG;
    const auto* spec = static_cast<const RpcServerInterfaceSpec*>(IfSpec);
    RpcDispatchFn fn = MgrEpv ? reinterpret_cast<RpcDispatchFn>(MgrEpv) : spec->dispatchFn;
    for (size_t i = 0u; i < 8u; ++i) {
        if (!g_interfaces[i].inUse || rpcGuidEqual(g_interfaces[i].uuid, spec->interfaceUuid)) {
            g_interfaces[i].inUse      = true;
            g_interfaces[i].uuid       = spec->interfaceUuid;
            g_interfaces[i].dispatchFn = fn;
            return RPC_S_OK;
        }
    }
    return RPC_S_OUT_OF_MEMORY;
}

__declspec(dllexport) int32_t RpcServerRegisterIfEx(
    void* IfSpec, micant::abi::MicaDdkGuid* MgrTypeUuid, void* MgrEpv,
    uint32_t /*Flags*/, uint32_t /*MaxCalls*/, void* /*IfCallback*/
) noexcept {
    return RpcServerRegisterIf(IfSpec, MgrTypeUuid, MgrEpv);
}

__declspec(dllexport) int32_t RpcServerRegisterIf2(
    void* IfSpec, micant::abi::MicaDdkGuid* MgrTypeUuid, void* MgrEpv,
    uint32_t /*Flags*/, uint32_t /*MaxCalls*/, uint32_t /*MaxRpcSize*/, void* /*IfCallback*/
) noexcept {
    return RpcServerRegisterIf(IfSpec, MgrTypeUuid, MgrEpv);
}

__declspec(dllexport) int32_t RpcServerUnregisterIf(
    void* IfSpec, micant::abi::MicaDdkGuid* /*MgrTypeUuid*/, uint32_t /*WaitForCalls*/
) noexcept {
    if (!IfSpec) {
        for (size_t i = 0u; i < 8u; ++i) g_interfaces[i].inUse = false;
        return RPC_S_OK;
    }
    const auto* spec = static_cast<const RpcServerInterfaceSpec*>(IfSpec);
    for (size_t i = 0u; i < 8u; ++i) {
        if (g_interfaces[i].inUse && rpcGuidEqual(g_interfaces[i].uuid, spec->interfaceUuid)) {
            g_interfaces[i].inUse = false;
            return RPC_S_OK;
        }
    }
    return RPC_S_UNKNOWN_IF;
}

__declspec(dllexport) int32_t RpcServerListen(uint32_t /*MinimumCallThreads*/, uint32_t /*MaxCalls*/, uint32_t DontWait) noexcept {
    if (__atomic_load_n(&g_isListening, __ATOMIC_ACQUIRE) != 0u) return RPC_S_ALREADY_LISTENING;
    bool anyEp = false;
    for (size_t i = 0u; i < 4u; ++i) if (g_endpoints[i].inUse) { anyEp = true; break; }
    if (!anyEp) return RPC_S_NO_PROTSEQS_REGISTERED;

    __atomic_store_n(&g_stopRequested, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_isListening, 1u, __ATOMIC_RELEASE);
    uint32_t tid = 0u;
    g_listenThread = CreateThread(nullptr, 0u, &RpcAlpcServerThreadProc, nullptr, 0u, &tid);
    if (!g_listenThread) {
        __atomic_store_n(&g_isListening, 0u, __ATOMIC_RELEASE);
        return RPC_S_OUT_OF_MEMORY;
    }
    if (DontWait == 0u) {
        WaitForSingleObject(g_listenThread, 0xFFFFFFFFu);
        CloseHandle(g_listenThread);
        g_listenThread = nullptr;
    }
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcMgmtIsServerListening(void* /*Binding*/) noexcept {
    return (__atomic_load_n(&g_isListening, __ATOMIC_ACQUIRE) != 0u) ? RPC_S_OK : RPC_S_NOT_LISTENING;
}

__declspec(dllexport) int32_t RpcMgmtStopServerListening(void* /*Binding*/) noexcept {
    if (__atomic_load_n(&g_isListening, __ATOMIC_ACQUIRE) == 0u) return RPC_S_NOT_LISTENING;
    __atomic_store_n(&g_stopRequested, 1u, __ATOMIC_RELEASE);
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcMgmtWaitServerListen() noexcept {
    if (g_listenThread) {
        WaitForSingleObject(g_listenThread, 10000u);
        CloseHandle(g_listenThread);
        g_listenThread = nullptr;
    }
    return RPC_S_OK;
}

__declspec(dllexport) int32_t RpcEpResolveBinding(void* Binding, void* /*IfSpec*/) noexcept {
    auto* obj = static_cast<RpcBindingObj*>(Binding);
    if (!obj || obj->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    return RPC_S_OK;
}

__declspec(dllexport) int32_t I_RpcMapWin32Status(int32_t Status) noexcept {
    return Status;
}

// Clean Synchronous Local RPC Client Call over Kernel ALPC (\RPC Control\<endpoint>)
__declspec(dllexport) int32_t RpcCallEndpointMica(
    void* Binding,
    const micant::abi::MicaDdkGuid* IfUuid,
    uint32_t ProcNum,
    const uint8_t* InData,
    uint32_t InLen,
    uint8_t* OutData,
    uint32_t* OutLen,
    uint32_t* OutServerPid,
    uint32_t* OutServerCpu,
    uint32_t* OutClientPidEcho
) noexcept {
    auto* obj = static_cast<RpcBindingObj*>(Binding);
    if (!obj || obj->magic != RPC_BINDING_MAGIC) return RPC_S_INVALID_BINDING;
    if (!rpcStrEqIA(obj->protseq, "ncalrpc") || obj->endpoint[0] == '\0') return RPC_S_PROTSEQ_NOT_SUPPORTED;

    char portName[64]{};
    static constexpr char kPref[] = "\\RPC Control\\";
    size_t p = 0u;
    for (size_t k = 0u; kPref[k] && p + 1u < sizeof(portName); ++k) portName[p++] = kPref[k];
    for (size_t k = 0u; obj->endpoint[k] && p + 1u < sizeof(portName); ++k) portName[p++] = obj->endpoint[k];
    portName[p] = '\0';

    micant::abi::MicaAlpcConnectPortReq creq{};
    rpcCopyA(creq.portName, sizeof(creq.portName), portName);
    uint64_t stConn = NtAlpcConnectPort(&creq);
    if (stConn != 0ULL || creq.outClientPortHandle == 0ULL) return RPC_S_SERVER_UNAVAILABLE;

    micant::abi::MicaRpcWireMessage wireReq{};
    wireReq.magic   = micant::abi::MICA_RPC_WIRE_MAGIC;
    wireReq.procNum = ProcNum;
    if (IfUuid) wireReq.interfaceUuid = *IfUuid;
    uint32_t cIn = (InData && InLen > 0u)
        ? ((InLen <= micant::abi::MICA_RPC_WIRE_MAX_DATA) ? InLen : micant::abi::MICA_RPC_WIRE_MAX_DATA)
        : 0u;
    wireReq.dataLen = cIn;
    if (cIn > 0u) memcpy(wireReq.data, InData, cIn);

    micant::abi::MicaAlpcMessagePacket txPkt{}, rxPkt{};
    uint16_t txBytes = static_cast<uint16_t>(48u + cIn);
    txPkt.header.dataLength  = txBytes;
    txPkt.header.totalLength = static_cast<uint16_t>(sizeof(micant::abi::MicaAlpcPortMessage) + txBytes);
    txPkt.header.type        = micant::abi::MICA_LPC_REQUEST;
    memcpy(txPkt.data, &wireReq, txBytes);

    micant::abi::MicaAlpcSendWaitRecvReq swr{};
    swr.portHandle   = creq.outClientPortHandle;
    swr.flags        = micant::abi::MICA_ALPC_MSGFLG_SYNC_REQUEST;
    swr.sendPacketVa = reinterpret_cast<uint64_t>(&txPkt);
    swr.recvPacketVa = reinterpret_cast<uint64_t>(&rxPkt);

    uint64_t stCall = NtAlpcSendWaitReceivePort(&swr);
    (void)NtClose(creq.outClientPortHandle);
    if (stCall != 0ULL || rxPkt.header.dataLength < 48u) return RPC_S_SERVER_UNAVAILABLE;

    micant::abi::MicaRpcWireMessage wireRep{};
    uint32_t copyRep = (rxPkt.header.dataLength <= sizeof(wireRep)) ? rxPkt.header.dataLength : sizeof(wireRep);
    memcpy(&wireRep, rxPkt.data, copyRep);
    if (wireRep.magic != micant::abi::MICA_RPC_WIRE_MAGIC) return RPC_S_SERVER_UNAVAILABLE;

    if (OutServerPid)     *OutServerPid     = wireRep.serverPid;
    if (OutServerCpu)     *OutServerCpu     = wireRep.serverCpu;
    if (OutClientPidEcho) *OutClientPidEcho = wireRep.clientPid;
    if (OutLen) {
        uint32_t cap = *OutLen;
        uint32_t n   = (wireRep.dataLen < cap) ? wireRep.dataLen : cap;
        if (OutData && n > 0u) memcpy(OutData, wireRep.data, n);
        *OutLen = wireRep.dataLen;
    }
    return static_cast<int32_t>(wireRep.rpcStatus);
}

} // extern "C"
