/**
 * @file wevtapi.cpp
 * @brief Sovereign Windows Eventing API DLL (wevtapi.dll) for MicaNT System32 (Milestone 72).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through ntdll.dll & kernel32.dll IAT!
 *
 * Implements authentic Vista/10/11 Modern Event Log APIs backed by Ring-0 BareMetalEventLogEngine:
 *   - EvtOpenChannelEnum, EvtNextChannelPath
 *   - EvtOpenLog, EvtGetLogInfo (exact 16-byte EVT_VARIANT!)
 *   - EvtQuery (forward/reverse + XPath EventID & Level filtering), EvtNext
 *   - EvtRender (canonical Windows Event XML UTF-16LE + ERROR_INSUFFICIENT_BUFFER probe)
 *   - EvtClearLog, EvtClose
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rpc_evtlog.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll (0 direct syscalls!) ---
__declspec(dllimport) uint64_t NtEventLogOpMica(micant::abi::MicaEventLogOpReq* req, uint32_t reqLen) noexcept;

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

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

static constexpr uint32_t WEVT_ERR_INVALID_HANDLE      = 6u;
static constexpr uint32_t WEVT_ERR_NOT_ENOUGH_MEMORY   = 8u;
static constexpr uint32_t WEVT_ERR_INVALID_PARAM       = 87u;
static constexpr uint32_t WEVT_ERR_INSUFFICIENT_BUFFER = 122u;
static constexpr uint32_t WEVT_ERR_NO_MORE_ITEMS       = 259u;

static constexpr uint32_t WEVT_OBJ_MAGIC               = 0x54564557u; // 'WEVT'
static constexpr uint32_t WEVT_KIND_CHAN_ENUM          = 1u;
static constexpr uint32_t WEVT_KIND_LOG                = 2u;
static constexpr uint32_t WEVT_KIND_QUERY              = 3u;
static constexpr uint32_t WEVT_KIND_EVENT              = 4u;

static constexpr uint32_t EVT_QUERY_REVERSE_DIRECTION  = 0x200u;
static constexpr uint32_t EVT_RENDER_EVENT_XML         = 1u;

// Binary-exact Win64 EVT_VARIANT (16 bytes)
struct Win64EvtVariant {
    union {
        int32_t  booleanVal;
        uint32_t uint32Val;
        uint64_t uint64Val;
        uint64_t fileTimeVal;
        const wchar_t* stringVal;
    };
    uint32_t count;
    uint32_t type;
};
static_assert(sizeof(Win64EvtVariant) == 16);

struct WevtHandleObj {
    uint32_t magic;
    uint32_t kind;
    // Channel enum
    uint32_t chanCount;
    uint32_t chanCursor;
    char     chans[4][48];
    // Open log
    uint64_t kernelLogHandle;
    char     channelName[48];
    // Query result set (up to 64 matching records)
    uint32_t recCount;
    uint32_t recCursor;
    micant::abi::MicaEventLogRecord* records;
    // Single event snapshot
    micant::abi::MicaEventLogRecord singleRec;
};

static void wevtCopyWToA(char* dst, size_t cap, const wchar_t* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = static_cast<char>(src[i] & 0x7Fu); ++i; }
    }
    dst[i] = '\0';
}

static size_t wevtStrLenA(const char* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static uint32_t wevtEventTypeToLevel(uint16_t evtType) noexcept {
    switch (evtType) {
        case micant::abi::MICA_EVENTLOG_ERROR_TYPE:       return 2u; // Error
        case micant::abi::MICA_EVENTLOG_WARNING_TYPE:     return 3u; // Warning
        case micant::abi::MICA_EVENTLOG_INFORMATION_TYPE: return 4u; // Information
        default:                                          return 0u; // LogAlways / Audit
    }
}

// Parse optional XPath numeric predicate like "EventID=7201" or "Level=2"
static bool wevtParseXPathFilter(const wchar_t* query, const char* key, uint32_t& outVal) noexcept {
    if (!query || !query[0]) return false;
    char qa[192]{};
    wevtCopyWToA(qa, sizeof(qa), query);
    size_t kLen = wevtStrLenA(key);
    for (size_t i = 0u; qa[i]; ++i) {
        bool m = true;
        for (size_t j = 0u; j < kLen; ++j) {
            if (qa[i + j] != key[j]) { m = false; break; }
        }
        if (!m) continue;
        size_t p = i + kLen;
        while (qa[p] == ' ' || qa[p] == '=') ++p;
        if (qa[p] < '0' || qa[p] > '9') continue;
        uint32_t val = 0u;
        while (qa[p] >= '0' && qa[p] <= '9') {
            val = val * 10u + static_cast<uint32_t>(qa[p] - '0');
            ++p;
        }
        outVal = val;
        return true;
    }
    return false;
}

static size_t wevtFormatXml(const micant::abi::MicaEventLogRecord& rec, wchar_t* dst, size_t capChars) noexcept {
    size_t pos = 0u;
    auto putCh = [&](char c) noexcept {
        if (dst && pos + 1u < capChars) dst[pos] = static_cast<wchar_t>(static_cast<uint8_t>(c));
        ++pos;
    };
    auto putStr = [&](const char* s) noexcept {
        if (!s) return;
        while (*s) putCh(*s++);
    };
    auto putDec = [&](uint64_t v) noexcept {
        char tmp[24]{};
        size_t n = 0u;
        do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
        while (n > 0u) putCh(tmp[--n]);
    };

    putStr("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='");
    putStr(rec.sourceName);
    putStr("'/><EventID>");
    putDec(rec.eventId);
    putStr("</EventID><Level>");
    putDec(wevtEventTypeToLevel(rec.eventType));
    putStr("</Level><EventRecordID>");
    putDec(rec.recordNumber);
    putStr("</EventRecordID><Channel>");
    putStr(rec.channelName);
    putStr("</Channel><Computer>");
    putStr(rec.computerName);
    putStr("</Computer></System><EventData><Data>");
    putStr(rec.message);
    putStr("</Data></EventData></Event>");
    if (dst && capChars > 0u) {
        size_t term = (pos < capChars) ? pos : (capChars - 1u);
        dst[term] = 0;
    }
    return pos + 1u; // includes NUL terminator
}

} // namespace

__declspec(dllexport) void* EvtOpenChannelEnum(void* /*Session*/, uint32_t /*Flags*/) noexcept {
    auto* obj = static_cast<WevtHandleObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(WevtHandleObj)));
    if (!obj) { SetLastError(WEVT_ERR_NOT_ENOUGH_MEMORY); return nullptr; }

    micant::abi::MicaEventLogOpReq req{};
    req.op           = micant::abi::MICA_EVTLOG_OP_ENUM_CHANNELS;
    req.userBufVa    = reinterpret_cast<uint64_t>(obj->chans);
    req.userBufBytes = sizeof(obj->chans);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (st != 0ULL) {
        HeapFree(GetProcessHeap(), 0u, obj);
        SetLastError(req.outWin32Error ? req.outWin32Error : WEVT_ERR_INVALID_PARAM);
        return nullptr;
    }
    obj->magic      = WEVT_OBJ_MAGIC;
    obj->kind       = WEVT_KIND_CHAN_ENUM;
    obj->chanCount  = (req.outCount <= 4u) ? req.outCount : 4u;
    obj->chanCursor = 0u;
    SetLastError(0u);
    return obj;
}

__declspec(dllexport) int32_t EvtNextChannelPath(
    void* ChannelEnum,
    uint32_t ChannelPathBufferSize,
    wchar_t* ChannelPathBuffer,
    uint32_t* ChannelPathBufferUsed
) noexcept {
    auto* obj = static_cast<WevtHandleObj*>(ChannelEnum);
    if (!obj || obj->magic != WEVT_OBJ_MAGIC || obj->kind != WEVT_KIND_CHAN_ENUM) {
        SetLastError(WEVT_ERR_INVALID_HANDLE);
        return 0;
    }
    if (obj->chanCursor >= obj->chanCount) {
        SetLastError(WEVT_ERR_NO_MORE_ITEMS);
        return 0;
    }
    const char* nm = obj->chans[obj->chanCursor];
    uint32_t need = static_cast<uint32_t>(wevtStrLenA(nm) + 1u);
    if (ChannelPathBufferUsed) *ChannelPathBufferUsed = need;
    if (!ChannelPathBuffer || ChannelPathBufferSize < need) {
        SetLastError(WEVT_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (uint32_t i = 0u; i < need; ++i) ChannelPathBuffer[i] = static_cast<wchar_t>(static_cast<uint8_t>(nm[i]));
    ++obj->chanCursor;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* EvtOpenLog(void* /*Session*/, const wchar_t* Path, uint32_t /*Flags*/) noexcept {
    if (!Path || !Path[0]) { SetLastError(WEVT_ERR_INVALID_PARAM); return nullptr; }
    auto* obj = static_cast<WevtHandleObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(WevtHandleObj)));
    if (!obj) { SetLastError(WEVT_ERR_NOT_ENOUGH_MEMORY); return nullptr; }

    micant::abi::MicaEventLogOpReq req{};
    req.op = micant::abi::MICA_EVTLOG_OP_OPEN_LOG;
    wevtCopyWToA(req.channelName, sizeof(req.channelName), Path);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (st != 0ULL || req.outHandle == 0ULL) {
        HeapFree(GetProcessHeap(), 0u, obj);
        SetLastError(req.outWin32Error ? req.outWin32Error : WEVT_ERR_INVALID_PARAM);
        return nullptr;
    }
    obj->magic           = WEVT_OBJ_MAGIC;
    obj->kind            = WEVT_KIND_LOG;
    obj->kernelLogHandle = req.outHandle;
    wevtCopyWToA(obj->channelName, sizeof(obj->channelName), Path);
    SetLastError(0u);
    return obj;
}

__declspec(dllexport) int32_t EvtGetLogInfo(
    void* Log,
    uint32_t PropertyId,
    uint32_t PropertyValueBufferSize,
    void* PropertyValueBuffer,
    uint32_t* PropertyValueBufferUsed
) noexcept {
    auto* obj = static_cast<WevtHandleObj*>(Log);
    if (!obj || obj->magic != WEVT_OBJ_MAGIC || obj->kind != WEVT_KIND_LOG) {
        SetLastError(WEVT_ERR_INVALID_HANDLE);
        return 0;
    }
    if (PropertyValueBufferUsed) *PropertyValueBufferUsed = sizeof(Win64EvtVariant);
    if (!PropertyValueBuffer || PropertyValueBufferSize < sizeof(Win64EvtVariant)) {
        SetLastError(WEVT_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    micant::abi::MicaEventLogOpReq req{};
    req.op     = micant::abi::MICA_EVTLOG_OP_QUERY_INFO;
    req.handle = obj->kernelLogHandle;
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (st != 0ULL) {
        SetLastError(req.outWin32Error ? req.outWin32Error : WEVT_ERR_INVALID_HANDLE);
        return 0;
    }
    auto* v = static_cast<Win64EvtVariant*>(PropertyValueBuffer);
    memset(v, 0, sizeof(*v));
    switch (PropertyId) {
        case 3u: // EvtLogFileSize
            v->uint64Val = static_cast<uint64_t>(req.outCount) * sizeof(micant::abi::MicaEventLogRecord) + 4096ULL;
            v->type      = 10u; // EvtVarTypeUInt64
            break;
        case 5u: // EvtLogNumberOfLogRecords
            v->uint64Val = static_cast<uint64_t>(req.outCount);
            v->type      = 10u; // EvtVarTypeUInt64
            break;
        case 6u: // EvtLogOldestRecordNumber
            v->uint64Val = static_cast<uint64_t>(req.outOldest);
            v->type      = 10u; // EvtVarTypeUInt64
            break;
        case 7u: // EvtLogFull
            v->booleanVal = (req.outFlags != 0u) ? 1 : 0;
            v->type       = 13u; // EvtVarTypeBoolean
            break;
        default: // Timestamps / Attributes
            v->uint64Val = 0ULL;
            v->type      = 10u;
            break;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* EvtQuery(
    void* /*Session*/,
    const wchar_t* Path,
    const wchar_t* Query,
    uint32_t Flags
) noexcept {
    if (!Path || !Path[0]) { SetLastError(WEVT_ERR_INVALID_PARAM); return nullptr; }

    micant::abi::MicaEventLogOpReq openReq{};
    openReq.op = micant::abi::MICA_EVTLOG_OP_OPEN_LOG;
    wevtCopyWToA(openReq.channelName, sizeof(openReq.channelName), Path);
    if (NtEventLogOpMica(&openReq, sizeof(openReq)) != 0ULL || openReq.outHandle == 0ULL) {
        SetLastError(openReq.outWin32Error ? openReq.outWin32Error : WEVT_ERR_INVALID_PARAM);
        return nullptr;
    }

    auto* obj = static_cast<WevtHandleObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(WevtHandleObj)));
    auto* arr = static_cast<micant::abi::MicaEventLogRecord*>(
        HeapAlloc(GetProcessHeap(), 8u, 64u * sizeof(micant::abi::MicaEventLogRecord)));
    if (!obj || !arr) {
        if (obj) HeapFree(GetProcessHeap(), 0u, obj);
        if (arr) HeapFree(GetProcessHeap(), 0u, arr);
        micant::abi::MicaEventLogOpReq cl{};
        cl.op = micant::abi::MICA_EVTLOG_OP_CLOSE_HANDLE; cl.handle = openReq.outHandle;
        (void)NtEventLogOpMica(&cl, sizeof(cl));
        SetLastError(WEVT_ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    uint32_t filterEventId = 0u, filterLevel = 0u;
    bool hasEventIdFilter = wevtParseXPathFilter(Query, "EventID", filterEventId);
    bool hasLevelFilter   = wevtParseXPathFilter(Query, "Level", filterLevel);

    uint32_t readFlags = micant::abi::MICA_EVENTLOG_SEQUENTIAL_READ |
                         ((Flags & EVT_QUERY_REVERSE_DIRECTION)
                             ? micant::abi::MICA_EVENTLOG_BACKWARDS_READ
                             : micant::abi::MICA_EVENTLOG_FORWARDS_READ);

    uint32_t totalMatched = 0u;
    for (uint32_t round = 0u; round < 10u && totalMatched < 64u; ++round) {
        micant::abi::MicaEventLogRecord batch[8]{};
        micant::abi::MicaEventLogOpReq rreq{};
        rreq.op           = micant::abi::MICA_EVTLOG_OP_READ_EVENT;
        rreq.handle       = openReq.outHandle;
        rreq.param0       = readFlags;
        rreq.param2       = 8u;
        rreq.userBufVa    = reinterpret_cast<uint64_t>(batch);
        rreq.userBufBytes = sizeof(batch);
        if (NtEventLogOpMica(&rreq, sizeof(rreq)) != 0ULL || rreq.outCount == 0u) break;
        for (uint32_t i = 0u; i < rreq.outCount && totalMatched < 64u; ++i) {
            if (hasEventIdFilter && batch[i].eventId != filterEventId) continue;
            if (hasLevelFilter && wevtEventTypeToLevel(batch[i].eventType) != filterLevel) continue;
            arr[totalMatched++] = batch[i];
        }
    }

    // Close temporary kernel handle immediately (0 kernel handle leaks!)
    micant::abi::MicaEventLogOpReq cl{};
    cl.op = micant::abi::MICA_EVTLOG_OP_CLOSE_HANDLE;
    cl.handle = openReq.outHandle;
    (void)NtEventLogOpMica(&cl, sizeof(cl));

    obj->magic     = WEVT_OBJ_MAGIC;
    obj->kind      = WEVT_KIND_QUERY;
    obj->recCount  = totalMatched;
    obj->recCursor = 0u;
    obj->records   = arr;
    SetLastError(0u);
    return obj;
}

__declspec(dllexport) int32_t EvtNext(
    void* ResultSet,
    uint32_t EventArraySize,
    void** EventArray,
    uint32_t /*Timeout*/,
    uint32_t /*Flags*/,
    uint32_t* Returned
) noexcept {
    auto* obj = static_cast<WevtHandleObj*>(ResultSet);
    if (!obj || obj->magic != WEVT_OBJ_MAGIC || obj->kind != WEVT_KIND_QUERY) {
        SetLastError(WEVT_ERR_INVALID_HANDLE);
        return 0;
    }
    if (!EventArray || EventArraySize == 0u || !Returned) {
        SetLastError(WEVT_ERR_INVALID_PARAM);
        return 0;
    }
    *Returned = 0u;
    if (obj->recCursor >= obj->recCount) {
        SetLastError(WEVT_ERR_NO_MORE_ITEMS);
        return 0;
    }
    uint32_t n = 0u;
    while (n < EventArraySize && obj->recCursor < obj->recCount) {
        auto* ev = static_cast<WevtHandleObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(WevtHandleObj)));
        if (!ev) break;
        ev->magic     = WEVT_OBJ_MAGIC;
        ev->kind      = WEVT_KIND_EVENT;
        ev->singleRec = obj->records[obj->recCursor++];
        EventArray[n++] = ev;
    }
    *Returned = n;
    if (n == 0u) {
        SetLastError(WEVT_ERR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t EvtRender(
    void* /*Context*/,
    void* Fragment,
    uint32_t Flags,
    uint32_t BufferSize,
    void* Buffer,
    uint32_t* BufferUsed,
    uint32_t* PropertyCount
) noexcept {
    auto* obj = static_cast<WevtHandleObj*>(Fragment);
    if (!obj || obj->magic != WEVT_OBJ_MAGIC || obj->kind != WEVT_KIND_EVENT) {
        SetLastError(WEVT_ERR_INVALID_HANDLE);
        return 0;
    }
    if (Flags != EVT_RENDER_EVENT_XML) {
        SetLastError(WEVT_ERR_INVALID_PARAM);
        return 0;
    }
    size_t needChars = wevtFormatXml(obj->singleRec, nullptr, 0u);
    uint32_t needBytes = static_cast<uint32_t>(needChars * sizeof(wchar_t));
    if (BufferUsed) *BufferUsed = needBytes;
    if (PropertyCount) *PropertyCount = 1u;
    if (!Buffer || BufferSize < needBytes) {
        SetLastError(WEVT_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    (void)wevtFormatXml(obj->singleRec, static_cast<wchar_t*>(Buffer), BufferSize / sizeof(wchar_t));
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t EvtClearLog(
    void* /*Session*/,
    const wchar_t* ChannelPath,
    const wchar_t* /*TargetFilePath*/,
    uint32_t /*Flags*/
) noexcept {
    if (!ChannelPath || !ChannelPath[0]) { SetLastError(WEVT_ERR_INVALID_PARAM); return 0; }
    micant::abi::MicaEventLogOpReq req{};
    req.op = micant::abi::MICA_EVTLOG_OP_CLEAR_LOG;
    wevtCopyWToA(req.channelName, sizeof(req.channelName), ChannelPath);
    uint64_t st = NtEventLogOpMica(&req, sizeof(req));
    if (st != 0ULL) {
        SetLastError(req.outWin32Error ? req.outWin32Error : WEVT_ERR_INVALID_PARAM);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t EvtClose(void* Object) noexcept {
    if (!Object) { SetLastError(WEVT_ERR_INVALID_HANDLE); return 0; }
    auto* obj = static_cast<WevtHandleObj*>(Object);
    if (obj->magic != WEVT_OBJ_MAGIC) { SetLastError(WEVT_ERR_INVALID_HANDLE); return 0; }
    if (obj->kind == WEVT_KIND_LOG && obj->kernelLogHandle != 0ULL) {
        micant::abi::MicaEventLogOpReq cl{};
        cl.op     = micant::abi::MICA_EVTLOG_OP_CLOSE_HANDLE;
        cl.handle = obj->kernelLogHandle;
        (void)NtEventLogOpMica(&cl, sizeof(cl));
    }
    if (obj->records) {
        HeapFree(GetProcessHeap(), 0u, obj->records);
        obj->records = nullptr;
    }
    obj->magic = 0u;
    HeapFree(GetProcessHeap(), 0u, obj);
    SetLastError(0u);
    return 1;
}

} // extern "C"
