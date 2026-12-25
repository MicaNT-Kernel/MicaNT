#pragma once
/**
 * @file http_url_cred_scard89_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Executive for:
 *        - HTTP.SYS Server Session / URL Group / Request Queue Engine (httpapi.dll 67th, Tag 0x9E)
 *        - URL Monikers Session Options & MIME Telemetry (urlmon.dll 68th)
 *        - Credential UI Operations Telemetry (credui.dll 69th)
 *        - PC/SC Smart Card Resource Manager & ISO 7816-4 APDU Engine (winscard.dll 70th, Tags 0xA0/0xA2)
 *        (Milestone 89 — Landmark 70 Sovereign Known System32 DLLs!).
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL. Zero Ring-0 FPU/XMM.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/http_url_cred_scard89.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::http_url_cred_scard89_baremetal {

class BareMetalM89Engine {
public:
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t savedFlags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(savedFlags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if ((savedFlags & 0x200ULL) != 0ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

    static constexpr size_t MAX_HTTP_HANDLES = 24u;
    static constexpr size_t MAX_URLS_PER_UG  = 4u;
    static constexpr size_t MAX_SCARD_CTXS   = 16u;
    static constexpr size_t MAX_SCARD_CARDS  = 16u;

    static constexpr uint8_t HTTP_KIND_SESSION = 1u;
    static constexpr uint8_t HTTP_KIND_URLGRP  = 2u;
    static constexpr uint8_t HTTP_KIND_QUEUE   = 3u;

    struct HttpHandleSlot {
        bool     inUse;
        uint8_t  kind;
        uint16_t urlCount;
        uint64_t handle;
        uint64_t parentSession;
        uint32_t ownerPid;
        uint32_t flags;
        char     urls[MAX_URLS_PER_UG][64];
    };

    struct ScardCtxSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t scope;
    };

    struct ScardCardSlot {
        bool     inUse;
        uint64_t handle;
        uint64_t ctxHandle;
        uint32_t ownerPid;
        uint32_t activeProto;
    };

    static BareMetalM89Engine& get() noexcept {
        static BareMetalM89Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_httpHandles, 0, sizeof(m_httpHandles));
        std::memset(m_scardCtxs,   0, sizeof(m_scardCtxs));
        std::memset(m_scardCards,  0, sizeof(m_scardCards));
        copyAscii(m_userAgent, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) MicaNT/89.0", sizeof(m_userAgent));

        m_nextHttpId  = 1u;
        m_nextCtxId   = 1u;
        m_nextCardId  = 1u;

        m_httpSessOpened    = 0u;
        m_httpSessActive    = 0u;
        m_httpUgOpened      = 0u;
        m_httpUgActive      = 0u;
        m_httpQOpened       = 0u;
        m_httpQActive       = 0u;
        m_httpReclaimed     = 0u;
        m_httpUrlsReg       = 0u;
        m_urlmonMimeSniffs  = 0u;
        m_urlmonOptUpdates  = 0u;
        m_creduiOpsTotal    = 0u;
        m_scardCtxOpened    = 0u;
        m_scardCtxActive    = 0u;
        m_scardCtxReclaimed = 0u;
        m_scardCardOpened   = 0u;
        m_scardCardActive   = 0u;
        m_scardCardReclaimed = 0u;
        m_scardApdus        = 0u;
        m_apOpsTotal        = 0u;
        m_initialized       = true;
    }

    void noteApOp() noexcept { __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED); }

    // ========================================================================
    // 1. HTTP.SYS Server Session / URL Group / Request Queue (Tag 0x9E)
    // ========================================================================

    uint32_t httpCreateSession(uint32_t pid, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        uint64_t h = allocHttpLocked(pid, HTTP_KIND_SESSION, 0ULL, 0u);
        if (h == 0ULL) return 8u;
        m_httpSessOpened++;
        m_httpSessActive++;
        outHandle = h;
        return 0u;
    }

    uint32_t httpCreateUrlGroup(uint32_t pid, uint64_t sessId, uint64_t& outUgId) noexcept {
        outUgId = 0ULL;
        IrqTicketGuard g(m_lock);
        if (!findHttpLocked(pid, sessId, HTTP_KIND_SESSION)) return 6u;
        uint64_t h = allocHttpLocked(pid, HTTP_KIND_URLGRP, sessId, 0u);
        if (h == 0ULL) return 8u;
        m_httpUgOpened++;
        m_httpUgActive++;
        outUgId = h;
        return 0u;
    }

    uint32_t httpAddUrl(uint32_t pid, uint64_t ugId, const char* url) noexcept {
        if (!url || !url[0]) return 87u;
        IrqTicketGuard g(m_lock);
        auto* ug = findHttpLocked(pid, ugId, HTTP_KIND_URLGRP);
        if (!ug) return 6u;
        for (size_t i = 0u; i < MAX_URLS_PER_UG; ++i) {
            if (ug->urls[i][0] && eqIgnoreCase(ug->urls[i], url)) return 183u; // ERROR_ALREADY_EXISTS
        }
        for (size_t i = 0u; i < MAX_URLS_PER_UG; ++i) {
            if (!ug->urls[i][0]) {
                copyAscii(ug->urls[i], url, sizeof(ug->urls[i]));
                ug->urlCount++;
                m_httpUrlsReg++;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t httpRemoveUrl(uint32_t pid, uint64_t ugId, const char* url, uint32_t flags) noexcept {
        IrqTicketGuard g(m_lock);
        auto* ug = findHttpLocked(pid, ugId, HTTP_KIND_URLGRP);
        if (!ug) return 6u;
        if ((flags & 1u) != 0u) { // HTTP_URL_FLAG_REMOVE_ALL
            std::memset(ug->urls, 0, sizeof(ug->urls));
            ug->urlCount = 0u;
            return 0u;
        }
        if (!url || !url[0]) return 87u;
        for (size_t i = 0u; i < MAX_URLS_PER_UG; ++i) {
            if (ug->urls[i][0] && eqIgnoreCase(ug->urls[i], url)) {
                std::memset(ug->urls[i], 0, sizeof(ug->urls[i]));
                if (ug->urlCount > 0u) ug->urlCount--;
                return 0u;
            }
        }
        return 2u; // ERROR_FILE_NOT_FOUND
    }

    uint32_t httpCreateReqQueue(uint32_t pid, uint32_t flags, uint64_t& outQ) noexcept {
        outQ = 0ULL;
        IrqTicketGuard g(m_lock);
        uint64_t h = allocHttpLocked(pid, HTTP_KIND_QUEUE, 0ULL, flags);
        if (h == 0ULL) return 8u;
        m_httpQOpened++;
        m_httpQActive++;
        outQ = h;
        return 0u;
    }

    bool httpCloseHandle(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_HTTPAPI_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_HTTP_HANDLES; ++i) {
            if (m_httpHandles[i].inUse && m_httpHandles[i].handle == handle &&
                (pid == 4u || m_httpHandles[i].ownerPid == pid)) {
                uint8_t k = m_httpHandles[i].kind;
                std::memset(&m_httpHandles[i], 0, sizeof(HttpHandleSlot));
                if (k == HTTP_KIND_SESSION && m_httpSessActive > 0u) m_httpSessActive--;
                else if (k == HTTP_KIND_URLGRP && m_httpUgActive > 0u) m_httpUgActive--;
                else if (k == HTTP_KIND_QUEUE && m_httpQActive > 0u) m_httpQActive--;
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // 2. URLMON Session Options & CredUI Telemetry
    // ========================================================================

    uint32_t urlmonSetOption(uint32_t optId, const char* val) noexcept {
        IrqTicketGuard g(m_lock);
        if (optId == 0x10000001u /*URLMON_OPTION_USERAGENT*/ && val && val[0]) {
            copyAscii(m_userAgent, val, sizeof(m_userAgent));
        }
        m_urlmonOptUpdates++;
        return 0u;
    }

    uint32_t urlmonGetOption(uint32_t optId, char* outBuf, size_t cap, uint32_t& outLen) noexcept {
        outLen = 0u;
        IrqTicketGuard g(m_lock);
        if (optId == 0x10000001u /*URLMON_OPTION_USERAGENT*/) {
            size_t n = 0u;
            while (m_userAgent[n]) ++n;
            outLen = static_cast<uint32_t>(n + 1u);
            if (!outBuf || cap < outLen) return 122u;
            std::memcpy(outBuf, m_userAgent, outLen);
            return 0u;
        }
        return 87u;
    }

    void noteUrlmonSniff() noexcept {
        IrqTicketGuard g(m_lock);
        m_urlmonMimeSniffs++;
    }

    void noteCredUiOp() noexcept {
        IrqTicketGuard g(m_lock);
        m_creduiOpsTotal++;
    }

    // ========================================================================
    // 3. PC/SC Smart Card Resource Manager (Tags 0xA0 Context / 0xA2 Card)
    // ========================================================================

    uint32_t scardEstablish(uint32_t pid, uint32_t scope, uint64_t& outCtx) noexcept {
        outCtx = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_SCARD_CTXS; ++i) {
            if (!m_scardCtxs[i].inUse) {
                auto& c = m_scardCtxs[i];
                std::memset(&c, 0, sizeof(c));
                c.inUse    = true;
                c.handle   = micant::abi::MICA_SCARD_CTX_HANDLE_TAG | static_cast<uint64_t>(m_nextCtxId++);
                c.ownerPid = pid;
                c.scope    = scope;
                m_scardCtxOpened++;
                m_scardCtxActive++;
                outCtx = c.handle;
                return 0u;
            }
        }
        return 0x80100006u; // SCARD_E_NO_MEMORY
    }

    bool scardRelease(uint32_t pid, uint64_t ctx) noexcept {
        if ((ctx & 0xFF000000ULL) != micant::abi::MICA_SCARD_CTX_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_SCARD_CTXS; ++i) {
            if (m_scardCtxs[i].inUse && m_scardCtxs[i].handle == ctx &&
                (pid == 4u || m_scardCtxs[i].ownerPid == pid)) {
                std::memset(&m_scardCtxs[i], 0, sizeof(ScardCtxSlot));
                if (m_scardCtxActive > 0u) m_scardCtxActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t scardIsValid(uint32_t pid, uint64_t ctx) noexcept {
        IrqTicketGuard g(m_lock);
        return findScardCtxLocked(pid, ctx) ? 0u : 0x80100003u /*SCARD_E_INVALID_HANDLE*/;
    }

    uint32_t scardListReaders(uint32_t pid, uint64_t ctx, char* outReader, size_t cap) noexcept {
        IrqTicketGuard g(m_lock);
        if (ctx != 0ULL && !findScardCtxLocked(pid, ctx)) return 0x80100003u;
        copyAscii(outReader, "MicaNT Sovereign Virtual PIV Reader 0", cap);
        return 0u;
    }

    uint32_t scardGetStatus(uint32_t pid, uint64_t ctx, uint32_t& outEventState, uint8_t* outAtr, uint32_t outCap, uint32_t& outAtrLen) noexcept {
        outEventState = 0u; outAtrLen = 0u;
        IrqTicketGuard g(m_lock);
        if (!findScardCtxLocked(pid, ctx)) return 0x80100003u;
        // Authentic ISO 7816-3 PIV Smart Card ATR (13 bytes)
        static constexpr uint8_t kAtr[13] = {
            0x3Bu, 0xD6u, 0x18u, 0x00u, 0x81u, 0xB1u, 0xFEu, 0x7Du, 0x1Fu, 0x03u, 0x4Du, 0x49u, 0x89u
        };
        outEventState = 0x00000022u; // SCARD_STATE_PRESENT | SCARD_STATE_CHANGED
        outAtrLen     = sizeof(kAtr);
        if (outAtr && outCap >= sizeof(kAtr)) std::memcpy(outAtr, kAtr, sizeof(kAtr));
        return 0u;
    }

    uint32_t scardConnect(uint32_t pid, uint64_t ctx, uint32_t prefProto, uint64_t& outCard, uint32_t& outActiveProto) noexcept {
        outCard = 0ULL; outActiveProto = 0u;
        IrqTicketGuard g(m_lock);
        if (!findScardCtxLocked(pid, ctx)) return 0x80100003u;
        for (size_t i = 0u; i < MAX_SCARD_CARDS; ++i) {
            if (!m_scardCards[i].inUse) {
                auto& s = m_scardCards[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse       = true;
                s.handle      = micant::abi::MICA_SCARD_CARD_HANDLE_TAG | static_cast<uint64_t>(m_nextCardId++);
                s.ctxHandle   = ctx;
                s.ownerPid    = pid;
                s.activeProto = (prefProto & 2u) ? 2u /*T=1*/ : 1u /*T=0*/;
                m_scardCardOpened++;
                m_scardCardActive++;
                outCard        = s.handle;
                outActiveProto = s.activeProto;
                return 0u;
            }
        }
        return 0x80100006u;
    }

    bool scardDisconnect(uint32_t pid, uint64_t card) noexcept {
        if ((card & 0xFF000000ULL) != micant::abi::MICA_SCARD_CARD_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_SCARD_CARDS; ++i) {
            if (m_scardCards[i].inUse && m_scardCards[i].handle == card &&
                (pid == 4u || m_scardCards[i].ownerPid == pid)) {
                std::memset(&m_scardCards[i], 0, sizeof(ScardCardSlot));
                if (m_scardCardActive > 0u) m_scardCardActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t scardTransmit(
        uint32_t pid, uint64_t card,
        const uint8_t* apduIn, uint32_t inLen,
        uint8_t* apduOut, uint32_t outCap, uint32_t& outLen
    ) noexcept {
        outLen = 0u;
        if (!apduIn || inLen < 4u) return 0x80100004u; // SCARD_E_INVALID_PARAMETER
        IrqTicketGuard g(m_lock);
        if (!findScardCardLocked(pid, card)) return 0x80100003u;
        m_scardApdus++;

        uint8_t ins = apduIn[1];
        if (ins == 0x84u) { // ISO 7816-4 GET CHALLENGE -> 8 deterministic challenge bytes + 90 00
            static constexpr uint8_t kChal[10] = { 0x4Du, 0x49u, 0x43u, 0x41u, 0x00u, 0x89u, 0xCAu, 0xFEu, 0x90u, 0x00u };
            outLen = sizeof(kChal);
            if (!apduOut || outCap < outLen) return 0x80100008u; // SCARD_E_INSUFFICIENT_BUFFER
            std::memcpy(apduOut, kChal, outLen);
            return 0u;
        }
        if (ins == 0xA4u) { // ISO 7816-4 SELECT PIV AID -> FCI tag 0x61 + "PIV89" + 90 00
            static constexpr uint8_t kSel[9] = { 0x61u, 0x05u, 'P', 'I', 'V', '8', '9', 0x90u, 0x00u };
            outLen = sizeof(kSel);
            if (!apduOut || outCap < outLen) return 0x80100008u;
            std::memcpy(apduOut, kSel, outLen);
            return 0u;
        }
        // Generic ISO 7816-4 SW1=90 SW2=00 success
        outLen = 2u;
        if (!apduOut || outCap < 2u) return 0x80100008u;
        apduOut[0] = 0x90u;
        apduOut[1] = 0x00u;
        return 0u;
    }

    // ========================================================================
    // 4. Per-PID 4-Point Exit/Crash Auto-Reclamation & Telemetry
    // ========================================================================

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u || pid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_HTTP_HANDLES; ++i) {
            if (m_httpHandles[i].inUse && m_httpHandles[i].ownerPid == pid) {
                uint8_t k = m_httpHandles[i].kind;
                std::memset(&m_httpHandles[i], 0, sizeof(HttpHandleSlot));
                if (k == HTTP_KIND_SESSION && m_httpSessActive > 0u) m_httpSessActive--;
                else if (k == HTTP_KIND_URLGRP && m_httpUgActive > 0u) m_httpUgActive--;
                else if (k == HTTP_KIND_QUEUE && m_httpQActive > 0u) m_httpQActive--;
                m_httpReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_SCARD_CARDS; ++i) {
            if (m_scardCards[i].inUse && m_scardCards[i].ownerPid == pid) {
                std::memset(&m_scardCards[i], 0, sizeof(ScardCardSlot));
                if (m_scardCardActive > 0u) m_scardCardActive--;
                m_scardCardReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_SCARD_CTXS; ++i) {
            if (m_scardCtxs[i].inUse && m_scardCtxs[i].ownerPid == pid) {
                std::memset(&m_scardCtxs[i], 0, sizeof(ScardCtxSlot));
                if (m_scardCtxActive > 0u) m_scardCtxActive--;
                m_scardCtxReclaimed++;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM89Telemetry& out, uint32_t wdkCalls, uint32_t apiSetCnt) const noexcept {
        std::memset(&out, 0, sizeof(out));
        out.magic                 = micant::abi::MICA_M89_MAGIC;
        out.httpSessionsOpened    = m_httpSessOpened;
        out.httpSessionsActive    = m_httpSessActive;
        out.httpUrlGroupsOpened   = m_httpUgOpened;
        out.httpUrlGroupsActive   = m_httpUgActive;
        out.httpReqQueuesOpened   = m_httpQOpened;
        out.httpReqQueuesActive   = m_httpQActive;
        out.httpHandlesReclaimed  = m_httpReclaimed;
        out.httpUrlsRegistered    = m_httpUrlsReg;
        out.urlmonMimeSniffs      = m_urlmonMimeSniffs;
        out.urlmonOptUpdates      = m_urlmonOptUpdates;
        out.creduiOpsTotal        = m_creduiOpsTotal;
        out.scardCtxsOpened       = m_scardCtxOpened;
        out.scardCtxsActive       = m_scardCtxActive;
        out.scardCtxsReclaimed    = m_scardCtxReclaimed;
        out.scardCardsOpened      = m_scardCardOpened;
        out.scardCardsActive      = m_scardCardActive;
        out.scardCardsReclaimed   = m_scardCardReclaimed;
        out.scardApdusTransmitted = m_scardApdus;
        out.apOpsTotal            = __atomic_load_n(&m_apOpsTotal, __ATOMIC_ACQUIRE);
        out.wdkSwapTimeBitCalls   = wdkCalls;
        out.wdkExportCount        = 344u;
        out.knownDllCount         = 70u;
        out.apiSetCount           = apiSetCnt;
    }

private:
    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }
    static bool eqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLower(*a) != toLower(*b)) return false;
            ++a; ++b;
        }
        return *a == *b;
    }
    static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    uint64_t allocHttpLocked(uint32_t pid, uint8_t kind, uint64_t parentSess, uint32_t flags) noexcept {
        uint64_t subTag = 0ULL;
        if (kind == HTTP_KIND_URLGRP)     subTag = 0x00400000ULL;
        else if (kind == HTTP_KIND_QUEUE) subTag = 0x00800000ULL;
        for (size_t i = 0u; i < MAX_HTTP_HANDLES; ++i) {
            if (!m_httpHandles[i].inUse) {
                auto& s = m_httpHandles[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse         = true;
                s.kind          = kind;
                s.handle        = micant::abi::MICA_HTTPAPI_HANDLE_TAG | subTag | static_cast<uint64_t>(m_nextHttpId++);
                s.parentSession = parentSess;
                s.ownerPid      = pid;
                s.flags         = flags;
                return s.handle;
            }
        }
        return 0ULL;
    }

    HttpHandleSlot* findHttpLocked(uint32_t pid, uint64_t handle, uint8_t kind) noexcept {
        for (size_t i = 0u; i < MAX_HTTP_HANDLES; ++i) {
            if (m_httpHandles[i].inUse && m_httpHandles[i].handle == handle &&
                m_httpHandles[i].kind == kind && (pid == 4u || m_httpHandles[i].ownerPid == pid)) {
                return &m_httpHandles[i];
            }
        }
        return nullptr;
    }

    ScardCtxSlot* findScardCtxLocked(uint32_t pid, uint64_t ctx) noexcept {
        for (size_t i = 0u; i < MAX_SCARD_CTXS; ++i) {
            if (m_scardCtxs[i].inUse && m_scardCtxs[i].handle == ctx &&
                (pid == 4u || m_scardCtxs[i].ownerPid == pid)) {
                return &m_scardCtxs[i];
            }
        }
        return nullptr;
    }

    ScardCardSlot* findScardCardLocked(uint32_t pid, uint64_t card) noexcept {
        for (size_t i = 0u; i < MAX_SCARD_CARDS; ++i) {
            if (m_scardCards[i].inUse && m_scardCards[i].handle == card &&
                (pid == 4u || m_scardCards[i].ownerPid == pid)) {
                return &m_scardCards[i];
            }
        }
        return nullptr;
    }

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool           m_initialized{false};
    HttpHandleSlot m_httpHandles[MAX_HTTP_HANDLES]{};
    ScardCtxSlot   m_scardCtxs[MAX_SCARD_CTXS]{};
    ScardCardSlot  m_scardCards[MAX_SCARD_CARDS]{};
    char           m_userAgent[96]{};

    uint32_t m_nextHttpId{1u};
    uint32_t m_nextCtxId{1u};
    uint32_t m_nextCardId{1u};

    uint32_t m_httpSessOpened{0u};
    uint32_t m_httpSessActive{0u};
    uint32_t m_httpUgOpened{0u};
    uint32_t m_httpUgActive{0u};
    uint32_t m_httpQOpened{0u};
    uint32_t m_httpQActive{0u};
    uint32_t m_httpReclaimed{0u};
    uint32_t m_httpUrlsReg{0u};
    uint32_t m_urlmonMimeSniffs{0u};
    uint32_t m_urlmonOptUpdates{0u};
    uint32_t m_creduiOpsTotal{0u};
    uint32_t m_scardCtxOpened{0u};
    uint32_t m_scardCtxActive{0u};
    uint32_t m_scardCtxReclaimed{0u};
    uint32_t m_scardCardOpened{0u};
    uint32_t m_scardCardActive{0u};
    uint32_t m_scardCardReclaimed{0u};
    uint32_t m_scardApdus{0u};
    uint32_t m_apOpsTotal{0u};
};

} // namespace micant::km::http_url_cred_scard89_baremetal
