#pragma once
/**
 * @file wininet_avrt_imm_msimg85_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Executive for:
 *        - WinInet HTTP/Session/Cookie Engine (wininet.dll 51st, Handle Tag 0x86)
 *        - MMCSS Multimedia Class Scheduler Engine (avrt.dll 52nd, Handle Tag 0x88)
 *        - Input Method Manager IME Engine (imm32.dll 53rd, Handle Tag 0x8A)
 *        - GDI Accelerated Image Blitting Telemetry (msimg32.dll 54th)
 *        (Milestone 85).
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL. Zero Ring-0 FPU/XMM.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::wininet_avrt_imm_msimg85_baremetal {

class BareMetalM85Engine {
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

    static constexpr size_t MAX_INET_HANDLES = 24u;
    static constexpr size_t MAX_INET_COOKIES = 16u;
    static constexpr size_t MAX_AVRT_TASKS   = 16u;
    static constexpr size_t MAX_IMM_CTXS     = 16u;

    struct InetHandleSlot {
        bool     inUse;
        uint8_t  kind;       // 1=Session, 2=Connect, 3=HttpRequest
        uint16_t port;
        uint64_t handle;
        uint64_t parent;
        uint32_t ownerPid;
        uint32_t statusCode;
        uint32_t bodyLen;
        uint32_t readPos;
        bool     sent;
        char     agentOrHost[64];
        char     verb[16];
        char     path[64];
        char     body[192];
    };

    struct InetCookieSlot {
        bool     inUse;
        uint32_t ownerPid;
        char     url[64];
        char     name[32];
        char     value[64];
    };

    struct AvrtTaskSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t taskIndex;
        int32_t  priority;
        uint32_t responsivenessPct;
        char     taskName[48];
    };

    struct ImmCtxSlot {
        bool     inUse;
        uint64_t handle;
        uint64_t assocHwnd;
        uint32_t ownerPid;
        uint32_t openStatus;
        uint32_t convMode;
        uint32_t sentMode;
        uint32_t compBytes;
        uint8_t  compUtf16[128];
    };

    static BareMetalM85Engine& get() noexcept {
        static BareMetalM85Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_inets, 0, sizeof(m_inets));
        std::memset(m_cookies, 0, sizeof(m_cookies));
        std::memset(m_avrts, 0, sizeof(m_avrts));
        std::memset(m_imms, 0, sizeof(m_imms));
        m_nextInetId = 1u;
        m_nextAvrtId = 1u;
        m_nextImmId  = 1u;
        m_nextTaskIdx = 1u;

        m_inetOpened      = 0u;
        m_inetActive      = 0u;
        m_inetReclaimed   = 0u;
        m_inetReqSent     = 0u;
        m_cookiesActive   = 0u;
        m_avrtOpened      = 0u;
        m_avrtActive      = 0u;
        m_avrtReclaimed   = 0u;
        m_avrtPrioChanges = 0u;
        m_immOpened       = 0u;
        m_immActive       = 0u;
        m_immReclaimed    = 0u;
        m_immCompUpdates  = 0u;
        m_msimgAlpha      = 0u;
        m_msimgTrans      = 0u;
        m_msimgGrad       = 0u;
        m_msimgPixels     = 0u;
        m_apOpsTotal      = 0u;
        m_initialized     = true;
    }

    void noteApOp() noexcept { __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED); }

    // ========================================================================
    // 1. WinInet Executive (wininet.dll 51st, Handle Tag 0x86000000)
    // ========================================================================

    uint32_t inetOpen(uint32_t pid, const char* agent, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_INET_HANDLES; ++i) {
            if (!m_inets[i].inUse) {
                auto& s = m_inets[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse    = true;
                s.kind     = 1u;
                s.handle   = micant::abi::MICA_WININET_HANDLE_TAG | static_cast<uint64_t>(m_nextInetId++);
                s.ownerPid = pid;
                copyAscii(s.agentOrHost, (agent && agent[0]) ? agent : "MicaNT-WinInet/10.0", sizeof(s.agentOrHost));
                m_inetOpened++;
                m_inetActive++;
                outHandle = s.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t inetConnect(uint32_t pid, uint64_t sessionH, const char* host, uint16_t port, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        if (!host || !host[0]) return 87u;
        IrqTicketGuard g(m_lock);
        const auto* par = findInetLocked(pid, sessionH);
        if (!par || par->kind != 1u) return 6u;
        for (size_t i = 0u; i < MAX_INET_HANDLES; ++i) {
            if (!m_inets[i].inUse) {
                auto& s = m_inets[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse    = true;
                s.kind     = 2u;
                s.port     = port ? port : 80u;
                s.handle   = micant::abi::MICA_WININET_HANDLE_TAG | 0x00400000ULL | static_cast<uint64_t>(m_nextInetId++);
                s.parent   = sessionH;
                s.ownerPid = pid;
                copyAscii(s.agentOrHost, host, sizeof(s.agentOrHost));
                m_inetOpened++;
                m_inetActive++;
                outHandle = s.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t inetOpenRequest(uint32_t pid, uint64_t connH, const char* verb, const char* path, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        IrqTicketGuard g(m_lock);
        const auto* par = findInetLocked(pid, connH);
        if (!par || par->kind != 2u) return 6u;
        for (size_t i = 0u; i < MAX_INET_HANDLES; ++i) {
            if (!m_inets[i].inUse) {
                auto& s = m_inets[i];
                std::memset(&s, 0, sizeof(s));
                s.inUse    = true;
                s.kind     = 3u;
                s.port     = par->port;
                s.handle   = micant::abi::MICA_WININET_HANDLE_TAG | 0x00800000ULL | static_cast<uint64_t>(m_nextInetId++);
                s.parent   = connH;
                s.ownerPid = pid;
                copyAscii(s.agentOrHost, par->agentOrHost, sizeof(s.agentOrHost));
                copyAscii(s.verb, (verb && verb[0]) ? verb : "GET", sizeof(s.verb));
                copyAscii(s.path, (path && path[0]) ? path : "/", sizeof(s.path));
                m_inetOpened++;
                m_inetActive++;
                outHandle = s.handle;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t inetSendRequest(uint32_t pid, uint64_t reqH, uint32_t& outStatusCode) noexcept {
        outStatusCode = 0u;
        IrqTicketGuard g(m_lock);
        auto* s = findInetLocked(pid, reqH);
        if (!s || s->kind != 3u) return 6u;
        s->sent       = true;
        s->statusCode = 200u;
        s->readPos    = 0u;
        // Synthesize deterministic JSON response reflecting live host & path
        size_t p = 0u;
        appendLit(s->body, p, sizeof(s->body), "{\"os\":\"MicaNT-10.0\",\"wininet\":85,\"host\":\"");
        appendLit(s->body, p, sizeof(s->body), s->agentOrHost);
        appendLit(s->body, p, sizeof(s->body), "\",\"path\":\"");
        appendLit(s->body, p, sizeof(s->body), s->path);
        appendLit(s->body, p, sizeof(s->body), "\",\"ok\":true}");
        s->bodyLen = static_cast<uint32_t>(p);
        m_inetReqSent++;
        outStatusCode = s->statusCode;
        return 0u;
    }

    uint32_t inetQueryInfo(uint32_t pid, uint64_t reqH, uint32_t infoLevel, char* outBuf, uint32_t outCap, uint32_t& outBytes, uint32_t& outNum) noexcept {
        outBytes = 0u;
        outNum   = 0u;
        IrqTicketGuard g(m_lock);
        const auto* s = findInetLocked(pid, reqH);
        if (!s || s->kind != 3u || !s->sent) return 12019u; // ERROR_INTERNET_INCORRECT_HANDLE_STATE
        uint32_t baseLvl = infoLevel & 0x0000FFFFu;
        const char* val = "200";
        if (baseLvl == 19u) { // HTTP_QUERY_STATUS_CODE
            val = "200";
            outNum = s->statusCode;
        } else if (baseLvl == 1u) { // HTTP_QUERY_CONTENT_TYPE
            val = "application/json";
        } else if (baseLvl == 5u) { // HTTP_QUERY_CONTENT_LENGTH
            outNum = s->bodyLen;
            val = "64";
        } else if (baseLvl == 20u) { // HTTP_QUERY_STATUS_TEXT
            val = "OK";
        } else {
            val = "MicaNT/10.0";
        }
        uint32_t n = static_cast<uint32_t>(strLen(val)) + 1u;
        outBytes = n;
        if (outBuf && outCap >= n) {
            std::memcpy(outBuf, val, n);
            return 0u;
        }
        return 122u;
    }

    uint32_t inetReadFile(uint32_t pid, uint64_t reqH, uint8_t* outBuf, uint32_t wantBytes, uint32_t& outRead) noexcept {
        outRead = 0u;
        IrqTicketGuard g(m_lock);
        auto* s = findInetLocked(pid, reqH);
        if (!s || s->kind != 3u || !s->sent) return 6u;
        if (s->readPos >= s->bodyLen || wantBytes == 0u) return 0u;
        uint32_t avail = s->bodyLen - s->readPos;
        uint32_t n = (wantBytes < avail) ? wantBytes : avail;
        if (outBuf) std::memcpy(outBuf, s->body + s->readPos, n);
        s->readPos += n;
        outRead = n;
        return 0u;
    }

    bool inetCloseHandle(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_WININET_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_INET_HANDLES; ++i) {
            if (m_inets[i].inUse && m_inets[i].handle == handle && (pid == 4u || m_inets[i].ownerPid == pid)) {
                m_inets[i] = InetHandleSlot{};
                if (m_inetActive > 0u) m_inetActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t inetSetCookie(uint32_t pid, const char* url, const char* name, const char* val) noexcept {
        if (!url || !url[0] || !val) return 87u;
        IrqTicketGuard g(m_lock);
        const char* cname = (name && name[0]) ? name : "default";
        for (size_t i = 0u; i < MAX_INET_COOKIES; ++i) {
            if (m_cookies[i].inUse && m_cookies[i].ownerPid == pid &&
                eqIgnoreCase(m_cookies[i].url, url) && eqIgnoreCase(m_cookies[i].name, cname)) {
                copyAscii(m_cookies[i].value, val, sizeof(m_cookies[i].value));
                return 0u;
            }
        }
        for (size_t i = 0u; i < MAX_INET_COOKIES; ++i) {
            if (!m_cookies[i].inUse) {
                auto& c = m_cookies[i];
                std::memset(&c, 0, sizeof(c));
                c.inUse    = true;
                c.ownerPid = pid;
                copyAscii(c.url, url, sizeof(c.url));
                copyAscii(c.name, cname, sizeof(c.name));
                copyAscii(c.value, val, sizeof(c.value));
                m_cookiesActive++;
                return 0u;
            }
        }
        return 8u;
    }

    uint32_t inetGetCookie(uint32_t pid, const char* url, const char* name, char* outBuf, uint32_t outCap, uint32_t& outBytes) noexcept {
        outBytes = 0u;
        if (!url || !url[0]) return 87u;
        IrqTicketGuard g(m_lock);
        const char* cname = (name && name[0]) ? name : nullptr;
        for (size_t i = 0u; i < MAX_INET_COOKIES; ++i) {
            const auto& c = m_cookies[i];
            if (!c.inUse || c.ownerPid != pid || !eqIgnoreCase(c.url, url)) continue;
            if (cname && !eqIgnoreCase(c.name, cname)) continue;
            char pair[112]{};
            size_t p = 0u;
            appendLit(pair, p, sizeof(pair), c.name);
            appendLit(pair, p, sizeof(pair), "=");
            appendLit(pair, p, sizeof(pair), c.value);
            uint32_t need = static_cast<uint32_t>(p) + 1u;
            outBytes = need;
            if (!outBuf || outCap < need) return 122u;
            std::memcpy(outBuf, pair, need);
            return 0u;
        }
        return 259u; // ERROR_NO_MORE_ITEMS
    }

    // ========================================================================
    // 2. AVRT / MMCSS Executive (avrt.dll 52nd, Handle Tag 0x88000000)
    // ========================================================================

    uint32_t avrtSetTask(uint32_t pid, const char* taskName, uint32_t& inOutTaskIdx, uint64_t& outHandle) noexcept {
        outHandle = 0ULL;
        if (!taskName || !taskName[0]) return 1550u; // ERROR_INVALID_TASK_NAME
        uint32_t resp = 20u;
        if (eqIgnoreCase(taskName, "Pro Audio"))      resp = 10u;
        else if (eqIgnoreCase(taskName, "Games"))     resp = 10u;
        else if (eqIgnoreCase(taskName, "Audio"))     resp = 20u;
        else if (eqIgnoreCase(taskName, "Playback"))  resp = 20u;
        else if (eqIgnoreCase(taskName, "Capture"))   resp = 15u;
        else if (eqIgnoreCase(taskName, "DisplayPostProcessing")) resp = 20u;
        else return 1550u;

        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_AVRT_TASKS; ++i) {
            if (!m_avrts[i].inUse) {
                auto& t = m_avrts[i];
                std::memset(&t, 0, sizeof(t));
                t.inUse             = true;
                t.handle            = micant::abi::MICA_AVRT_HANDLE_TAG | static_cast<uint64_t>(m_nextAvrtId++);
                t.ownerPid          = pid;
                t.taskIndex         = (inOutTaskIdx != 0u) ? inOutTaskIdx : m_nextTaskIdx++;
                t.priority          = 0; // AVRT_PRIORITY_NORMAL
                t.responsivenessPct = resp;
                copyAscii(t.taskName, taskName, sizeof(t.taskName));
                inOutTaskIdx = t.taskIndex;
                outHandle    = t.handle;
                m_avrtOpened++;
                m_avrtActive++;
                return 0u;
            }
        }
        return 8u;
    }

    bool avrtRevert(uint32_t pid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_AVRT_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_AVRT_TASKS; ++i) {
            if (m_avrts[i].inUse && m_avrts[i].handle == handle && (pid == 4u || m_avrts[i].ownerPid == pid)) {
                m_avrts[i] = AvrtTaskSlot{};
                if (m_avrtActive > 0u) m_avrtActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t avrtSetPriority(uint32_t pid, uint64_t handle, int32_t prio) noexcept {
        if (prio < -2 || prio > 2) return 87u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_AVRT_TASKS; ++i) {
            if (m_avrts[i].inUse && m_avrts[i].handle == handle && (pid == 4u || m_avrts[i].ownerPid == pid)) {
                m_avrts[i].priority = prio;
                m_avrtPrioChanges++;
                return 0u;
            }
        }
        return 6u;
    }

    uint32_t avrtQueryResponsiveness(uint32_t pid, uint64_t handle, uint32_t& outResp) noexcept {
        outResp = 0u;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_AVRT_TASKS; ++i) {
            if (m_avrts[i].inUse && m_avrts[i].handle == handle && (pid == 4u || m_avrts[i].ownerPid == pid)) {
                outResp = m_avrts[i].responsivenessPct;
                return 0u;
            }
        }
        return 6u;
    }

    // ========================================================================
    // 3. IMM32 IME Executive (imm32.dll 53rd, Handle Tag 0x8A000000)
    // ========================================================================

    uint32_t immCreateCtx(uint32_t pid, uint64_t& outHimc) noexcept {
        outHimc = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_IMM_CTXS; ++i) {
            if (!m_imms[i].inUse) {
                auto& c = m_imms[i];
                std::memset(&c, 0, sizeof(c));
                c.inUse    = true;
                c.handle   = micant::abi::MICA_IMM_HANDLE_TAG | static_cast<uint64_t>(m_nextImmId++);
                c.ownerPid = pid;
                m_immOpened++;
                m_immActive++;
                outHimc = c.handle;
                return 0u;
            }
        }
        return 8u;
    }

    bool immDestroyCtx(uint32_t pid, uint64_t himc) noexcept {
        if ((himc & 0xFF000000ULL) != micant::abi::MICA_IMM_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_IMM_CTXS; ++i) {
            if (m_imms[i].inUse && m_imms[i].handle == himc && (pid == 4u || m_imms[i].ownerPid == pid)) {
                m_imms[i] = ImmCtxSlot{};
                if (m_immActive > 0u) m_immActive--;
                return true;
            }
        }
        return false;
    }

    uint32_t immAssocCtx(uint32_t pid, uint64_t hwnd, uint64_t newHimc, uint64_t& outPrevHimc) noexcept {
        outPrevHimc = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_IMM_CTXS; ++i) {
            if (m_imms[i].inUse && m_imms[i].ownerPid == pid && m_imms[i].assocHwnd == hwnd && hwnd != 0ULL) {
                outPrevHimc = m_imms[i].handle;
                m_imms[i].assocHwnd = 0ULL;
            }
        }
        if (newHimc != 0ULL) {
            auto* c = findImmLocked(pid, newHimc);
            if (!c) return 6u;
            c->assocHwnd = hwnd;
        }
        return 0u;
    }

    uint32_t immGetCtx(uint32_t pid, uint64_t hwnd, uint64_t& outHimc) noexcept {
        outHimc = 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_IMM_CTXS; ++i) {
            if (m_imms[i].inUse && m_imms[i].ownerPid == pid && m_imms[i].assocHwnd == hwnd && hwnd != 0ULL) {
                outHimc = m_imms[i].handle;
                return 0u;
            }
        }
        return 0u;
    }

    uint32_t immSetOpen(uint32_t pid, uint64_t himc, uint32_t open) noexcept {
        IrqTicketGuard g(m_lock);
        auto* c = findImmLocked(pid, himc);
        if (!c) return 6u;
        c->openStatus = open ? 1u : 0u;
        return 0u;
    }

    uint32_t immGetOpen(uint32_t pid, uint64_t himc, uint32_t& outOpen) noexcept {
        outOpen = 0u;
        IrqTicketGuard g(m_lock);
        const auto* c = findImmLocked(pid, himc);
        if (!c) return 6u;
        outOpen = c->openStatus;
        return 0u;
    }

    uint32_t immSetConv(uint32_t pid, uint64_t himc, uint32_t conv, uint32_t sent) noexcept {
        IrqTicketGuard g(m_lock);
        auto* c = findImmLocked(pid, himc);
        if (!c) return 6u;
        c->convMode = conv;
        c->sentMode = sent;
        return 0u;
    }

    uint32_t immGetConv(uint32_t pid, uint64_t himc, uint32_t& outConv, uint32_t& outSent) noexcept {
        outConv = 0u; outSent = 0u;
        IrqTicketGuard g(m_lock);
        const auto* c = findImmLocked(pid, himc);
        if (!c) return 6u;
        outConv = c->convMode;
        outSent = c->sentMode;
        return 0u;
    }

    uint32_t immSetComp(uint32_t pid, uint64_t himc, const uint8_t* data, uint32_t bytes) noexcept {
        IrqTicketGuard g(m_lock);
        auto* c = findImmLocked(pid, himc);
        if (!c) return 6u;
        uint32_t n = (bytes > sizeof(c->compUtf16)) ? static_cast<uint32_t>(sizeof(c->compUtf16)) : bytes;
        if (data && n > 0u) std::memcpy(c->compUtf16, data, n);
        c->compBytes = n;
        m_immCompUpdates++;
        return 0u;
    }

    uint32_t immGetComp(uint32_t pid, uint64_t himc, uint8_t* outBuf, uint32_t outCap, uint32_t& outBytes) noexcept {
        outBytes = 0u;
        IrqTicketGuard g(m_lock);
        const auto* c = findImmLocked(pid, himc);
        if (!c) return 6u;
        outBytes = c->compBytes;
        if (outBuf && outCap > 0u && c->compBytes > 0u) {
            uint32_t n = (c->compBytes < outCap) ? c->compBytes : outCap;
            std::memcpy(outBuf, c->compUtf16, n);
            outBytes = n;
        }
        return 0u;
    }

    // ========================================================================
    // 4. MSIMG32 Accelerated GDI Blit Accounting (msimg32.dll 54th)
    // ========================================================================

    void recordMsImgBlt(uint32_t kind, uint32_t pixels) noexcept {
        if (kind == 1u)      __atomic_add_fetch(&m_msimgAlpha, 1u, __ATOMIC_RELAXED);
        else if (kind == 2u) __atomic_add_fetch(&m_msimgTrans, 1u, __ATOMIC_RELAXED);
        else if (kind == 3u) __atomic_add_fetch(&m_msimgGrad,  1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&m_msimgPixels, pixels, __ATOMIC_RELAXED);
    }

    // ========================================================================
    // 5. 4-Point Process Exit / Crash Auto-Reclamation (0x86 / 0x88 / 0x8A)
    // ========================================================================

    void cleanupProcess(uint32_t dyingPid) noexcept {
        if (dyingPid == 0u || dyingPid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_INET_HANDLES; ++i) {
            if (m_inets[i].inUse && m_inets[i].ownerPid == dyingPid) {
                m_inets[i] = InetHandleSlot{};
                if (m_inetActive > 0u) m_inetActive--;
                m_inetReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_INET_COOKIES; ++i) {
            if (m_cookies[i].inUse && m_cookies[i].ownerPid == dyingPid) {
                m_cookies[i] = InetCookieSlot{};
                if (m_cookiesActive > 0u) m_cookiesActive--;
            }
        }
        for (size_t i = 0u; i < MAX_AVRT_TASKS; ++i) {
            if (m_avrts[i].inUse && m_avrts[i].ownerPid == dyingPid) {
                m_avrts[i] = AvrtTaskSlot{};
                if (m_avrtActive > 0u) m_avrtActive--;
                m_avrtReclaimed++;
            }
        }
        for (size_t i = 0u; i < MAX_IMM_CTXS; ++i) {
            if (m_imms[i].inUse && m_imms[i].ownerPid == dyingPid) {
                m_imms[i] = ImmCtxSlot{};
                if (m_immActive > 0u) m_immActive--;
                m_immReclaimed++;
            }
        }
    }

    void fillTelemetry(
        micant::abi::MicaM85Telemetry& tel,
        uint32_t wdkSecDescCalls,
        uint32_t apiSetCount
    ) noexcept {
        std::memset(&tel, 0, sizeof(tel));
        IrqTicketGuard g(m_lock);
        tel.magic                = micant::abi::MICA_M85_MAGIC;
        tel.inetHandlesOpened    = m_inetOpened;
        tel.inetHandlesActive    = m_inetActive;
        tel.inetHandlesReclaimed = m_inetReclaimed;
        tel.inetRequestsSent     = m_inetReqSent;
        tel.inetCookiesActive    = m_cookiesActive;
        tel.avrtTasksOpened      = m_avrtOpened;
        tel.avrtTasksActive      = m_avrtActive;
        tel.avrtTasksReclaimed   = m_avrtReclaimed;
        tel.avrtPriorityChanges  = m_avrtPrioChanges;
        tel.immCtxOpened         = m_immOpened;
        tel.immCtxActive         = m_immActive;
        tel.immCtxReclaimed      = m_immReclaimed;
        tel.immCompUpdates       = m_immCompUpdates;
        tel.msimgAlphaBlends     = __atomic_load_n(&m_msimgAlpha,  __ATOMIC_RELAXED);
        tel.msimgTransBlts       = __atomic_load_n(&m_msimgTrans,  __ATOMIC_RELAXED);
        tel.msimgGradFills       = __atomic_load_n(&m_msimgGrad,   __ATOMIC_RELAXED);
        tel.msimgPixelsTotal     = __atomic_load_n(&m_msimgPixels, __ATOMIC_RELAXED);
        tel.apOpsTotal           = __atomic_load_n(&m_apOpsTotal,  __ATOMIC_RELAXED);
        tel.wdkSecDescCalls      = wdkSecDescCalls;
        tel.wdkExportCount       = 312u;
        tel.knownDllCount        = 54u;
        tel.apiSetCount          = apiSetCount;
    }

private:
    static char toLower(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }
    static size_t strLen(const char* s) noexcept {
        size_t n = 0u;
        while (s && s[n]) ++n;
        return n;
    }
    static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        size_t i = 0u;
        while (src && src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        dst[i] = '\0';
    }
    static void appendLit(char* dst, size_t& pos, size_t cap, const char* src) noexcept {
        while (src && *src && pos + 1u < cap) dst[pos++] = *src++;
        dst[pos] = '\0';
    }
    static bool eqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) if (toLower(*a++) != toLower(*b++)) return false;
        return *a == '\0' && *b == '\0';
    }

    InetHandleSlot* findInetLocked(uint32_t pid, uint64_t h) noexcept {
        for (size_t i = 0u; i < MAX_INET_HANDLES; ++i) {
            if (m_inets[i].inUse && m_inets[i].handle == h && (pid == 4u || m_inets[i].ownerPid == pid)) return &m_inets[i];
        }
        return nullptr;
    }
    ImmCtxSlot* findImmLocked(uint32_t pid, uint64_t h) noexcept {
        for (size_t i = 0u; i < MAX_IMM_CTXS; ++i) {
            if (m_imms[i].inUse && m_imms[i].handle == h && (pid == 4u || m_imms[i].ownerPid == pid)) return &m_imms[i];
        }
        return nullptr;
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool           m_initialized{false};
    InetHandleSlot m_inets[MAX_INET_HANDLES]{};
    InetCookieSlot m_cookies[MAX_INET_COOKIES]{};
    AvrtTaskSlot   m_avrts[MAX_AVRT_TASKS]{};
    ImmCtxSlot     m_imms[MAX_IMM_CTXS]{};
    uint32_t       m_nextInetId{1u};
    uint32_t       m_nextAvrtId{1u};
    uint32_t       m_nextImmId{1u};
    uint32_t       m_nextTaskIdx{1u};

    uint32_t          m_inetOpened{0u};
    uint32_t          m_inetActive{0u};
    uint32_t          m_inetReclaimed{0u};
    uint32_t          m_inetReqSent{0u};
    uint32_t          m_cookiesActive{0u};
    uint32_t          m_avrtOpened{0u};
    uint32_t          m_avrtActive{0u};
    uint32_t          m_avrtReclaimed{0u};
    uint32_t          m_avrtPrioChanges{0u};
    uint32_t          m_immOpened{0u};
    uint32_t          m_immActive{0u};
    uint32_t          m_immReclaimed{0u};
    uint32_t          m_immCompUpdates{0u};
    volatile uint32_t m_msimgAlpha{0u};
    volatile uint32_t m_msimgTrans{0u};
    volatile uint32_t m_msimgGrad{0u};
    volatile uint32_t m_msimgPixels{0u};
    volatile uint32_t m_apOpsTotal{0u};
};

} // namespace micant::km::wininet_avrt_imm_msimg85_baremetal
