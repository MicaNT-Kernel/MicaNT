/**
 * @file se_syscall_bm.cpp
 * @brief Freestanding Bare-Metal NT Security, CNG/DPAPI/CI, Dbgk/ETW, WoW64, SCM, EventLog, SSPI & Scale74 Syscalls (TU 6/7).
 *
 * Extracted from kernel/init/ntoskrnl.cpp in Milestone 74 modularization.
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include "micant/km/core/ntoskrnl_internal.hpp"

namespace micant::kernel {

uint64_t KiDispatchSeDbgSyscall(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept {
    // --- Milestone 56: Security Reference Monitor (Se), LSA, Impersonation & Audit Syscalls (0xDD..0xE0, SMAP Locked!) ---
    if (ssn == 0xDD) { // NtCreateToken (arg1=MicaCreateTokenReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCreateTokenReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().createToken(callerPid, req);
        if (st == 0u) {
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        }
        return static_cast<uint64_t>(st);
    }
    if (ssn == 0xDE) { // NtImpersonateTokenMica (arg1=MicaImpersonateReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaImpersonateReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().impersonateOp(callerPid, req);
        if (st == 0u) {
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        }
        return static_cast<uint64_t>(st);
    }
    if (ssn == 0xDF) { // NtQuerySecurityAuditLogMica (arg1=op 0:telemetry 1:entries, arg2=outBuf, arg3=uint32_t* inMaxOutCount)
        auto& srm = micant::km::srm_baremetal::BareMetalSecurityMonitor::get();
        if (arg1 == 0ULL) {
            if (arg2 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            auto tel = srm.getSrmLsaTelemetry(130u);
            return micant::km::smap::copyToUser(arg2, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg1 == 1ULL) {
            if (arg2 == 0ULL || arg3 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            uint32_t maxCnt = 0u;
            if (!micant::km::smap::copyFromUser(&maxCnt, arg3, sizeof(maxCnt))) return 0xC0000005ULL;
            if (maxCnt > 32u) maxCnt = 32u;
            micant::abi::MicaSecurityAuditEntry tmp[32]{};
            uint32_t actual = 0u;
            uint32_t st = srm.queryAuditEntries(tmp, maxCnt, actual);
            if (st != 0u) return static_cast<uint64_t>(st);
            if (actual > 0u) {
                if (!micant::km::smap::copyToUser(arg2, tmp, actual * sizeof(micant::abi::MicaSecurityAuditEntry))) {
                    return 0xC0000005ULL;
                }
            }
            if (!micant::km::smap::copyToUser(arg3, &actual, sizeof(actual))) return 0xC0000005ULL;
            return 0ULL;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0xE0) { // NtLogonSessionOpMica (arg1=MicaLogonSessionOpReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaLogonSessionOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.userName[sizeof(req.userName) - 1]       = '\0';
        req.domainName[sizeof(req.domainName) - 1]   = '\0';
        req.authPackage[sizeof(req.authPackage) - 1] = '\0';
        req.detail[sizeof(req.detail) - 1]           = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& srm = micant::km::srm_baremetal::BareMetalSecurityMonitor::get();
        if (req.op == micant::abi::MICA_LSA_KOP_ENUM_SESSIONS) {
            uint32_t cap = (req.maxCount > 16u) ? 16u : req.maxCount;
            micant::abi::MicaLogonSessionInfo tmp[16]{};
            uint32_t st = srm.logonSessionOp(callerPid, req, tmp, cap);
            if (st != 0u) return static_cast<uint64_t>(st);
            if (req.outCount > 0u && req.outBufVa != 0ULL) {
                if (!micant::km::smap::copyToUser(req.outBufVa, tmp, req.outCount * sizeof(micant::abi::MicaLogonSessionInfo))) {
                    return 0xC0000005ULL;
                }
            }
            return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        }
        uint32_t st = srm.logonSessionOp(callerPid, req, nullptr, 0u);
        if (st == 0u) {
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        }
        return static_cast<uint64_t>(st);
    }


    // --- Milestone 62: SMAP-Hardened Cross-Process VM/Context, Dbgk, ETW & MDMP Syscalls (0xED..0xF0) ---
    if (ssn == 0xED) { // NtProcessVmContextOpMica (arg1=MicaProcVmCtxReq*, SMAP Locked!)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaProcVmCtxReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& de = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = 0u;

        switch (req.op) {
            case micant::abi::MICA_VMCTX_OP_OPEN_PROCESS: {
                uint32_t tid = 0u;
                uint64_t ib = 0ULL, ep = 0ULL;
                if (req.targetPidOrTid == 0u || !mp.getProcessBasicDebugInfo(req.targetPidOrTid, tid, ib, ep, nullptr, 0)) {
                    st = 0xC000000Bu; // STATUS_INVALID_CID
                    break;
                }
                uint64_t hOut = 0ULL;
                st = de.openProcessOrThreadHandle(callerPid, false, req.targetPidOrTid, tid, req.desiredAccess, hOut);
                req.outValue = hOut;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_OPEN_THREAD: {
                uint32_t pid = mp.findPidByTid(req.targetPidOrTid);
                if (pid == 0u) {
                    // Also allow passing PID if TID wasn't matched directly
                    uint32_t tid = 0u; uint64_t ib = 0ULL, ep = 0ULL;
                    if (mp.getProcessBasicDebugInfo(req.targetPidOrTid, tid, ib, ep, nullptr, 0)) {
                        pid = req.targetPidOrTid;
                        req.targetPidOrTid = tid;
                    }
                }
                if (pid == 0u) { st = 0xC000000Bu; break; }
                uint64_t hOut = 0ULL;
                st = de.openProcessOrThreadHandle(callerPid, true, pid, req.targetPidOrTid, req.desiredAccess, hOut);
                req.outValue = hOut;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_READ_VM: {
                uint32_t tPid = 0u, tTid = 0u;
                bool hOk = de.resolveProcessOrThreadHandle(callerPid, req.handle, false, micant::abi::MICA_PROCESS_VM_READ, tPid, tTid);
                if (!hOk && req.handle >= 4ULL && req.handle < 0x00100000ULL) {
                    const auto* sp = mp.findProcessByPidMut(static_cast<uint32_t>(req.handle));
                    if (sp && (sp->parentPid == callerPid || sp->pid == callerPid || callerPid == 4u)) {
                        tPid = sp->pid; hOk = true;
                    }
                }
                if (!hOk) { st = 0xC0000008u; break; }
                if (req.localBufVa == 0ULL || req.byteLength == 0ULL || req.byteLength > 65536ULL) {
                    st = 0xC000000Du; break;
                }
                alignas(64) static uint8_t s_vmStage[65536]{};
                size_t got = 0;
                if (!mp.readTargetVirtualMemory(tPid, req.remoteVa, s_vmStage, static_cast<size_t>(req.byteLength), got)) {
                    st = 0xC0000005u; break;
                }
                if (!micant::km::smap::copyToUser(req.localBufVa, s_vmStage, got)) return 0xC0000005ULL;
                de.noteVmRead();
                req.outValue = got;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_WRITE_VM: {
                uint32_t tPid = 0u, tTid = 0u;
                bool hOk = de.resolveProcessOrThreadHandle(callerPid, req.handle, false, micant::abi::MICA_PROCESS_VM_WRITE, tPid, tTid);
                if (!hOk && req.handle >= 4ULL && req.handle < 0x00100000ULL) {
                    const auto* sp = mp.findProcessByPidMut(static_cast<uint32_t>(req.handle));
                    if (sp && (sp->parentPid == callerPid || sp->pid == callerPid || callerPid == 4u)) {
                        tPid = sp->pid; hOk = true;
                    }
                }
                if (!hOk) { st = 0xC0000008u; break; }
                if (req.localBufVa == 0ULL || req.byteLength == 0ULL || req.byteLength > 65536ULL) {
                    st = 0xC000000Du; break;
                }
                alignas(64) static uint8_t s_vmStageW[65536]{};
                if (!micant::km::smap::copyFromUser(s_vmStageW, req.localBufVa, static_cast<size_t>(req.byteLength))) {
                    return 0xC0000005ULL;
                }
                size_t wr = 0;
                if (!mp.writeTargetVirtualMemory(tPid, req.remoteVa, s_vmStageW, static_cast<size_t>(req.byteLength), wr, true)) {
                    st = 0xC0000005u; break;
                }
                de.noteVmWrite();
                req.outValue = wr;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_GET_CONTEXT: {
                uint32_t tPid = 0u, tTid = 0u;
                bool hOk = de.resolveProcessOrThreadHandle(callerPid, req.handle, true, micant::abi::MICA_THREAD_GET_CONTEXT, tPid, tTid);
                if (!hOk && mp.findPidByPrimaryThreadHandle(req.handle, tPid)) {
                    const auto* sp = mp.findProcessByPidMut(tPid);
                    if (sp && (sp->parentPid == callerPid || sp->pid == callerPid || callerPid == 4u)) hOk = true;
                }
                if (!hOk) { st = 0xC0000008u; break; }
                if (req.localBufVa == 0ULL || req.byteLength < sizeof(micant::abi::MicaThreadContext64)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaThreadContext64 ctx{};
                if (!micant::km::smap::copyFromUser(&ctx, req.localBufVa, sizeof(ctx))) return 0xC0000005ULL;
                if (!mp.getTargetContext(tPid, ctx)) { st = 0xC000000Bu; break; }
                if (!micant::km::smap::copyToUser(req.localBufVa, &ctx, sizeof(ctx))) return 0xC0000005ULL;
                de.noteContextOp();
                req.outValue = sizeof(ctx);
                break;
            }
            case micant::abi::MICA_VMCTX_OP_SET_CONTEXT: {
                uint32_t tPid = 0u, tTid = 0u;
                bool hOk = de.resolveProcessOrThreadHandle(callerPid, req.handle, true, micant::abi::MICA_THREAD_SET_CONTEXT, tPid, tTid);
                if (!hOk && mp.findPidByPrimaryThreadHandle(req.handle, tPid)) {
                    const auto* sp = mp.findProcessByPidMut(tPid);
                    if (sp && (sp->parentPid == callerPid || sp->pid == callerPid || callerPid == 4u)) hOk = true;
                }
                if (!hOk) { st = 0xC0000008u; break; }
                if (req.localBufVa == 0ULL || req.byteLength < sizeof(micant::abi::MicaThreadContext64)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaThreadContext64 ctx{};
                if (!micant::km::smap::copyFromUser(&ctx, req.localBufVa, sizeof(ctx))) return 0xC0000005ULL;
                if (!mp.setTargetContext(tPid, ctx)) { st = 0xC000000Du; break; }
                de.noteContextOp();
                req.outValue = 1ULL;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_SUSPEND_THREAD: {
                uint32_t tPid = 0u, tTid = 0u;
                if (!de.resolveProcessOrThreadHandle(callerPid, req.handle, true, micant::abi::MICA_THREAD_SUSPEND_RESUME, tPid, tTid)) {
                    st = 0xC0000008u; break;
                }
                uint32_t prevCnt = 0u;
                if (!mp.suspendProcessByPid(tPid, prevCnt)) { st = 0xC000000Du; break; }
                req.outValue = prevCnt;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_RESUME_THREAD: {
                uint32_t tPid = 0u, tTid = 0u;
                if (!de.resolveProcessOrThreadHandle(callerPid, req.handle, true, micant::abi::MICA_THREAD_SUSPEND_RESUME, tPid, tTid)) {
                    st = 0xC0000008u; break;
                }
                uint32_t prevCnt = 0u;
                if (!mp.resumeProcessByPid(tPid, prevCnt)) { st = 0xC000000Du; break; }
                req.outValue = prevCnt;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_CHECK_REMOTE_DBG: {
                uint32_t tPid = 0u, tTid = 0u;
                if (!de.resolveProcessOrThreadHandle(callerPid, req.handle, false, micant::abi::MICA_PROCESS_QUERY_INFORMATION, tPid, tTid)) {
                    st = 0xC0000008u; break;
                }
                req.outValue = mp.isProcessDebugged(tPid) ? 1ULL : 0ULL;
                break;
            }
            case micant::abi::MICA_VMCTX_OP_FLUSH_ICACHE: {
#if defined(__x86_64__)
                __asm__ __volatile__("mfence" ::: "memory");
#endif
                req.outValue = 1ULL;
                break;
            }
            default:
                st = 0xC000000Du;
                break;
        }
        req.outStatus = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0xEE) { // NtDebugOpMica (arg1=MicaDebugOpReq*, SMAP Locked!)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaDebugOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& de = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t callerTid = mp.getCurrentProcess() ? mp.getCurrentProcess()->tid : (callerPid + 100u);
        uint32_t st = 0u;

        switch (req.op) {
            case micant::abi::MICA_DBG_OP_CREATE_OBJECT: {
                uint64_t hDbg = 0ULL;
                st = de.createDebugObject(callerPid, hDbg);
                req.outValue = hDbg;
                break;
            }
            case micant::abi::MICA_DBG_OP_ATTACH_PROCESS: {
                if (req.targetPid == 0u || req.targetPid == callerPid) { st = 0xC000000Du; break; }
                uint32_t tTid = 0u;
                uint64_t imgBase = 0ULL, entryVa = 0ULL;
                char imgName[64]{};
                if (!mp.getProcessBasicDebugInfo(req.targetPid, tTid, imgBase, entryVa, imgName, sizeof(imgName))) {
                    st = 0xC000000Bu; break;
                }
                uint64_t hDbg = req.debugHandle;
                if (hDbg == 0ULL) {
                    st = de.findOrCreateDefaultDebugObject(callerPid, hDbg);
                    if (st != 0u) break;
                }
                uint32_t dbgSlot = 0u;
                st = de.attachTargetToDebugObject(callerPid, hDbg, req.targetPid, tTid, imgBase, entryVa, imgName, dbgSlot);
                if (st == 0u) {
                    mp.setProcessBeingDebugged(req.targetPid, dbgSlot, callerPid, true);
                    req.outValue = hDbg;
                }
                break;
            }
            case micant::abi::MICA_DBG_OP_DETACH_PROCESS: {
                st = de.detachTargetFromDebugObject(callerPid, req.debugHandle, req.targetPid);
                if (st == 0u) {
                    mp.setProcessBeingDebugged(req.targetPid, 0u, 0u, false);
                    mp.resumeProcessFromDebug(req.targetPid);
                }
                break;
            }
            case micant::abi::MICA_DBG_OP_WAIT_EVENT: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaDebugEvent)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaDebugEvent ev{};
                st = de.tryDequeueDebugEvent(callerPid, req.debugHandle, ev);
                if (st == 0u) {
                    if (!micant::km::smap::copyToUser(req.userBufVa, &ev, sizeof(ev))) return 0xC0000005ULL;
                    req.outValue = sizeof(ev);
                }
                break;
            }
            case micant::abi::MICA_DBG_OP_CONTINUE_EVENT: {
                if (req.targetPid == 0u) { st = 0xC000000Du; break; }
                if (de.shouldResumeTargetOnContinue(callerPid, req.debugHandle, req.targetPid)) {
                    if (!mp.resumeProcessFromDebug(req.targetPid)) { st = 0xC000000Bu; break; }
                }
                req.outValue = 1ULL;
                break;
            }
            case micant::abi::MICA_DBG_OP_OUTPUT_STRING: {
                char msgBuf[64]{};
                uint32_t cpyLen = 0u;
                if (req.userBufVa != 0ULL && req.userBufLen > 0u) {
                    if (req.param32 != 0u) {
                        uint16_t wTmp[64]{};
                        uint32_t wChars = req.userBufLen > 63u ? 63u : req.userBufLen;
                        if (!micant::km::smap::copyFromUser(wTmp, req.userBufVa, wChars * sizeof(uint16_t))) {
                            return 0xC0000005ULL;
                        }
                        for (uint32_t i = 0; i < wChars && wTmp[i] != 0u; ++i) {
                            msgBuf[i] = static_cast<char>(wTmp[i] & 0x7Fu);
                            cpyLen = i + 1u;
                        }
                    } else {
                        uint32_t aChars = req.userBufLen > 63u ? 63u : req.userBufLen;
                        if (!micant::km::smap::copyFromUser(msgBuf, req.userBufVa, aChars)) {
                            return 0xC0000005ULL;
                        }
                        msgBuf[aChars] = '\0';
                        while (cpyLen < aChars && msgBuf[cpyLen]) ++cpyLen;
                    }
                    msgBuf[cpyLen] = '\0';
                }
                UartSerial::print("[Kd/OutputDebugString] PID=");
                UartSerial::printDec(callerPid);
                UartSerial::print(": ");
                UartSerial::print(msgBuf);
                UartSerial::print("\r\n");

                if (mp.isProcessDebugged(callerPid)) {
                    micant::abi::MicaDebugEvent ev{};
                    ev.dwDebugEventCode = micant::abi::MICA_DBG_EVENT_OUTPUT_STRING;
                    ev.dwProcessId      = callerPid;
                    ev.dwThreadId       = callerTid;
                    ev.stringRemoteVa   = req.userBufVa;
                    ev.stringLength     = cpyLen;
                    ev.stringIsUnicode  = req.param32;
                    for (uint32_t i = 0; i <= cpyLen && i < 64u; ++i) ev.inlineText[i] = msgBuf[i];
                    uint32_t dbgPid = 0u;
                    if (de.enqueueEventForTargetPid(callerPid, ev, dbgPid)) {
                        mp.wakeWaitersForIpc();
                        req.outValue = 1ULL;
                    }
                }
                break;
            }
            case micant::abi::MICA_DBG_OP_QUERY_TELEMETRY: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaDbgTelemetry)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaDbgTelemetry tel{};
                de.queryDbgTelemetry(tel);
                if (!micant::km::smap::copyToUser(req.userBufVa, &tel, sizeof(tel))) return 0xC0000005ULL;
                req.outValue = sizeof(tel);
                break;
            }
            default:
                st = 0xC000000Du;
                break;
        }
        req.outStatus = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0xEF) { // NtEtwOpMica (arg1=MicaEtwOpReq*, SMAP Locked!)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaEtwOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[63] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& de = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t callerTid = mp.getCurrentProcess() ? mp.getCurrentProcess()->tid : (callerPid + 100u);
        uint8_t  cpuCore   = static_cast<uint8_t>(micant::km::smp_baremetal::BareMetalSmpEngine::get().getCurrentLogicalCoreIdx());
        uint32_t st = 0u;

        switch (req.op) {
            case micant::abi::MICA_ETW_OP_START_TRACE: {
                uint32_t sid = 0u;
                st = de.startTraceSession(callerPid, req.name, sid);
                req.sessionId = sid;
                req.handleOrReg = static_cast<uint64_t>(sid);
                break;
            }
            case micant::abi::MICA_ETW_OP_STOP_TRACE: {
                st = de.stopTraceSession(callerPid, req.sessionId, req.name);
                break;
            }
            case micant::abi::MICA_ETW_OP_QUERY_TRACE: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaEtwSessionInfo)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaEtwSessionInfo info{};
                st = de.querySessionByNameOrId(req.sessionId, req.name, info);
                if (st == 0u) {
                    if (!micant::km::smap::copyToUser(req.userBufVa, &info, sizeof(info))) return 0xC0000005ULL;
                    req.outCount = 1u;
                }
                break;
            }
            case micant::abi::MICA_ETW_OP_QUERY_ALL_TRACES: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaEtwSessionInfo)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaEtwSessionInfo arr[micant::km::dbg_etw_baremetal::MAX_ETW_SESSIONS]{};
                uint32_t maxN = req.userBufLen / static_cast<uint32_t>(sizeof(micant::abi::MicaEtwSessionInfo));
                if (maxN > micant::km::dbg_etw_baremetal::MAX_ETW_SESSIONS) maxN = micant::km::dbg_etw_baremetal::MAX_ETW_SESSIONS;
                uint32_t cnt = 0u;
                st = de.queryAllSessions(arr, maxN, cnt);
                if (st == 0u && cnt > 0u) {
                    if (!micant::km::smap::copyToUser(req.userBufVa, arr, cnt * sizeof(micant::abi::MicaEtwSessionInfo))) {
                        return 0xC0000005ULL;
                    }
                }
                req.outCount = cnt;
                break;
            }
            case micant::abi::MICA_ETW_OP_ENABLE_PROVIDER: {
                st = de.enableProviderOnSession(req.sessionId, req.providerGuid, req.controlCode, req.level, req.matchAnyKeyword);
                break;
            }
            case micant::abi::MICA_ETW_OP_REGISTER_PROVIDER: {
                uint64_t regH = 0ULL;
                st = static_cast<uint32_t>(de.registerProvider(callerPid, false, &req.providerGuid, nullptr, nullptr, &regH));
                req.handleOrReg = regH;
                break;
            }
            case micant::abi::MICA_ETW_OP_UNREGISTER_PROVIDER: {
                st = static_cast<uint32_t>(de.unregisterProvider(callerPid, false, req.handleOrReg));
                break;
            }
            case micant::abi::MICA_ETW_OP_WRITE_EVENT: {
                uint8_t payBuf[72]{};
                uint32_t payLen = req.userBufLen > 72u ? 72u : req.userBufLen;
                if (payLen > 0u && req.userBufVa != 0ULL) {
                    if (!micant::km::smap::copyFromUser(payBuf, req.userBufVa, payLen)) return 0xC0000005ULL;
                }
                st = static_cast<uint32_t>(de.writeEvent(
                    callerPid, callerTid, cpuCore, false, req.handleOrReg, &req.desc, payBuf, payLen
                ));
                break;
            }
            case micant::abi::MICA_ETW_OP_READ_EVENTS: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaEtwEventRecord)) {
                    st = 0xC000000Du; break;
                }
                static micant::abi::MicaEtwEventRecord s_etwReadBuf[micant::km::dbg_etw_baremetal::MAX_ETW_SESSION_EVENTS]{};
                uint32_t maxRecs = req.userBufLen / static_cast<uint32_t>(sizeof(micant::abi::MicaEtwEventRecord));
                if (maxRecs > micant::km::dbg_etw_baremetal::MAX_ETW_SESSION_EVENTS) {
                    maxRecs = micant::km::dbg_etw_baremetal::MAX_ETW_SESSION_EVENTS;
                }
                uint32_t cnt = 0u, lastSeq = req.cursorSeq;
                st = de.readSessionEvents(req.sessionId, req.name, req.cursorSeq, s_etwReadBuf, maxRecs, cnt, lastSeq);
                if (st == 0u && cnt > 0u) {
                    if (!micant::km::smap::copyToUser(req.userBufVa, s_etwReadBuf, cnt * sizeof(micant::abi::MicaEtwEventRecord))) {
                        return 0xC0000005ULL;
                    }
                }
                req.outCount = cnt;
                req.cursorSeq = lastSeq;
                break;
            }
            case micant::abi::MICA_ETW_OP_QUERY_TELEMETRY: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaEtwTelemetry)) {
                    st = 0xC000000Du; break;
                }
                micant::abi::MicaEtwTelemetry tel{};
                de.queryEtwTelemetry(tel);
                if (!micant::km::smap::copyToUser(req.userBufVa, &tel, sizeof(tel))) return 0xC0000005ULL;
                req.outCount = sizeof(tel);
                break;
            }
            default:
                st = 0xC000000Du;
                break;
        }
        req.outStatus = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0xF0) { // NtWriteCrashDumpMica (Authentic Windows MDMP 0x504D444D Minidump -> NTFS 3.1, SMAP Locked!)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCrashDumpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.ntfsPath[95] = '\0';

        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& de = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t tPid = req.targetPid ? req.targetPid : callerPid;

        uint32_t tid = 0u, susp = 0u, prioCls = 0u, prio = 0u, stackGot = 0u, modCount = 0u;
        uint64_t tebVa = 0ULL, stackVa = 0ULL;
        micant::abi::MicaThreadContext64 ctx{};
        alignas(16) static uint8_t s_dumpStackBuf[2048]{};
        static micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::DumpModuleInput s_dumpMods[16]{};
        alignas(16) static uint8_t s_mdmpImage[8192]{};

        uint32_t st = 0u;
        if (!mp.snapshotProcessForMinidump(
                tPid, tid, susp, prioCls, prio, tebVa, stackVa,
                s_dumpStackBuf, sizeof(s_dumpStackBuf), stackGot, ctx,
                s_dumpMods, 16u, modCount)) {
            st = 0xC000000Bu;
        } else {
            uint32_t cpus = static_cast<uint32_t>(micant::km::smp_baremetal::BareMetalSmpEngine::get().getOnlineCoreCount());
            uint32_t crc = 0u;
            uint32_t totalBytes = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::buildMinidumpImage(
                s_mdmpImage, sizeof(s_mdmpImage), cpus, tid, susp, prioCls, prio,
                tebVa, stackVa, s_dumpStackBuf, stackGot, ctx,
                req.exceptionCode, req.exceptionAddress, s_dumpMods, modCount, crc
            );
            if (totalBytes == 0u) {
                st = 0xC0000001u;
            } else {
                const char* p = req.ntfsPath;
                if ((p[0] == 'C' || p[0] == 'c') && p[1] == ':') p += 2;
                while (*p == '\\' || *p == '/') ++p;
                if (!*p || !micant::km::ntfs_baremetal::BareMetalNtfsVolume::get().writeFile(p, s_mdmpImage, totalBytes)) {
                    st = 0xC0000001u;
                } else {
                    de.noteMinidump();
                    struct MdmpPay { uint32_t pid; uint32_t bytes; uint32_t crc; uint32_t streams; } pay{
                        tPid, totalBytes, crc, 5u
                    };
                    de.emitKernelEvent(
                        micant::abi::MICA_ETW_GUID_KERNEL_DEBUG,
                        micant::abi::MICA_ETW_EID_MINIDUMP,
                        micant::abi::MICA_TRACE_LEVEL_INFORMATION, 11u, 0x20ULL,
                        tPid, tid, 0u, &pay, sizeof(pay)
                    );
                    req.outBytesWritten = totalBytes;
                    req.outStreamCount  = 5u;
                    req.outCrc32        = crc;
                }
            }
        }
        req.outStatus = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    // --- Milestone 63: SMAP-Hardened CNG Crypto, SID-Bound DPAPI/CertStore & Code Integrity Syscalls (0xF1..0xF3) ---
    if (ssn == 0xF1) { // NtCngCryptoOpMica (arg1 = MicaCngOpReq*, SMAP Locked!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCngOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& cng = micant::km::cng_ci::BareMetalCngCiEngine::get();

        static uint8_t s_cngIn[4096]{};
        static uint8_t s_cngOut[4096]{};
        static uint8_t s_cngKey[256]{};
        static uint8_t s_cngIv[128]{};
        static uint8_t s_cngAad[512]{};
        int32_t st = static_cast<int32_t>(0xC000000Du);

        switch (req.op) {
            case micant::abi::MICA_CNG_OP_OPEN_ALG: {
                uint64_t h = 0;
                st = cng.openAlgorithm(callerPid, req.algId, req.flags, h);
                req.handle = h;
                break;
            }
            case micant::abi::MICA_CNG_OP_CLOSE_ALG: {
                st = cng.closeAlgorithm(callerPid, req.handle);
                break;
            }
            case micant::abi::MICA_CNG_OP_CREATE_HASH: {
                if (req.keyOrSaltLen > sizeof(s_cngKey)) { st = static_cast<int32_t>(0xC000000Du); break; }
                if (req.keyOrSaltLen > 0) {
                    if (!req.keyOrSaltPtr || !micant::km::smap::copyFromUser(s_cngKey, req.keyOrSaltPtr, req.keyOrSaltLen)) {
                        return 0xC0000005ULL;
                    }
                }
                uint64_t hHash = 0;
                st = cng.createHash(callerPid, req.handle, req.keyOrSaltLen ? s_cngKey : nullptr, req.keyOrSaltLen, hHash);
                micant::km::cng_ci::secureZero(s_cngKey, req.keyOrSaltLen);
                req.handle = hHash;
                break;
            }
            case micant::abi::MICA_CNG_OP_HASH_DATA: {
                if (req.inLen > sizeof(s_cngIn)) { st = static_cast<int32_t>(0xC000000Du); break; }
                if (req.inLen > 0) {
                    if (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen)) return 0xC0000005ULL;
                }
                st = cng.hashData(callerPid, req.handle, req.inLen ? s_cngIn : nullptr, req.inLen);
                break;
            }
            case micant::abi::MICA_CNG_OP_FINISH_HASH: {
                uint32_t cap = (req.outCap > 64u) ? 64u : req.outCap;
                uint32_t outLen = 0;
                st = cng.finishHash(callerPid, req.handle, s_cngOut, cap, outLen);
                if (st == 0 && outLen > 0) {
                    if (!req.outPtr || !micant::km::smap::copyToUser(req.outPtr, s_cngOut, outLen)) return 0xC0000005ULL;
                }
                req.outBytes = outLen;
                break;
            }
            case micant::abi::MICA_CNG_OP_DESTROY_HASH: {
                st = cng.destroyHash(callerPid, req.handle);
                break;
            }
            case micant::abi::MICA_CNG_OP_ONESHOT_HASH: {
                if (req.inLen > sizeof(s_cngIn) || req.keyOrSaltLen > sizeof(s_cngKey)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (req.inLen > 0 && (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen))) return 0xC0000005ULL;
                if (req.keyOrSaltLen > 0 && (!req.keyOrSaltPtr || !micant::km::smap::copyFromUser(s_cngKey, req.keyOrSaltPtr, req.keyOrSaltLen))) return 0xC0000005ULL;
                uint32_t cap = (req.outCap > 64u) ? 64u : req.outCap;
                uint32_t outLen = 0;
                st = cng.oneshotHash(
                    callerPid, req.handle,
                    req.keyOrSaltLen ? s_cngKey : nullptr, req.keyOrSaltLen,
                    req.inLen ? s_cngIn : nullptr, req.inLen,
                    s_cngOut, cap, outLen
                );
                micant::km::cng_ci::secureZero(s_cngKey, req.keyOrSaltLen);
                if (st == 0 && outLen > 0) {
                    if (!req.outPtr || !micant::km::smap::copyToUser(req.outPtr, s_cngOut, outLen)) return 0xC0000005ULL;
                }
                req.outBytes = outLen;
                break;
            }
            case micant::abi::MICA_CNG_OP_GEN_SYM_KEY: {
                if (req.keyOrSaltLen > sizeof(s_cngKey) || !req.keyOrSaltPtr) { st = static_cast<int32_t>(0xC000000Du); break; }
                if (!micant::km::smap::copyFromUser(s_cngKey, req.keyOrSaltPtr, req.keyOrSaltLen)) return 0xC0000005ULL;
                uint64_t hKey = 0;
                st = cng.generateSymmetricKey(callerPid, req.handle, s_cngKey, req.keyOrSaltLen, hKey);
                micant::km::cng_ci::secureZero(s_cngKey, req.keyOrSaltLen);
                req.handle = hKey;
                break;
            }
            case micant::abi::MICA_CNG_OP_DESTROY_KEY: {
                st = cng.destroyKey(callerPid, req.handle);
                break;
            }
            case micant::abi::MICA_CNG_OP_ENCRYPT_AEAD: {
                if (req.inLen > sizeof(s_cngIn) || req.outCap < req.inLen ||
                    req.ivOrInfoLen == 0 || req.ivOrInfoLen > sizeof(s_cngIv) ||
                    req.aadLen > sizeof(s_cngAad) || req.tagLen < 16u || !req.tagPtr) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (req.inLen > 0 && (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen))) return 0xC0000005ULL;
                if (!req.ivOrInfoPtr || !micant::km::smap::copyFromUser(s_cngIv, req.ivOrInfoPtr, req.ivOrInfoLen)) return 0xC0000005ULL;
                if (req.aadLen > 0 && (!req.aadPtr || !micant::km::smap::copyFromUser(s_cngAad, req.aadPtr, req.aadLen))) return 0xC0000005ULL;
                uint8_t tag16[16]{};
                st = cng.encryptAead(
                    callerPid, req.handle,
                    s_cngIv, req.ivOrInfoLen,
                    req.aadLen ? s_cngAad : nullptr, req.aadLen,
                    req.inLen ? s_cngIn : nullptr, req.inLen,
                    s_cngOut, tag16
                );
                if (st == 0) {
                    if (req.inLen > 0 && (!req.outPtr || !micant::km::smap::copyToUser(req.outPtr, s_cngOut, req.inLen))) return 0xC0000005ULL;
                    if (!micant::km::smap::copyToUser(req.tagPtr, tag16, 16u)) return 0xC0000005ULL;
                    req.outBytes = req.inLen;
                }
                break;
            }
            case micant::abi::MICA_CNG_OP_DECRYPT_AEAD: {
                if (req.inLen > sizeof(s_cngIn) || req.outCap < req.inLen ||
                    req.ivOrInfoLen == 0 || req.ivOrInfoLen > sizeof(s_cngIv) ||
                    req.aadLen > sizeof(s_cngAad) || req.tagLen < 16u || !req.tagPtr) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (req.inLen > 0 && (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen))) return 0xC0000005ULL;
                if (!req.ivOrInfoPtr || !micant::km::smap::copyFromUser(s_cngIv, req.ivOrInfoPtr, req.ivOrInfoLen)) return 0xC0000005ULL;
                if (req.aadLen > 0 && (!req.aadPtr || !micant::km::smap::copyFromUser(s_cngAad, req.aadPtr, req.aadLen))) return 0xC0000005ULL;
                uint8_t tag16[16]{};
                if (!micant::km::smap::copyFromUser(tag16, req.tagPtr, 16u)) return 0xC0000005ULL;
                st = cng.decryptAead(
                    callerPid, req.handle,
                    s_cngIv, req.ivOrInfoLen,
                    req.aadLen ? s_cngAad : nullptr, req.aadLen,
                    req.inLen ? s_cngIn : nullptr, req.inLen,
                    tag16, s_cngOut
                );
                if (st == 0) {
                    if (req.inLen > 0 && (!req.outPtr || !micant::km::smap::copyToUser(req.outPtr, s_cngOut, req.inLen))) return 0xC0000005ULL;
                    req.outBytes = req.inLen;
                } else if (req.inLen > 0 && req.outPtr) {
                    micant::km::cng_ci::secureZero(s_cngOut, req.inLen);
                    (void)micant::km::smap::copyToUser(req.outPtr, s_cngOut, req.inLen);
                }
                break;
            }
            case micant::abi::MICA_CNG_OP_PBKDF2: {
                if (req.inLen > sizeof(s_cngIn) || req.keyOrSaltLen > sizeof(s_cngKey) ||
                    req.outCap == 0 || req.outCap > 256u || !req.outPtr) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (req.inLen > 0 && (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen))) return 0xC0000005ULL;
                if (req.keyOrSaltLen > 0 && (!req.keyOrSaltPtr || !micant::km::smap::copyFromUser(s_cngKey, req.keyOrSaltPtr, req.keyOrSaltLen))) return 0xC0000005ULL;
                st = cng.derivePbkdf2(
                    req.inLen ? s_cngIn : nullptr, req.inLen,
                    req.keyOrSaltLen ? s_cngKey : nullptr, req.keyOrSaltLen,
                    req.auxParam, s_cngOut, req.outCap
                );
                micant::km::cng_ci::secureZero(s_cngIn, req.inLen);
                if (st == 0) {
                    if (!micant::km::smap::copyToUser(req.outPtr, s_cngOut, req.outCap)) return 0xC0000005ULL;
                    req.outBytes = req.outCap;
                }
                break;
            }
            case micant::abi::MICA_CNG_OP_HKDF: {
                if (req.inLen > sizeof(s_cngIn) || req.keyOrSaltLen > sizeof(s_cngKey) ||
                    req.ivOrInfoLen > sizeof(s_cngIv) || req.outCap == 0 || req.outCap > 256u || !req.outPtr) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (req.inLen > 0 && (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen))) return 0xC0000005ULL;
                if (req.keyOrSaltLen > 0 && (!req.keyOrSaltPtr || !micant::km::smap::copyFromUser(s_cngKey, req.keyOrSaltPtr, req.keyOrSaltLen))) return 0xC0000005ULL;
                if (req.ivOrInfoLen > 0 && (!req.ivOrInfoPtr || !micant::km::smap::copyFromUser(s_cngIv, req.ivOrInfoPtr, req.ivOrInfoLen))) return 0xC0000005ULL;
                st = cng.deriveHkdf(
                    req.keyOrSaltLen ? s_cngKey : nullptr, req.keyOrSaltLen,
                    req.inLen ? s_cngIn : nullptr, req.inLen,
                    req.ivOrInfoLen ? s_cngIv : nullptr, req.ivOrInfoLen,
                    s_cngOut, req.outCap
                );
                micant::km::cng_ci::secureZero(s_cngIn, req.inLen);
                if (st == 0) {
                    if (!micant::km::smap::copyToUser(req.outPtr, s_cngOut, req.outCap)) return 0xC0000005ULL;
                    req.outBytes = req.outCap;
                }
                break;
            }
            case micant::abi::MICA_CNG_OP_VERIFY_ED25519: {
                if (req.inLen > sizeof(s_cngIn) || req.keyOrSaltLen != 32u || req.ivOrInfoLen != 64u ||
                    !req.keyOrSaltPtr || !req.ivOrInfoPtr) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (req.inLen > 0 && (!req.inPtr || !micant::km::smap::copyFromUser(s_cngIn, req.inPtr, req.inLen))) return 0xC0000005ULL;
                if (!micant::km::smap::copyFromUser(s_cngKey, req.keyOrSaltPtr, 32u)) return 0xC0000005ULL;
                if (!micant::km::smap::copyFromUser(s_cngIv, req.ivOrInfoPtr, 64u)) return 0xC0000005ULL;
                st = cng.verifyEd25519Sig(s_cngIv, req.inLen ? s_cngIn : nullptr, req.inLen, s_cngKey);
                break;
            }
            case micant::abi::MICA_CNG_OP_GEN_RANDOM: {
                if (req.outCap == 0 || req.outCap > sizeof(s_cngOut) || !req.outPtr) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                st = cng.genRandom(s_cngOut, req.outCap);
                if (st == 0) {
                    if (!micant::km::smap::copyToUser(req.outPtr, s_cngOut, req.outCap)) return 0xC0000005ULL;
                    req.outBytes = req.outCap;
                }
                break;
            }
            case micant::abi::MICA_CNG_OP_QUERY_TELEMETRY: {
                if (!req.outPtr || req.outCap < sizeof(micant::abi::MicaCngCiTelemetry)) {
                    st = static_cast<int32_t>(0xC0000023u); break;
                }
                micant::abi::MicaCngCiTelemetry tel{};
                cng.queryTelemetry(tel);
                if (!micant::km::smap::copyToUser(req.outPtr, &tel, sizeof(tel))) return 0xC0000005ULL;
                req.outBytes = sizeof(tel);
                st = 0;
                break;
            }
            default:
                st = static_cast<int32_t>(0xC000000Du);
                break;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(static_cast<uint32_t>(st));
    }

    if (ssn == 0xF2) { // NtDpapiCertOpMica (arg1 = MicaDpapiCertOpReq*, SMAP Locked!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaDpapiCertOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.storeName[sizeof(req.storeName) - 1] = '\0';
        auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& cng = micant::km::cng_ci::BareMetalCngCiEngine::get();

        static uint8_t s_dpIn[4224]{};
        static uint8_t s_dpOut[4224]{};
        static uint8_t s_dpEnt[128]{};
        int32_t st = static_cast<int32_t>(0xC000000Du);

        switch (req.op) {
            case micant::abi::MICA_DPAPI_OP_PROTECT: {
                if (req.inLen == 0 || req.inLen > 4096u || !req.inPtr || req.entropyLen > sizeof(s_dpEnt)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (!micant::km::smap::copyFromUser(s_dpIn, req.inPtr, req.inLen)) return 0xC0000005ULL;
                if (req.entropyLen > 0 && (!req.entropyPtr || !micant::km::smap::copyFromUser(s_dpEnt, req.entropyPtr, req.entropyLen))) return 0xC0000005ULL;
                uint32_t cap = (req.outCap > sizeof(s_dpOut)) ? static_cast<uint32_t>(sizeof(s_dpOut)) : req.outCap;
                uint32_t outLen = 0;
                st = cng.dpapiProtect(
                    callerPid, req.flags, s_dpIn, req.inLen,
                    req.entropyLen ? s_dpEnt : nullptr, req.entropyLen,
                    req.outPtr ? s_dpOut : nullptr, cap, outLen
                );
                micant::km::cng_ci::secureZero(s_dpIn, req.inLen);
                micant::km::cng_ci::secureZero(s_dpEnt, req.entropyLen);
                req.outLen = outLen;
                if (st == 0 && outLen > 0) {
                    if (!req.outPtr || !micant::km::smap::copyToUser(req.outPtr, s_dpOut, outLen)) return 0xC0000005ULL;
                }
                break;
            }
            case micant::abi::MICA_DPAPI_OP_UNPROTECT: {
                if (req.inLen == 0 || req.inLen > sizeof(s_dpIn) || !req.inPtr || req.entropyLen > sizeof(s_dpEnt)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (!micant::km::smap::copyFromUser(s_dpIn, req.inPtr, req.inLen)) return 0xC0000005ULL;
                if (req.entropyLen > 0 && (!req.entropyPtr || !micant::km::smap::copyFromUser(s_dpEnt, req.entropyPtr, req.entropyLen))) return 0xC0000005ULL;
                uint32_t cap = (req.outCap > sizeof(s_dpOut)) ? static_cast<uint32_t>(sizeof(s_dpOut)) : req.outCap;
                uint32_t outLen = 0;
                st = cng.dpapiUnprotect(
                    callerPid, s_dpIn, req.inLen,
                    req.entropyLen ? s_dpEnt : nullptr, req.entropyLen,
                    req.outPtr ? s_dpOut : nullptr, cap, outLen
                );
                micant::km::cng_ci::secureZero(s_dpEnt, req.entropyLen);
                req.outLen = outLen;
                if (st == 0 && outLen > 0) {
                    if (!req.outPtr || !micant::km::smap::copyToUser(req.outPtr, s_dpOut, outLen)) return 0xC0000005ULL;
                    micant::km::cng_ci::secureZero(s_dpOut, outLen);
                }
                break;
            }
            case micant::abi::MICA_CERT_OP_OPEN_STORE: {
                uint64_t h = 0;
                st = cng.certOpenStore(callerPid, req.storeName, h);
                req.handle = h;
                break;
            }
            case micant::abi::MICA_CERT_OP_CLOSE_STORE: {
                st = cng.certCloseStore(callerPid, req.handle);
                break;
            }
            case micant::abi::MICA_CERT_OP_ENUM: {
                if (!req.outPtr || req.outCap < sizeof(micant::abi::MicaCertInfo)) {
                    st = static_cast<int32_t>(0xC0000023u); break;
                }
                micant::abi::MicaCertInfo ci{};
                st = cng.certEnum(callerPid, req.handle, req.index, ci);
                if (st == 0) {
                    if (!micant::km::smap::copyToUser(req.outPtr, &ci, sizeof(ci))) return 0xC0000005ULL;
                    req.outLen = sizeof(ci);
                }
                break;
            }
            case micant::abi::MICA_CERT_OP_FIND_THUMBPRINT: {
                if (!req.inPtr || req.inLen != 32u || !req.outPtr || req.outCap < sizeof(micant::abi::MicaCertInfo)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                uint8_t thumb[32]{};
                if (!micant::km::smap::copyFromUser(thumb, req.inPtr, 32u)) return 0xC0000005ULL;
                micant::abi::MicaCertInfo ci{};
                st = cng.certFindByThumbprint(callerPid, req.handle, thumb, ci);
                if (st == 0) {
                    if (!micant::km::smap::copyToUser(req.outPtr, &ci, sizeof(ci))) return 0xC0000005ULL;
                    req.outLen = sizeof(ci);
                }
                break;
            }
            case micant::abi::MICA_CERT_OP_FIND_SUBJECT: {
                if (!req.inPtr || req.inLen == 0 || req.inLen >= 64u || !req.outPtr || req.outCap < sizeof(micant::abi::MicaCertInfo)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                char subj[64]{};
                if (!micant::km::smap::copyFromUser(subj, req.inPtr, req.inLen)) return 0xC0000005ULL;
                subj[req.inLen] = '\0';
                micant::abi::MicaCertInfo ci{};
                st = cng.certFindBySubject(callerPid, req.handle, subj, ci);
                if (st == 0) {
                    if (!micant::km::smap::copyToUser(req.outPtr, &ci, sizeof(ci))) return 0xC0000005ULL;
                    req.outLen = sizeof(ci);
                }
                break;
            }
            case micant::abi::MICA_CERT_OP_VERIFY_CHAIN: {
                uint32_t verified = 0;
                st = cng.certVerifyChain(req.index, verified);
                req.verifiedOut = verified;
                break;
            }
            case micant::abi::MICA_CERT_OP_ADD_CERT: {
                if (!req.inPtr || req.inLen < sizeof(micant::abi::MicaCertInfo)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                micant::abi::MicaCertInfo inCi{};
                if (!micant::km::smap::copyFromUser(&inCi, req.inPtr, sizeof(inCi))) return 0xC0000005ULL;
                inCi.subject[sizeof(inCi.subject) - 1] = '\0';
                inCi.issuer[sizeof(inCi.issuer) - 1]   = '\0';
                uint32_t newId = 0;
                st = cng.certAdd(callerPid, req.handle, inCi, newId);
                req.index = newId;
                break;
            }
            default:
                st = static_cast<int32_t>(0xC000000Du);
                break;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(static_cast<uint32_t>(st));
    }

    if (ssn == 0xF3) { // NtCodeIntegrityOpMica (arg1 = MicaCiOpReq*, SMAP Locked!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCiOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.imagePath[sizeof(req.imagePath) - 1] = '\0';
        req.sigPath[sizeof(req.sigPath) - 1]     = '\0';
        auto& mp  = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& cng = micant::km::cng_ci::BareMetalCngCiEngine::get();

        static uint8_t s_ciBuf[4096]{};
        static uint8_t s_ciSig[256]{};
        int32_t st = static_cast<int32_t>(0xC000000Du);

        switch (req.op) {
            case micant::abi::MICA_CI_OP_VALIDATE_FILE: {
                if (!req.outPtr || req.outCap < sizeof(micant::abi::MicaCiValidateResult)) {
                    st = static_cast<int32_t>(0xC0000023u); break;
                }
                micant::abi::MicaCiValidateResult res{};
                st = cng.ciValidateFile(req.imagePath, req.sigPath, res);
                if (!micant::km::smap::copyToUser(req.outPtr, &res, sizeof(res))) return 0xC0000005ULL;
                break;
            }
            case micant::abi::MICA_CI_OP_VALIDATE_BUFFER: {
                if (req.inLen == 0 || req.inLen > sizeof(s_ciBuf) || req.sigLen > sizeof(s_ciSig) ||
                    !req.inPtr || !req.outPtr || req.outCap < sizeof(micant::abi::MicaCiValidateResult)) {
                    st = static_cast<int32_t>(0xC000000Du); break;
                }
                if (!micant::km::smap::copyFromUser(s_ciBuf, req.inPtr, req.inLen)) return 0xC0000005ULL;
                if (req.sigLen > 0 && (!req.sigPtr || !micant::km::smap::copyFromUser(s_ciSig, req.sigPtr, req.sigLen))) return 0xC0000005ULL;
                micant::abi::MicaCiValidateResult res{};
                st = cng.ciValidateBuffer(s_ciBuf, req.inLen, req.sigLen ? s_ciSig : nullptr, req.sigLen, res);
                if (!micant::km::smap::copyToUser(req.outPtr, &res, sizeof(res))) return 0xC0000005ULL;
                break;
            }
            case micant::abi::MICA_CI_OP_GET_POLICY: {
                req.policyOut = cng.ciGetPolicy();
                st = 0;
                break;
            }
            case micant::abi::MICA_CI_OP_SET_POLICY: {
                if (!micant::km::srm_baremetal::BareMetalSecurityMonitor::get().seSinglePrivilegeCheck(
                        callerPid, micant::abi::MICA_SE_LOAD_DRIVER_PRIVILEGE)) {
                    st = static_cast<int32_t>(0xC0000061u);
                } else {
                    st = cng.ciSetPolicy(req.flags);
                    req.policyOut = cng.ciGetPolicy();
                }
                break;
            }
            case micant::abi::MICA_CI_OP_QUERY_TELEMETRY: {
                if (!req.outPtr || req.outCap < sizeof(micant::abi::MicaCngCiTelemetry)) {
                    st = static_cast<int32_t>(0xC0000023u); break;
                }
                micant::abi::MicaCngCiTelemetry tel{};
                cng.queryTelemetry(tel);
                if (!micant::km::smap::copyToUser(req.outPtr, &tel, sizeof(tel))) return 0xC0000005ULL;
                st = 0;
                break;
            }
            default:
                st = static_cast<int32_t>(0xC000000Du);
                break;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(static_cast<uint32_t>(st));
    }

    if (ssn == 0xF4) { // NtQueryScalingCompatTelemetry (arg1 = MicaScalingCompatTelemetry*, arg2 = len, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaScalingCompatTelemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& mp     = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& smp    = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();
        micant::abi::MicaScalingCompatTelemetry tel{};
        tel.maxProcs            = static_cast<uint32_t>(micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS);
        tel.maxPebLdrModules    = micant::abi::MICA_PEB_LDR_MAX_MODULES;
        tel.maxLowExeBytes      = static_cast<uint32_t>(micant::km::ps_baremetal::PROC_IMAGE_SIZE);
        tel.maxLargeExeBytes    = static_cast<uint32_t>(micant::km::ps_baremetal::PROC_LARGE_IMAGE_SIZE);
        tel.maxDllArenaBytes    = static_cast<uint32_t>(micant::km::ps_baremetal::PROC_DLL_SIZE);
        tel.apiSetVersion       = micant::abi::MICA_APISET_SCHEMA_VERSION_6;
        tel.apiSetContractCount = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.apiSetResolvesTotal = micant::km::pe_baremetal::BareMetalPeLoader::getApiSetResolvesTotal();
        tel.largeExeLoadsTotal  = mp.getTotalLargeExeLoads();
        tel.activeProcesses     = mp.getActiveProcessCount();
        tel.sysThreadsCreated   = smp.getSysThreadsCreated();
        tel.sysThreadsCompleted = smp.getSysThreadsCompleted();
        tel.sysThreadsActive    = smp.getSysThreadsActive();
        tel.lookasideAllocs     = sysLdr.getLookasideAllocs();
        tel.lookasideFrees      = sysLdr.getLookasideFrees();
        tel.mdlsAllocated       = sysLdr.getMdlsAllocated();
        tel.mdlsFreed           = sysLdr.getMdlsFreed();
        tel.wdkExportCount      = 174u;
        tel.contextStructSize   = static_cast<uint32_t>(sizeof(micant::abi::MicaContext64));
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0xF5) { // NtQueryWow64Telemetry (arg1 = MicaWow64Telemetry*, arg2 = len, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWow64Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaWow64Telemetry tel{};
        micant::km::wow64_baremetal::BareMetalWow64Counters::get().snapshot(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0xF6) { // NtWow64MemoryControl (arg1 = MicaWow64MemReq*, arg2 = len, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWow64MemReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaWow64MemReq kReq{};
        if (!micant::km::smap::copyFromUser(&kReq, arg1, sizeof(kReq))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        bool ok = mp.handleWow64MemoryControl(ntfs, curPid, kReq);
        if (!micant::km::smap::copyToUser(arg1, &kReq, sizeof(kReq))) return 0xC0000005ULL;
        return ok ? 0ULL : 0xC0000001ULL;
    }

    if (ssn == 0xF7) { // NtWow64FsRedirControl (arg1 = action, arg2 = newVal, arg3 = uint64_t* outPrev, SMAP Locked!)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t action = static_cast<uint32_t>(arg1);
        uint64_t prevVal = 0ULL;
        if (action == 0u) {
            prevVal = mp.getWow64FsRedirDisabled(curPid) ? 1ULL : 0ULL;
        } else if (action == 1u || action == 2u) {
            bool prev = false;
            bool nextDisabled = (action == 1u) ? true : (arg2 != 0ULL);
            if (!mp.setWow64FsRedirDisabled(curPid, nextDisabled, prev)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            prevVal = prev ? 1ULL : 0ULL;
        } else {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        if (arg3 != 0ULL && !micant::km::smap::copyToUser(arg3, &prevVal, sizeof(prevVal))) {
            return 0xC0000005ULL;
        }
        return 0ULL;
    }

    if (ssn == 0xF8) { // NtQueryMtThreadTelemetry (Milestone 66: Multi-Core SMP Threading & 166-Export WDK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMtThreadTelemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaMtThreadTelemetry tel{};
        HalpFillMtThreadTelemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }


    if (ssn == 0xFD) { // NtQuerySysInfo69Telemetry (Milestone 69, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSysInfo69Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaSysInfo69Telemetry tel{};
        HalpFillSysInfo69Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0xFE) { // NtScmOpMica (Milestone 70, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaScmOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaScmOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        micant::abi::MicaScmServiceRecord kEnum[32]{};
        uint32_t enumCap = 0u;
        if (req.op == micant::abi::MICA_SCM_OP_ENUM_SERVICES_EX && req.userBufVa != 0ULL &&
            req.userBufBytes >= sizeof(micant::abi::MicaScmServiceRecord)) {
            enumCap = req.userBufBytes / static_cast<uint32_t>(sizeof(micant::abi::MicaScmServiceRecord));
            if (enumCap > 32u) enumCap = 32u;
        }
        uint32_t st = micant::km::scm_baremetal::BareMetalScmEngine::get().executeOp(
            callerPid, req, (enumCap > 0u) ? kEnum : nullptr, enumCap);
        if (st == 0u && enumCap > 0u && req.outCount > 0u) {
            uint32_t copyN = (req.outCount < enumCap) ? req.outCount : enumCap;
            if (!micant::km::smap::copyToUser(req.userBufVa, kEnum, copyN * sizeof(micant::abi::MicaScmServiceRecord))) {
                return 0xC0000005ULL;
            }
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0xFF) { // NtQueryDiag70Telemetry (Milestone 70, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDiag70Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& sl = micant::km::sys_loader::BareMetalSysDriverLoader::get();
        micant::abi::MicaDiag70Telemetry tel{};
        micant::km::scm_baremetal::BareMetalScmEngine::get().fillTelemetry(
            sl.getBugCheckCallbacksRegistered(), sl.getBugCheckCallbacksActive(),
            sl.getWdkDiagCalls(), 208u, tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x100) { // NtQueryProcEnv71Telemetry (Milestone 71, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaProcEnv71Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaProcEnv71Telemetry tel{};
        HalpFillProcEnv71Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x101) { // NtEventLogOpMica (Milestone 72, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaEventLogOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaEventLogOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.channelName[sizeof(req.channelName) - 1] = '\0';
        req.sourceName[sizeof(req.sourceName) - 1]   = '\0';
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        micant::abi::MicaEventLogRecord kRecs[8]{};
        uint32_t recCap = 0u;
        micant::abi::MicaDdkGuid kGuid{};
        char kChans[4][48]{};
        if (req.op == micant::abi::MICA_EVTLOG_OP_REPORT_EVENT) {
            if (req.userBufVa == 0ULL || req.userBufBytes < sizeof(micant::abi::MicaEventLogRecord)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            if (!micant::km::smap::copyFromUser(&kRecs[0], req.userBufVa, sizeof(micant::abi::MicaEventLogRecord))) {
                return 0xC0000005ULL;
            }
            kRecs[0].sourceName[sizeof(kRecs[0].sourceName) - 1] = '\0';
            kRecs[0].message[sizeof(kRecs[0].message) - 1]       = '\0';
            recCap = 1u;
        } else if (req.op == micant::abi::MICA_EVTLOG_OP_READ_EVENT && req.userBufVa != 0ULL &&
                   req.userBufBytes >= sizeof(micant::abi::MicaEventLogRecord)) {
            recCap = req.userBufBytes / static_cast<uint32_t>(sizeof(micant::abi::MicaEventLogRecord));
            if (recCap > 8u) recCap = 8u;
        }
        uint32_t st = micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().executeOp(
            callerPid, req,
            (recCap > 0u) ? kRecs : nullptr, recCap,
            (req.op == micant::abi::MICA_EVTLOG_OP_UUID_CREATE) ? &kGuid : nullptr,
            (req.op == micant::abi::MICA_EVTLOG_OP_ENUM_CHANNELS) ? kChans : nullptr, 4u
        );
        if (st == 0u && req.op == micant::abi::MICA_EVTLOG_OP_READ_EVENT && recCap > 0u && req.outCount > 0u) {
            uint32_t copyN = (req.outCount < recCap) ? req.outCount : recCap;
            if (!micant::km::smap::copyToUser(req.userBufVa, kRecs, copyN * sizeof(micant::abi::MicaEventLogRecord))) {
                return 0xC0000005ULL;
            }
        } else if (st == 0u && req.op == micant::abi::MICA_EVTLOG_OP_UUID_CREATE && req.userBufVa != 0ULL &&
                   req.userBufBytes >= sizeof(micant::abi::MicaDdkGuid)) {
            if (!micant::km::smap::copyToUser(req.userBufVa, &kGuid, sizeof(kGuid))) return 0xC0000005ULL;
        } else if (st == 0u && req.op == micant::abi::MICA_EVTLOG_OP_ENUM_CHANNELS && req.userBufVa != 0ULL &&
                   req.userBufBytes >= 48u) {
            uint32_t capCh = req.userBufBytes / 48u;
            if (capCh > 4u) capCh = 4u;
            if (capCh > req.outCount) capCh = req.outCount;
            if (capCh > 0u && !micant::km::smap::copyToUser(req.userBufVa, kChans, capCh * 48u)) {
                return 0xC0000005ULL;
            }
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x102) { // NtQueryRpcEvt72Telemetry (Milestone 72, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRpcEvt72Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaRpcEvt72Telemetry tel{};
        HalpFillRpcEvt72Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x103) { // NtSspiOpMica (Milestone 73, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSspiOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaSspiOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.packageName[sizeof(req.packageName) - 1]     = '\0';
        req.principalName[sizeof(req.principalName) - 1] = '\0';
        req.targetName[sizeof(req.targetName) - 1]       = '\0';
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        uint8_t kIn[1024]{}, kAux[64]{}, kOut[1024]{};
        uint32_t inLen  = (req.inBufBytes  <= sizeof(kIn))  ? req.inBufBytes  : static_cast<uint32_t>(sizeof(kIn));
        uint32_t auxCap = (req.auxBufBytes <= sizeof(kAux)) ? req.auxBufBytes : static_cast<uint32_t>(sizeof(kAux));
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        if (req.inBufVa != 0ULL && inLen > 0u) {
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, inLen)) return 0xC0000005ULL;
        }
        if (req.auxBufVa != 0ULL && auxCap > 0u &&
            (req.op == micant::abi::MICA_SSPI_OP_VERIFY_SIG || req.op == micant::abi::MICA_SSPI_OP_DECRYPT_MSG)) {
            if (!micant::km::smap::copyFromUser(kAux, req.auxBufVa, auxCap)) return 0xC0000005ULL;
        }
        uint32_t st = micant::km::sspi_baremetal::BareMetalSspiEngine::get().executeOp(
            callerPid, req,
            (req.inBufVa != 0ULL)  ? kIn  : nullptr, inLen,
            (req.auxBufVa != 0ULL) ? kAux : nullptr, auxCap,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap
        );
        if (req.outBufVa != 0ULL && req.outBufBytes > 0u && req.outBufBytes <= outCap &&
            (req.outSecStatus == micant::abi::MICA_SEC_E_OK || req.outSecStatus == micant::abi::MICA_SEC_I_CONTINUE_NEEDED)) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, req.outBufBytes)) return 0xC0000005ULL;
        }
        if (req.auxBufVa != 0ULL && req.outAuxBytes > 0u && req.outAuxBytes <= auxCap &&
            req.outSecStatus == micant::abi::MICA_SEC_E_OK) {
            if (!micant::km::smap::copyToUser(req.auxBufVa, kAux, req.outAuxBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x104) { // NtQuerySspiOle73Telemetry (Milestone 73, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSspiOle73Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaSspiOle73Telemetry tel{};
        HalpFillSspiOle73Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }


    if (ssn == 0x105) { // NtQueryKernelScale74Telemetry (Milestone 74, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKernelScale74Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaKernelScale74Telemetry tel{};
        HalpFillKernelScale74Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x106) { // NtNetWtsOpMica (Milestone 75, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNetWtsOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaNetWtsOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1]   = '\0';
        req.text1[sizeof(req.text1) - 1] = '\0';
        req.text2[sizeof(req.text2) - 1] = '\0';
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        uint8_t kOut[2048]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteNetWtsOp75(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x107) { // NtQueryNetWts75Telemetry (Milestone 75, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNetWts75Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaNetWts75Telemetry tel{};
        HalpFillNetWts75Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x108) { // NtPnpPowerOpMica (Milestone 76, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaPnpPwrOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaPnpPwrOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        uint8_t kOut[4096]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecutePnpPwrOp76(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x109) { // NtQueryPnpPwr76Telemetry (Milestone 76, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaPnpPwr76Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaPnpPwr76Telemetry tel{};
        HalpFillPnpPwr76Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x10A) { // NtDnsTrustOpMica (Milestone 77, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDnsTrustOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDnsTrustOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1]   = '\0';
        req.extra[sizeof(req.extra) - 1] = '\0';
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        uint8_t kOut[4096]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteDnsTrustOp77(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x10B) { // NtQueryDnsTrust77Telemetry (Milestone 77, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDnsTrust77Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDnsTrust77Telemetry tel{};
        HalpFillDnsTrust77Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x10C) { // NtComRuntimeOpMica (Milestone 78, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaComRtOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaComRtOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.classId[sizeof(req.classId) - 1] = '\0';
        req.extra[sizeof(req.extra) - 1]     = '\0';
        uint32_t callerPid = 4u;
        if (const auto* cp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess()) {
            callerPid = cp->pid;
        }
        uint8_t kOut[4096]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteComRtOp78(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x10D) { // NtQueryComRt78Telemetry (Milestone 78, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaComRt78Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaComRt78Telemetry tel{};
        HalpFillComRt78Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x10E) { // NtDwmDxgiOpMica (Milestone 79, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDwmDxgiOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDwmDxgiOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint8_t kOut[512]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteDwmDxgiOp79(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x10F) { // NtQueryDwmDxgi79Telemetry (Milestone 79, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDwmDxgi79Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDwmDxgi79Telemetry tel{};
        HalpFillDwmDxgi79Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x110) { // NtD3dD2dOpMica (Milestone 80, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dD2dOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dD2dOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteD3dD2dOp80(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x111) { // NtQueryD3dD2d80Telemetry (Milestone 80, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dD2d80Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dD2d80Telemetry tel{};
        HalpFillD3dD2d80Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x112) { // NtD3d12DWriteOpMica (Milestone 81, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3d12DWriteOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3d12DWriteOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteD3d12DWriteOp81(callerPid, false, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x113) { // NtQueryD3d12DWrite81Telemetry (Milestone 81, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3d12DWrite81Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3d12DWrite81Telemetry tel{};
        HalpFillD3d12DWrite81Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x114) { // NtKtmWnfKspOpMica (Milestone 82, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKtmWnfKspOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaKtmWnfKspOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1]     = '\0';
        req.subKey[sizeof(req.subKey) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[512]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[512]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteKtmWnfKspOp82(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        micant::km::cng_ci::secureZero(kIn, sizeof(kIn));
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) {
                micant::km::cng_ci::secureZero(kOut, sizeof(kOut));
                return 0xC0000005ULL;
            }
        }
        micant::km::cng_ci::secureZero(kOut, sizeof(kOut));
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x115) { // NtQueryKtmWnfKsp82Telemetry (Milestone 82, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKtmWnfKsp82Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaKtmWnfKsp82Telemetry tel{};
        HalpFillKtmWnfKsp82Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x116) { // NtIoRingVmThemeOpMica (Milestone 83, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoRingVmThemeOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaIoRingVmThemeOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.className[sizeof(req.className) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[256]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        UserCopyCtx83 ucopy{
            nullptr,
            [](void*, void* kDst, uint64_t uSrcVa, size_t len) noexcept -> bool {
                return micant::km::smap::copyFromUser(kDst, uSrcVa, len);
            },
            [](void*, uint64_t uDstVa, const void* kSrc, size_t len) noexcept -> bool {
                return micant::km::smap::copyToUser(uDstVa, kSrc, len);
            }
        };
        uint32_t st = HalpExecuteIoRingVmThemeOp83(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes,
            ucopy
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x117) { // NtQueryIoRingVmTheme83Telemetry (Milestone 83, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoRingVmTheme83Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaIoRingVmTheme83Telemetry tel{};
        HalpFillIoRingVmTheme83Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x118) { // NtCfgHidAuthzPdhOpMica (Milestone 84, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCfgHidAuthzPdhOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaCfgHidAuthzPdhOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.pathA[sizeof(req.pathA) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[512]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[512]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteCfgHidAuthzPdhOp84(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x119) { // NtQueryCfgHidAuthzPdh84Telemetry (Milestone 84, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCfgHidAuthzPdh84Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaCfgHidAuthzPdh84Telemetry tel{};
        HalpFillCfgHidAuthzPdh84Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x11A) { // NtWinInetAvrtImmMsImgOpMica (Milestone 85, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWinInetAvrtImmMsImgOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[512]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[512]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteM85Op(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x11B) { // NtQueryM85Telemetry (Milestone 85, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM85Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM85Telemetry tel{};
        HalpFillM85Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x11C) { // NtCabMprXInputDsoundOpMica (Milestone 86, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCabMprXInputDsoundOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaCabMprXInputDsoundOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[1024]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[1024]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteM86Op(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x11D) { // NtQueryM86Telemetry (Milestone 86, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM86Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM86Telemetry tel{};
        HalpFillM86Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x11E) { // NtPropWerCryptAccOpMica (Milestone 87, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaPropWerCryptAccOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaPropWerCryptAccOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[256]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteM87Op(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x11F) { // NtQueryM87Telemetry (Milestone 87, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM87Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM87Telemetry tel{};
        HalpFillM87Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x120) { // NtNetWlanBthOpMica (Milestone 88, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNetWlanBthOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaNetWlanBthOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteM88Op(
            callerPid, false, req,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x121) { // NtQueryM88Telemetry (Milestone 88, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM88Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM88Telemetry tel{};
        HalpFillM88Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x122) { // NtHttpUrlCredScardOpMica (Milestone 89, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHttpUrlCredScardOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaHttpUrlCredScardOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[256]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteM89Op(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x123) { // NtQueryM89Telemetry (Milestone 89, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM89Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM89Telemetry tel{};
        HalpFillM89Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x124) { // NtRasNormCmsVhdOpMica (Milestone 90, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRasNormCmsVhdOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaRasNormCmsVhdOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint8_t kIn[256]{};
        uint32_t inBytes = 0u;
        if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
            if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (!micant::km::smap::copyFromUser(kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
            inBytes = req.inBufBytes;
        }
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteM90Op(
            callerPid, false, req,
            (inBytes > 0u) ? kIn : nullptr, inBytes,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
        );
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!micant::km::smap::copyToUser(req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x125) { // NtQueryM90Telemetry (Milestone 90, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM90Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM90Telemetry tel{};
        HalpFillM90Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x126) { // NtGlD3d9DiImgOpMica (Milestone 91, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaGlD3d9DiImgOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaGlD3d9DiImgOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.textA[sizeof(req.textA) - 1] = '\0';
        req.textB[sizeof(req.textB) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM91Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x127) { // NtQueryM91Telemetry (Milestone 91, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM91Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM91Telemetry tel{};
        HalpFillM91Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x128) { // NtMfMsiTapiSnmpOpMica (Milestone 92, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMfMsiTapiSnmpOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaMfMsiTapiSnmpOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1]   = '\0';
        req.extra[sizeof(req.extra) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM92Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x129) { // NtQueryM92Telemetry (Milestone 92, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM92Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM92Telemetry tel{};
        HalpFillM92Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x12A) { // NtD3dcXmlFltWfpOpMica (Milestone 93, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dcXmlFltWfpOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dcXmlFltWfpOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1]   = '\0';
        req.extra[sizeof(req.extra) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM93Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x12B) { // NtQueryM93Telemetry (Milestone 93, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM93Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM93Telemetry tel{};
        HalpFillM93Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x12C) { // NtXa2LdapOdbcWusbOpMica (Milestone 94, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaXa2LdapOdbcWusbOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM94Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x12D) { // NtQueryM94Telemetry (Milestone 94, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM94Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM94Telemetry tel{};
        HalpFillM94Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x12E) { // NtAcmGluD3d10ClfsOpMica (Milestone 95, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAcmGluD3d10ClfsOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM95Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x12F) { // NtQueryM95Telemetry (Milestone 95, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM95Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM95Telemetry tel{};
        HalpFillM95Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x130) { // NtUspVfwNtdsLzOpMica (Milestone 96, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUspVfwNtdsLzOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaUspVfwNtdsLzOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM96Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x131) { // NtQueryM96Telemetry (Milestone 96, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM96Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM96Telemetry tel{};
        HalpFillM96Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x132) { // NtRmSlcSfcSensOpMica (Milestone 97, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRmSlcSfcSensOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaRmSlcSfcSensOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM97Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x133) { // NtQueryM97Telemetry (Milestone 97, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM97Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM97Telemetry tel{};
        HalpFillM97Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x134) { // NtEseTdhDxvaWicOpMica (Milestone 98, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaEseTdhDxvaWicOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaEseTdhDxvaWicOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM98Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x135) { // NtQueryM98Telemetry (Milestone 98, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM98Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM98Telemetry tel{};
        HalpFillM98Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x136) { // NtGdipCuiT2eFrepOpMica (Milestone 99, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaGdipCuiT2eFrepOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaGdipCuiT2eFrepOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM99Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x137) { // NtQueryM99Telemetry (Milestone 99, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM99Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM99Telemetry tel{};
        HalpFillM99Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x138) { // NtOleRtMgmtSrOpMica (Milestone 100 CENTURY SEAL, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaOleRtMgmtSrOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaOleRtMgmtSrOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM100Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x139) { // NtQueryM100Telemetry (Milestone 100 CENTURY SEAL, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM100Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM100Telemetry tel{};
        HalpFillM100Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x13A) { // NtTbsWscDavCscOpMica (Milestone 101, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaTbsWscDavCscOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaTbsWscDavCscOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM101Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x13B) { // NtQueryM101Telemetry (Milestone 101, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM101Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM101Telemetry tel{};
        HalpFillM101Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x13C) { // NtNdevLperfOdbccPtOpMica (Milestone 102, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNdevLperfOdbccPtOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaNdevLperfOdbccPtOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM102Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x13D) { // NtQueryM102Telemetry (Milestone 102, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM102Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM102Telemetry tel{};
        HalpFillM102Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x13E) { // NtDmoDdDcDciOpMica (Milestone 103, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDmoDdDcDciOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDmoDdDcDciOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM103Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x13F) { // NtQueryM103Telemetry (Milestone 103, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM103Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM103Telemetry tel{};
        HalpFillM103Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x140) { // NtHlinkIcmTxfGpOpMica (Milestone 104, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHlinkIcmTxfGpOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaHlinkIcmTxfGpOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM104Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x141) { // NtQueryM104Telemetry (Milestone 104, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM104Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM104Telemetry tel{};
        HalpFillM104Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x142) { // NtAviShfUrlRasOpMica (Milestone 105, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAviShfUrlRasOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaAviShfUrlRasOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM105Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x143) { // NtQueryM105Telemetry (Milestone 105, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM105Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM105Telemetry tel{};
        HalpFillM105Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x144) { // NtScMqQosNdfOpMica (Milestone 106, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaScMqQosNdfOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaScMqQosNdfOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM106Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x145) { // NtQueryM106Telemetry (Milestone 106, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM106Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM106Telemetry tel{};
        HalpFillM106Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x146) { // NtAclAdsClusTcOpMica (Milestone 107, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAclAdsClusTcOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaAclAdsClusTcOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM107Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x147) { // NtQueryM107Telemetry (Milestone 107, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM107Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM107Telemetry tel{};
        HalpFillM107Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x148) { // NtWsCpsWskMfrwOpMica (Milestone 108, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWsCpsWskMfrwOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaWsCpsWskMfrwOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM108Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x149) { // NtQueryM108Telemetry (Milestone 108, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM108Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM108Telemetry tel{};
        HalpFillM108Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x14A) { // NtWdsEvrP2pSchOpMica (Milestone 109, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWdsEvrP2pSchOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaWdsEvrP2pSchOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM109Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x14B) { // NtQueryM109Telemetry (Milestone 109, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM109Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM109Telemetry tel{};
        HalpFillM109Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x14C) { // NtMfLanStiSamOpMica (Milestone 110 LANDMARK 512 WDK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMfLanStiSamOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaMfLanStiSamOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM110Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x14D) { // NtQueryM110Telemetry (Milestone 110 LANDMARK 512 WDK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM110Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM110Telemetry tel{};
        HalpFillM110Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x14E) { // NtP2pgMprDpDh6OpMica (Milestone 111, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaP2pgMprDpDh6OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaP2pgMprDpDh6OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM111Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x14F) { // NtQueryM111Telemetry (Milestone 111, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM111Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM111Telemetry tel{};
        HalpFillM111Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x150) { // NtKsDbgAviRnsOpMica (Milestone 112, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKsDbgAviRnsOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaKsDbgAviRnsOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM112Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x151) { // NtQueryM112Telemetry (Milestone 112, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM112Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM112Telemetry tel{};
        HalpFillM112Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x152) { // NtRtmPatMapiXi9OpMica (Milestone 113, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRtmPatMapiXi9OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaRtmPatMapiXi9OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM113Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x153) { // NtQueryM113Telemetry (Milestone 113, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM113Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM113Telemetry tel{};
        HalpFillM113Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x154) { // NtXa8D3dc43Xi3SspiOpMica (Milestone 114 LANDMARK #170 Known DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaXa8D3dc43Xi3SspiOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM114Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x155) { // NtQueryM114Telemetry (Milestone 114 LANDMARK #170 Known DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM114Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM114Telemetry tel{};
        HalpFillM114Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x156) { // NtMiUiaDiQtzOpMica (Milestone 115, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMiUiaDiQtzOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaMiUiaDiQtzOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM115Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x157) { // NtQueryM115Telemetry (Milestone 115, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM115Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM115Telemetry tel{};
        HalpFillM115Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x158) { // NtDxofCspD3dc46Xi2OpMica (Milestone 116, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDxofCspD3dc46Xi2OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM116Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x159) { // NtQueryM116Telemetry (Milestone 116, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM116Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM116Telemetry tel{};
        HalpFillM116Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x15A) { // NtD3dc42Xi1SfcCatOpMica (Milestone 117 DOUBLE LANDMARK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc42Xi1SfcCatOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM117Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x15B) { // NtQueryM117Telemetry (Milestone 117 DOUBLE LANDMARK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM117Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM117Telemetry tel{};
        HalpFillM117Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x15C) { // NtD3dc41DpnetNtdsbWmiOpMica (Milestone 118 LANDMARK 201 API-Sets, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM118Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x15D) { // NtQueryM118Telemetry (Milestone 118 LANDMARK 201 API-Sets, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM118Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM118Telemetry tel{};
        HalpFillM118Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x15E) { // NtD3dc40DsuiRichBcpOpMica (Milestone 119 LANDMARK #190 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc40DsuiRichBcpOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM119Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x15F) { // NtQueryM119Telemetry (Milestone 119 LANDMARK #190 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM119Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM119Telemetry tel{};
        HalpFillM119Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x160) { // NtD3dc39IcmpVssIpropOpMica (Milestone 120, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc39IcmpVssIpropOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM120Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x161) { // NtQueryM120Telemetry (Milestone 120, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM120Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM120Telemetry tel{};
        HalpFillM120Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x162) { // NtD3dc38D3dx9PstMsftOpMica (Milestone 121 MEGA LANDMARK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc38D3dx9PstMsftOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM121Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x163) { // NtQueryM121Telemetry (Milestone 121 MEGA LANDMARK, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM121Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM121Telemetry tel{};
        HalpFillM121Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x164) { // NtD3dc37Dx942HcsHcnOpMica (Milestone 122 DOUBLE-CENTURY, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc37Dx942HcsHcnOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM122Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x165) { // NtQueryM122Telemetry (Milestone 122 DOUBLE-CENTURY, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM122Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM122Telemetry tel{};
        HalpFillM122Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x166) { // NtDx941HcsStWhpWebAuthnOpMica (Milestone 123, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM123Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x167) { // NtQueryM123Telemetry (Milestone 123, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM123Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM123Telemetry tel{};
        HalpFillM123Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x168) { // NtDx940WhveDrmDismOpMica (Milestone 124 LANDMARK #210 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx940WhveDrmDismOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDx940WhveDrmDismOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM124Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x169) { // NtQueryM124Telemetry (Milestone 124 LANDMARK #210 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM124Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM124Telemetry tel{};
        HalpFillM124Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x16A) { // NtDx939WslXapoX3dOpMica (Milestone 125 214 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx939WslXapoX3dOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDx939WslXapoX3dOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM125Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x16B) { // NtQueryM125Telemetry (Milestone 125 214 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM125Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM125Telemetry tel{};
        HalpFillM125Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x16C) { // NtDx938MfpBcprimXiuapOpMica (Milestone 126 218 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx938MfpBcprimXiuapOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM126Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x16D) { // NtQueryM126Telemetry (Milestone 126 218 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM126Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM126Telemetry tel{};
        HalpFillM126Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x16E) { // NtDx1143DmlDx1043CbaseOpMica (Milestone 127 LANDMARK #222 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx1143DmlDx1043CbaseOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.text[sizeof(req.text) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = HalpExecuteM127Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x16F) { // NtQueryM127Telemetry (Milestone 127 LANDMARK #222 DLLs, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM127Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaM127Telemetry tel{};
        HalpFillM127Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x170) { // NtQueryUefiHardening128 (Milestone 128 Deep UEFI 100% Parity, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefi128Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaUefi128Telemetry tel{};
        HalpFillUefi128Telemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x171) { // NtFirmwareEnvAndTableOp128 (Milestone 128 Win32 Firmware Tables + UEFI Variables, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaFirmwareOpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaFirmwareOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto bspIn = [](void* /*ctx*/, void* dst, uint64_t srcVa, size_t len) noexcept -> bool {
            return micant::km::smap::copyFromUser(dst, srcVa, len);
        };
        auto bspOut = [](void* /*ctx*/, uint64_t dstVa, const void* src, size_t len) noexcept -> bool {
            return micant::km::smap::copyToUser(dstVa, src, len);
        };
        uint32_t st = HalpExecuteFirmwareOp128(false, req, bspIn, bspOut, nullptr);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x172) { // NtQueryHalHardening129 (Milestone 129 Deep Hardware HAL + Live VT-d IOMMU, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHal129Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaHal129Telemetry tel{};
        HalpFillHal129Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x173) { // NtQueryCpuSecHardening130 (Milestone 130 Deep CPU Security 100% Parity, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec130Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        const auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t callerCr3 = curP ? curP->cr3Phys : 0ULL;
        micant::abi::MicaCpuSec130Telemetry tel{};
        HalpFillCpuSec130Telemetry(tel, callerPid, callerCr3, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x174) { // NtCpuSecControl130 (PKU PTE Protection Key, Speculation Policy, Live SVM VBS Hypercall!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec130OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaCpuSec130OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        const auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t callerCr3 = curP ? curP->cr3Phys : 0ULL;
        uint32_t st = HalpExecuteCpuSecOp130(callerPid, callerCr3, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x175) { // NtQueryUefiClosure131 (Milestone 131 UEFI Boot 100% Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefi131Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaUefi131Telemetry tel{};
        HalpFillUefi131Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x176) { // NtUefiClosureControl131 (Authenticode / TCG2 Replay / S4 hiberfil.sys / GOP Mode / TBS!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefi131OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaUefi131OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint32_t st = HalpExecuteUefi131Op(false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x177) { // NtQueryHalClosure132 (Milestone 132 HAL 100% Parity Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHal132Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaHal132Telemetry tel{};
        HalpFillHal132Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x178) { // NtHalClosureControl132 (Live VT-d QI Flush / 6300ESB Ping / NVMe IRTE Verify / FACS Wake)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHal132OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaHal132OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint32_t st = HalpExecuteHal132Op(false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x179) { // NtQueryCpuSecClosure133 (Milestone 133 CPU Security 100% Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec133Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        micant::abi::MicaCpuSec133Telemetry tel{};
        HalpFillCpuSec133Telemetry(tel, callerPid, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x17A) { // NtCpuSecClosureControl133 (Live PKS Trap / 4-Core SVM VMRUN / 3 NPT #NPF / CFG / PCID!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec133OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaCpuSec133OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t st = HalpExecuteCpuSec133Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x17B) { // NtQuerySchedClosure134 (Milestone 134 Scheduler & SMP 100% Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSched134Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        micant::abi::MicaSched134Telemetry tel{};
        HalpFillSched134Telemetry(tel, callerPid, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x17C) { // NtSchedClosureControl134 (CPU Sets / BalanceSet / 4-Core MCS / Timer Coalesce / 4-Core RDTSC!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSched134OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaSched134OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t st = HalpExecuteSched134Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x17D) { // NtQueryMmClosure135 (Milestone 135 Pillar 5 MM & HMB 100% Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMm135Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaMm135Telemetry tel{};
        HalpFillMm135Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x17E) { // NtMmClosureControl135 (SMKM Compression / Partitions / Hardware MEM_WRITE_WATCH / AWE / Pool Tags!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMm135OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaMm135OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t callerCr3 = curP ? curP->cr3Phys : 0ULL;
        uint32_t st = HalpExecuteMm135Op(callerPid, callerCr3, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x17F) { // NtQueryObSrmClosure136 (Milestone 136 Pillar 6 Ob/Sync/IPC/SRM 100% Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaObSrm136Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaObSrm136Telemetry tel{};
        HalpFillObSrm136Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x180) { // NtObSrmClosureControl136 (PrivateNS / 4-Core Syncs / AppContainer+SACL / Impersonation / ALPC Zero-Copy!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaObSrm136OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaObSrm136OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t st = HalpExecuteObSrm136Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x181) { // NtQueryIoFsClosure137 (Milestone 137 Pillar 7 I/O, Storage, Cache & FS 100% Closure, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoFs137Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaIoFs137Telemetry tel{};
        HalpFillIoFs137Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x182) { // NtIoFsClosureControl137 (BypassIO+Veto / IoCsq+3-Layer Unwind / NTFS ADS+Reparse / Sparse+USN / ByteLock!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoFs137OpReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaIoFs137OpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t st = HalpExecuteIoFs137Op(callerPid, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x183) { // NtGetWriteWatch (Milestone 138: Live Hardware PTE_DIRTY Bit 6!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWriteWatchReq)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaWriteWatchReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint64_t cr3 = 0ULL;
#if defined(__x86_64__)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t addrs[64]{};
        uint64_t cnt = (req.inOutCount > 64ULL) ? 64ULL : req.inOutCount;
        uint32_t gran = 4096u;
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().getWriteWatch(
            cr3 & micant::km::mm_baremetal::PTE_PHYS_MASK,
            micant::km::mm_baremetal::BareMetalVadTable::get(),
            req.flags, req.baseAddress, req.regionSize, addrs, cnt, gran
        );
        req.status         = st;
        req.inOutCount     = cnt;
        req.outGranularity = gran;
        if (st == 0u && cnt > 0ULL && req.outAddressesPtr != 0ULL) {
            if (!micant::km::smap::copyToUser(req.outAddressesPtr, addrs, static_cast<size_t>(cnt * sizeof(uint64_t)))) {
                return 0xC0000005ULL;
            }
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x184) { // NtResetWriteWatch (Milestone 138: Live Hardware PTE_DIRTY Clear + INVLPG!)
        uint64_t cr3 = 0ULL;
#if defined(__x86_64__)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().resetWriteWatch(
            cr3 & micant::km::mm_baremetal::PTE_PHYS_MASK,
            micant::km::mm_baremetal::BareMetalVadTable::get(),
            arg1, arg2
        );
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x185) { // NtAllocateUserPhysicalPages (Milestone 138: Live Win32 AWE NUMA PFN Alloc!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAweAllocReq)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAweAllocReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t pfns[32]{};
        uint64_t cnt = (req.inOutPageCount > 32ULL) ? 32ULL : req.inOutPageCount;
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().allocateUserPhysicalPages(
            callerPid, req.preferredNode, cnt, pfns
        );
        req.status         = st;
        req.inOutPageCount = cnt;
        if (st == 0u && cnt > 0ULL && req.pfnArrayPtr != 0ULL) {
            if (!micant::km::smap::copyToUser(req.pfnArrayPtr, pfns, static_cast<size_t>(cnt * sizeof(uint64_t)))) {
                return 0xC0000005ULL;
            }
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x186) { // NtMapUserPhysicalPages (Milestone 138: Live Win32 AWE CR3 Bank-Switching!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAweMapReq)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAweMapReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t cr3 = 0ULL;
#if defined(__x86_64__)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t pfns[32]{};
        const uint64_t* pfnPtr = nullptr;
        if (req.pfnArrayPtr != 0ULL && req.numberOfPages > 0ULL && req.numberOfPages <= 32ULL) {
            if (!micant::km::smap::copyFromUser(pfns, req.pfnArrayPtr, static_cast<size_t>(req.numberOfPages * sizeof(uint64_t)))) {
                return 0xC0000005ULL;
            }
            pfnPtr = pfns;
        }
        uint32_t mapped = 0u;
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().mapUserPhysicalPages(
            callerPid, cr3 & micant::km::mm_baremetal::PTE_PHYS_MASK,
            micant::km::mm_baremetal::BareMetalVadTable::get(),
            req.virtualAddress, req.numberOfPages, pfnPtr, mapped
        );
        req.status      = st;
        req.mappedCount = mapped;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x187) { // NtFreeUserPhysicalPages (Milestone 138: Live Win32 AWE Zero-Leak Free!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAweAllocReq)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAweAllocReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t pfns[32]{};
        uint64_t cnt = (req.inOutPageCount > 32ULL) ? 32ULL : req.inOutPageCount;
        if (cnt > 0ULL && req.pfnArrayPtr != 0ULL) {
            if (!micant::km::smap::copyFromUser(pfns, req.pfnArrayPtr, static_cast<size_t>(cnt * sizeof(uint64_t)))) {
                return 0xC0000005ULL;
            }
        }
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().freeUserPhysicalPages(
            callerPid, cnt, pfns
        );
        req.status         = st;
        req.inOutPageCount = cnt;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x188) { // NtMmPartitionControl138 (Milestone 138: Live Process Memory Partition Control!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMmPartition138Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaMmPartition138Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        const auto* curP = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t cr3 = 0ULL;
#if defined(__x86_64__)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint32_t st = HalpExecuteMmPartition138Op(callerPid, cr3 & micant::km::mm_baremetal::PTE_PHYS_MASK, false, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x189) { // NtQueryMmHotPath138 (Milestone 138: Pillar 5 Live Hot-Path Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMmHotPath138Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaMmHotPath138Telemetry tel{};
        HalpFillMmHotPath138Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x18A) { // NtCreateNtfsReparseSymlink139Mica (Milestone 139: Real On-Disk $REPARSE_POINT 0xC0!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNtfsReparse139Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaNtfsReparse139Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint32_t st = micant::km::io139::BareMetalIoHotPath139Engine::get().createReparseSymlinkOnDisk(
            micant::km::ntfs_baremetal::BareMetalNtfsVolume::get(), req
        );
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x18B) { // NtWriteNtfsSparseFile139Mica (Milestone 139: Real On-Disk Sparse Runlist LCN=-1!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNtfsSparse139Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaNtfsSparse139Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint32_t st = micant::km::io139::BareMetalIoHotPath139Engine::get().createSparseFileOnDisk(
            micant::km::ntfs_baremetal::BareMetalNtfsVolume::get(), req
        );
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x18C) { // NtQueryNtfsUsnDisk139Mica (Milestone 139: Real On-Disk C:\$Extend\$UsnJrnl!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNtfsUsnDisk139Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaNtfsUsnDisk139Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint32_t st = micant::km::io139::BareMetalIoHotPath139Engine::get().executeUsnDiskOp(
            micant::km::ntfs_baremetal::BareMetalNtfsVolume::get(), req
        );
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x18D) { // NtQueryIoHotPath139Mica (Milestone 139: Pillar 7 Live Hot-Path Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoHotPath139Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaIoHotPath139Telemetry tel{};
        HalpFillIoHotPath139Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x18E) { // NtCreateLowBoxToken140Mica (Milestone 140: Live SRM LowBox / AppContainer Primary Token!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCreateLowBoxToken140Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCreateLowBoxToken140Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outTokH = 0ULL;
        uint32_t outRid  = 0u;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().createLowBoxToken(
            callerPid, req.baseTokenHandle, req.packageSidHash, req.capabilityMask, outTokH, outRid
        );
        req.outLowBoxTokenHandle = outTokH;
        req.outIntegrityRid      = outRid;
        req.outIsLowBox          = (st == 0u) ? 1u : 0u;
        req.outStatus            = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x18F) { // NtAlpcCreatePortSection140Mica (Milestone 140: Cross-CR3 Zero-Copy ALPC Port Section!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAlpcPortSection140Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAlpcPortSection140Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        if (!curP || curP->cr3Phys == 0ULL) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        uint64_t secH = 0ULL, phys0 = 0ULL;
        uint32_t pages = 0u;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().createPortSection(
            curP->pid, curP->cr3Phys, req.portHandle, req.sectionSize, secH, phys0, pages
        );
        req.sectionHandle = secH;
        req.outPhysAddr0  = phys0;
        req.outCr3Phys    = curP->cr3Phys;
        req.outViewPages  = pages;
        req.outStatus     = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x190) { // NtAlpcCreateSectionView140Mica (Milestone 140: Map Same Physical PFN Into Any Connected CR3!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAlpcPortSection140Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAlpcPortSection140Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        if (!curP || curP->cr3Phys == 0ULL) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        uint64_t baseVa = 0ULL, phys0 = 0ULL;
        uint32_t pages = 0u;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().createSectionView(
            curP->pid, curP->cr3Phys, curP->vadTable, req.portHandle, req.sectionHandle, baseVa, phys0, pages
        );
        req.viewBaseVa   = baseVa;
        req.outPhysAddr0 = phys0;
        req.outCr3Phys   = curP->cr3Phys;
        req.outViewPages = pages;
        req.outStatus    = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x191) { // NtAlpcDeleteSectionView140Mica (Milestone 140: Zero-Leak Unmap & PFN Reclamation!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAlpcPortSection140Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAlpcPortSection140Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        if (!curP || curP->cr3Phys == 0ULL) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        bool closeSec = (req.flags & micant::abi::MICA_ALPC_SECVIEW_CLOSE_SECTION) != 0u;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().deleteSectionView(
            curP->pid, curP->cr3Phys, curP->vadTable, req.viewBaseVa, closeSec
        );
        req.outStatus = st;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x192) { // NtQueryObHotPath140Mica (Milestone 140: Pillar 6 Live Hot-Path Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaObHotPath140Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        micant::abi::MicaObHotPath140Telemetry tel{};
        HalpFillObHotPath140Telemetry(callerPid, tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x193) { // NtQuerySchedHotPath141Mica (Milestone 141: Pillar 4 Live Hot-Path Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSchedHotPath141Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        micant::abi::MicaSchedHotPath141Telemetry tel{};
        HalpFillSchedHotPath141Telemetry(callerPid, callerTid, tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x194) { // NtVtl1SecureService142Mica (Milestone 142: Live VTL0->VTL1 NPT-Isolated AMD-V VMRUN SHA-256!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaVtl1Service142Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaVtl1Service142Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
        uint32_t coreIdx = micant::km::smp_baremetal::BareMetalSmpEngine::get().getCurrentLogicalCoreIdx();
        uint32_t st = c133.executeVtl1SecureService142(coreIdx, c133.getBootCr3Phys(), req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x195) { // NtTriggerCpuSecHotPath142ProbeMica (Milestone 142: Forged Driver IRP CFG Block + PKS Key-5 CFG Tamper #PF!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSecProbe142Resp)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCpuSecProbe142Resp resp{};
        resp.forgedIrpCfgStatus = micant::km::sys_loader::BareMetalSysDriverLoader::get().probeForgedDriverIrpCfg();
        uint32_t faultErr = 0u;
        bool intact = false;
        uint32_t coreIdx = micant::km::smp_baremetal::BareMetalSmpEngine::get().getCurrentLogicalCoreIdx();
        bool faulted = micant::km::cpusec133::BareMetalCpuSec133Engine::get().probePksCfgTableTamper(coreIdx, faultErr, intact);
        resp.pksCfgTamperFaulted = faulted ? 1u : 0u;
        resp.pksCfgTamperErrCode = faultErr;
        resp.pksCfgIntact        = intact ? 1u : 0u;
        if (!micant::km::smap::copyToUser(arg1, &resp, sizeof(resp))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x196) { // NtQueryCpuSecHotPath142Mica (Milestone 142: Pillar 3 Live Hot-Path Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSecHotPath142Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCpuSecHotPath142Telemetry tel{};
        HalpFillCpuSecHotPath142Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x197) { // NtRunHalHotPath143ProofMica (Milestone 143: Live Per-BDF VT-d Non-Identity DMA + Cross-Device FRCD Trap Re-Proof!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHalHotPath143Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& vtd = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
        if (vtd.isPerBdfDomainsActive()) {
            (void)vtd.runPerBdfIsolationProof(
                [](uint64_t lba, uint64_t dstPhys) noexcept -> bool {
                    return micant::km::nvme_baremetal::BareMetalNvmeController::get().probeDmaReadToPhys(lba, dstPhys);
                }
            );
        }
        micant::abi::MicaHalHotPath143Telemetry tel{};
        HalpFillHalHotPath143Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x198) { // NtQueryHalHotPath143Mica (Milestone 143: Pillar 2 Live Hot-Path Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHalHotPath143Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaHalHotPath143Telemetry tel{};
        HalpFillHalHotPath143Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x199) { // NtArmUefiColdReboot144Mica (Milestone 144: Persist SPI-Flash NVRAM Cookie/BcdNext + C:\hiberfil.sys 'hibr' for Cold Reboot!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefiArmColdReboot144Req)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaUefiArmColdReboot144Req req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& u128  = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get();
        auto& hiber = micant::km::hiber_baremetal::BareMetalHiberEngine::get();
        auto& ntfs  = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        const auto& ksec = micant::km::sec_baremetal::BareMetalKernelSec::get();
        const auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        const auto& smp  = micant::km::smp_baremetal::BareMetalSmpEngine::get();

        (void)u128.armColdRebootNvram144(
            req.cookieVal, req.bcdNextEntry,
            req.nvramCookieSetOk, req.nvramBcdNextSetOk, req.nvramSetStatusLo
        );
        if (req.writePersistentHiber != 0u) {
            uint32_t crc = 0u;
            uint64_t shaPref = 0ULL;
            bool okH = hiber.writePersistentHiberForColdBoot(
                ntfs, ksec.getKppTextHashPrefix(), ksec.getKppIdtHashPrefix(),
                smp.getOnlineCoreCount(), acpi.queryPerformanceCounter(),
                crc, shaPref
            );
            req.hiberImagePersistedOk = okH ? 1u : 0u;
            req.hiberImageCrc32       = crc;
            req.hiberPayloadShaPrefix = shaPref;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0x19A) { // NtQueryUefiHotPath144Mica (Milestone 144: Pillar 1 Persistent NVRAM + Cold S4 Resume Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefiHotPath144Telemetry)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaUefiHotPath144Telemetry tel{};
        HalpFillUefiHotPath144Telemetry(tel, false);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    return MICA_SYSCALL_NOT_HANDLED;
}

uint32_t HalpExecuteCpuSecOp130(
    uint32_t callerPid,
    uint64_t callerCr3Phys,
    bool /*isAp*/,
    micant::abi::MicaCpuSec130OpReq& req
) noexcept {
    auto& c130 = micant::km::cpusec130::BareMetalCpuSec130Engine::get();
    req.status   = 0u;
    req.outVal64 = 0ULL;
    req.outAux64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_CPUSEC130_OP_SET_PKEY: {
            uint64_t rawPte = 0ULL;
            if (!c130.setUserPageProtectionKey(callerCr3Phys, req.targetVa, req.param2 ? req.param2 : 1u, req.param1, rawPte)) {
                req.status = 0xC000000Du;
                return 0xC000000Du;
            }
            (void)micant::km::smp_baremetal::BareMetalSmpEngine::get().broadcastTlbShootdownToAps();
            req.outVal64 = rawPte;
            req.outAux64 = (rawPte >> 59) & 0xFULL;
            return 0u;
        }
        case micant::abi::MICA_CPUSEC130_OP_QUERY_PKEY: {
            uint32_t pkey = 0u;
            uint64_t rawPte = 0ULL;
            if (!c130.queryUserPageProtectionKey(callerCr3Phys, req.targetVa, pkey, rawPte)) {
                req.status = 0xC000000Du;
                return 0xC000000Du;
            }
            req.outVal64 = rawPte;
            req.outAux64 = pkey;
            return 0u;
        }
        case micant::abi::MICA_CPUSEC130_OP_SET_SPEC_POLICY: {
            if (!c130.setProcessSpecPolicy(callerPid, req.param1)) {
                req.status = 0xC000009Au;
                return 0xC000009Au;
            }
            req.outAux64 = c130.getProcessSpecPolicy(callerPid);
            return 0u;
        }
        case micant::abi::MICA_CPUSEC130_OP_QUERY_SPEC_POLICY: {
            req.outAux64 = c130.getProcessSpecPolicy(callerPid);
            return 0u;
        }
        case micant::abi::MICA_CPUSEC130_OP_INVOKE_VBS_HYPERCALL: {
            uint64_t hostCr3 = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("mov %%cr3, %0" : "=r"(hostCr3));
#endif
            uint64_t gRax = 0ULL, exitCode = 0ULL;
            bool ok = c130.invokeLiveVbsHypercall(hostCr3, gRax, exitCode);
            req.outVal64 = gRax;
            req.outAux64 = exitCode;
            req.param2   = c130.getSvmVmrunCount();
            req.status   = ok ? 0u : 0xC00000BBu;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteUefi131Op(
    bool /*isAp*/,
    micant::abi::MicaUefi131OpReq& req
) noexcept {
    auto& tpm2  = micant::km::tpm2_baremetal::BareMetalTpm2Engine::get();
    auto& hiber = micant::km::hiber_baremetal::BareMetalHiberEngine::get();
    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_UEFI131_OP_VERIFY_AUTHENTICODE: {
            if (!tpm2.isHandoverLoaded()) { req.status = 0xC0000001u; return req.status; }
            const auto& h = tpm2.getHandover();
            bool ok = (h.authenticodeDirPresent == 1u && h.authenticodeRsaVerified == 1u &&
                       h.authenticodeHashMatched == 1u && h.authenticodeX509Valid == 1u &&
                       h.authenticodeDbAllowed == 1u && h.authenticodeDbxClean == 1u &&
                       h.authenticodeTamperRejected == 1u && h.authenticodeDbxRevokeRejected == 1u);
            uint64_t dp = 0ULL;
            for (int i = 0; i < 8; ++i) dp = (dp << 8) | h.authenticodePeDigest[i];
            req.outVal64   = dp;
            req.outAux64   = h.authenticodeCertSize;
            req.outExtra64 = h.authenticodeRsaBits;
            req.status     = ok ? 0u : 0xC0000428u;
            return req.status;
        }
        case micant::abi::MICA_UEFI131_OP_REPLAY_TCG2_LOG: {
            uint32_t matches = 0u; uint64_t pcr8 = 0ULL;
            bool ok = tpm2.replayTcg2EventLog(matches, pcr8);
            req.outVal64   = pcr8;
            req.outAux64   = matches;
            req.outExtra64 = tpm2.getHandover().tcg2EventCount;
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_UEFI131_OP_HIBER_ROUNDTRIP: {
            const auto& ksec = micant::km::sec_baremetal::BareMetalKernelSec::get();
            const auto& smp  = micant::km::smp_baremetal::BareMetalSmpEngine::get();
            auto& ntfs       = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
            uint64_t ticks   = micant::km::acpi_baremetal::BareMetalAcpiHal::get().queryPerformanceCounter();
            bool ok = hiber.executeLiveHiberRoundtrip(
                ntfs,
                ksec.getKppTextHashPrefix(),
                ksec.getKppIdtHashPrefix(),
                smp.getOnlineCoreCount(),
                ticks
            );
            req.outVal64   = hiber.getLastCrc32();
            req.outAux64   = hiber.getContextMatchMask();
            req.outExtra64 = hiber.getRoundtripsTotal();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_UEFI131_OP_QUERY_GOP_MODE: {
            if (!tpm2.isHandoverLoaded()) { req.status = 0xC0000001u; return req.status; }
            const auto& h = tpm2.getHandover();
            for (uint32_t i = 0u; i < h.gopCapturedModes && i < micant::abi::MICA_UEFI131_MAX_GOP_MODES; ++i) {
                const auto& gm = h.gopModes[i];
                if (gm.modeIndex == req.param1) {
                    req.outVal64   = (static_cast<uint64_t>(gm.width) << 32) | gm.height;
                    req.outAux64   = gm.pixelsPerScanLine;
                    req.outExtra64 = h.gopTotalModes;
                    return 0u;
                }
            }
            req.status = 0xC000000Du;
            return req.status;
        }
        case micant::abi::MICA_UEFI131_OP_TBS_PROBE: {
            uint32_t ctx = 0u;
            uint32_t st1 = tpm2.tbsCreateContext(&ctx);
            static constexpr uint8_t kGetCapCmd[22] = {
                0x80,0x01, 0x00,0x00,0x00,0x16, 0x00,0x00,0x01,0x7A,
                0x00,0x00,0x00,0x06, 0x00,0x00,0x01,0x00, 0x00,0x00,0x00,0x01
            };
            uint8_t rsp[64]{}; uint32_t rspLen = sizeof(rsp);
            uint32_t st2 = (st1 == 0u) ? tpm2.tbsSubmitCommand(ctx, kGetCapCmd, sizeof(kGetCapCmd), rsp, &rspLen) : st1;
            req.outVal64   = ctx;
            req.outAux64   = rspLen;
            req.outExtra64 = tpm2.getInterfaceType();
            req.status     = (st1 == 0u && st2 == 0u && rspLen >= 27u) ? 0u : 0xC0000001u;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteHal132Op(
    bool /*isAp*/,
    micant::abi::MicaHal132OpReq& req
) noexcept {
    auto& vtd   = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
    auto& amdvi = micant::km::amdvi_iommu132::BareMetalAmdViIommu132::get();
    auto& wdt   = micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get();
    auto& acpi  = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
    auto& nvme  = micant::km::nvme_baremetal::BareMetalNvmeController::get();

    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_HAL132_OP_FLUSH_VTD_QI: {
            if (vtd.isQiActive()) {
                bool ok = vtd.flushQiIotlbAndIec();
                req.outVal64   = vtd.getQiWaitSeq();
                req.outAux64   = vtd.getIecInvCount();
                req.outExtra64 = vtd.getGstsFinal();
                req.status     = ok ? 0u : 0xC0000001u;
                return req.status;
            }
            if (amdvi.isActive()) {
                bool ok = amdvi.flushAll();
                req.outVal64   = ok ? 1ULL : 0ULL;
                req.outAux64   = amdvi.getStatusReg();
                req.outExtra64 = amdvi.getMmioPhys();
                req.status     = ok ? 0u : 0xC0000001u;
                return req.status;
            }
            req.status = 0xC00000BBu;
            return req.status;
        }
        case micant::abi::MICA_HAL132_OP_PING_WATCHDOG: {
            bool ok = wdt.pingWatchdog();
            req.outVal64   = wdt.getWdtReloadCount();
            req.outAux64   = wdt.getWdtMmioPhys();
            req.outExtra64 = (static_cast<uint64_t>(wdt.getWdtCfgReadback()) << 16) | wdt.getWdtLockReadback();
            req.status     = ok ? 0u : 0xC00000BBu;
            return req.status;
        }
        case micant::abi::MICA_HAL132_OP_VERIFY_NVME_IR: {
            if (!nvme.isOnline()) { req.status = 0xC000000Eu; return req.status; }
            uint64_t before = nvme.getMsiIrqCount();
            uint8_t sec[512]{};
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            uint64_t f = 0;
            __asm__ __volatile__("pushfq; popq %0; sti" : "=r"(f) :: "memory");
            bool rOk = nvme.readSectors(0ULL, 1u, sec);
            for (uint32_t sp = 0; sp < 500000u && nvme.getMsiIrqCount() == before; ++sp) {
                __asm__ __volatile__("pause" ::: "memory");
            }
            if ((f & 0x200ULL) == 0ULL) {
                __asm__ __volatile__("cli" ::: "memory");
            }
#else
            bool rOk = false;
#endif
            uint64_t after = nvme.getMsiIrqCount();
            uint64_t delta = (after >= before) ? (after - before) : 0ULL;
            req.outVal64   = delta;
            req.outAux64   = vtd.getNvmeMsgAddr();
            req.outExtra64 = vtd.getGstsFinal();
            req.status     = (rOk && delta >= 1ULL && sec[510] == 0x55u && sec[511] == 0xAAu) ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_HAL132_OP_QUERY_FACS_WAKE: {
            req.outVal64   = acpi.getFacsPhys();
            req.outAux64   = acpi.getFacsWakeVector();
            req.outExtra64 = (static_cast<uint64_t>(acpi.getS5SlpTypA()) << 16) |
                             (static_cast<uint64_t>(acpi.getS4SlpTypA()) << 8)  |
                             static_cast<uint64_t>(acpi.getS3SlpTypA());
            req.status     = acpi.hasFacs() ? 0u : 0xC00000BBu;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteCpuSec133Op(
    uint32_t callerPid,
    bool /*isAp*/,
    micant::abi::MicaCpuSec133OpReq& req
) noexcept {
    auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
    uint32_t coreIdx = micant::km::smp_baremetal::BareMetalSmpEngine::get().getCurrentLogicalCoreIdx();
    uint64_t hostCr3 = c133.getBootCr3Phys();
    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_CPUSEC133_OP_PROBE_PKS_TRAPS: {
            bool ok = c133.runLivePksTrapProof(coreIdx);
            req.outVal64   = c133.getPksWriteFaultErr();
            req.outAux64   = c133.getPksReadFaultErr();
            req.outExtra64 = c133.getPksProbeRuns();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_CPUSEC133_OP_RUN_SVM_CURRENT_CPU: {
            uint64_t rax = 0ULL, ec = 0ULL;
            bool ok = c133.runLiveSvmOnCurrentCore(coreIdx, hostCr3, rax, ec);
            req.outVal64   = rax;
            req.outAux64   = ec;
            req.outExtra64 = (static_cast<uint64_t>(c133.getSvmLiveCoresMask()) << 32) | coreIdx;
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_CPUSEC133_OP_RUN_NPT_HVCI_TRAPS: {
            bool ok = c133.runAll3LiveNptHvciTraps(coreIdx, hostCr3);
            req.outVal64   = c133.getNpfSecretExitCode();
            req.outAux64   = c133.getNpfNxExecExitInfo1();
            req.outExtra64 = c133.getNpfRoWriteExitInfo1();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_CPUSEC133_OP_TEST_KERNEL_CFG: {
            uint64_t validRes = 0ULL;
            bool vOk = c133.guardDispatchIcall(
                reinterpret_cast<uint64_t>(&micant::km::cpusec133::KiCfgValidTargetAlpha), 0x1337ULL, validRes);
            uint64_t rogueRes = 0ULL;
            bool rogueBlocked = !c133.guardDispatchIcall(
                reinterpret_cast<uint64_t>(micant::km::cpusec133::s_hvciRoCodeMirror133), 0x1337ULL, rogueRes);
            req.outVal64   = validRes;
            req.outAux64   = rogueBlocked ? 1ULL : 0ULL;
            req.outExtra64 = (static_cast<uint64_t>(c133.getCfgValidCallsTotal()) << 32) | c133.getCfgBlockedCallsTotal();
            req.status     = (vOk && rogueBlocked && validRes == ((0x1337ULL ^ 0x43464731ULL) + 0x133ULL)) ? 0u : 0xC0000005u;
            return req.status;
        }
        case micant::abi::MICA_CPUSEC133_OP_ALLOC_PCID: {
            uint32_t pid = req.param1 ? req.param1 : (callerPid ? callerPid : 4u);
            uint16_t pcid = c133.allocateProcessPcid(pid);
            req.outVal64   = pcid;
            req.outAux64   = c133.getAllocatedPcidCount();
            req.outExtra64 = c133.isPcidHwEnabled() ? 1ULL : 0ULL;
            req.status     = (pcid >= 1u && pcid <= 4095u) ? 0u : 0xC000009Au;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteSched134Op(
    uint32_t callerPid,
    bool /*isAp*/,
    micant::abi::MicaSched134OpReq& req
) noexcept {
    auto& sc = micant::km::sched134::BareMetalSchedSmp134Engine::get();
    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_SCHED134_OP_SET_CPU_SETS: {
            uint32_t eff = 0u;
            bool ok = sc.setProcessAndThreadCpuSets(callerPid, req.param1, req.param2, eff);
            uint32_t prevIdeal = 0u;
            (void)sc.setIdealProcessor(callerPid, (eff & 4u) ? 2u : 0u, &prevIdeal);
            req.outVal64   = eff;
            req.outAux64   = sc.getCpuSetUpdates();
            req.outExtra64 = (static_cast<uint64_t>(sc.getNumaNodeMask(1u)) << 32) | sc.getNumaNodeMask(0u);
            req.status     = ok ? 0u : 0xC000000Du;
            return req.status;
        }
        case micant::abi::MICA_SCHED134_OP_BALANCE_STARVATION: {
            bool ok = sc.runBalanceSetAndWorkStealProof();
            req.outVal64   = (static_cast<uint64_t>(sc.getLastStarvedBasePrio()) << 32) |
                             (static_cast<uint64_t>(sc.getLastStarvedBoostedPrio()) << 16) |
                             static_cast<uint64_t>(sc.getLastStarvedDecayedPrio());
            req.outAux64   = sc.getBalanceSetBoostsTotal();
            req.outExtra64 = (static_cast<uint64_t>(sc.getWorkStealsTotal()) << 32) | sc.getCrossNumaStealsTotal();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_SCHED134_OP_RUN_4CORE_MCS: {
            uint32_t iters = req.param1 ? req.param1 : 250u;
            bool ok = sc.run4CoreMcsQueuedSpinLockProof(iters);
            req.outVal64   = sc.getMcsSharedCounter64();
            req.outAux64   = sc.getMcsCoresMask();
            req.outExtra64 = (static_cast<uint64_t>(sc.getMcsTotalAcquisitions()) << 32) | sc.getMcsContendedHandoffs();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_SCHED134_OP_TEST_COALESCE_TMR: {
            uint32_t tol = req.param1 ? req.param1 : 20u;
            bool ok = sc.runTimerCoalescingProof(tol);
            req.outVal64   = sc.getCoalescedGroupsCount();
            req.outAux64   = sc.getCoalesceWakeupsSaved();
            req.outExtra64 = sc.getCoalesceTimersRegistered();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_SCHED134_OP_SAMPLE_4CORE_TSC: {
            bool ok = sc.sampleAllCoresHardwareCycles();
            req.outVal64   = sc.getCycleCoresMask();
            req.outAux64   = sc.getCoreCycleTsc(0u);
            req.outExtra64 = sc.getCoreCycleTsc(3u);
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteMm135Op(
    uint32_t callerPid,
    uint64_t callerCr3Phys,
    bool /*isAp*/,
    micant::abi::MicaMm135OpReq& req
) noexcept {
    auto& mm = micant::km::mm135::BareMetalMmHmb135Engine::get();
    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_MM135_OP_SMKM_COMPRESS_ROUNDTRIP: {
            bool ok = mm.runSmkmCompressionRoundtripProof(callerPid);
            req.outVal64   = mm.getSmkmLastCompBytes();
            req.outAux64   = mm.getSmkmLastRawBytes();
            req.outExtra64 = mm.getSmkmRatioX100();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_PARTITION_QUOTA_TEST: {
            uint32_t node = req.param1 ? req.param1 : 1u;
            bool ok = mm.runPartitionQuotaProof(callerPid, node);
            req.outVal64   = micant::abi::MICA_MM135_STATUS_COMMITMENT_LIMIT;
            req.outAux64   = mm.getQuotaRejectionsTotal();
            req.outExtra64 = mm.getPartitionsActive();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_RESET_WRITE_WATCH: {
            uint32_t cleared = 0u;
            req.status   = mm.resetHardwareWriteWatch(callerCr3Phys, req.addrVa, req.param1, cleared);
            req.outVal64 = cleared;
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_GET_WRITE_WATCH: {
            uint32_t mask = 0u, cnt = 0u;
            req.status   = mm.queryHardwareWriteWatch(callerCr3Phys, req.addrVa, req.param1, req.param2, mask, cnt);
            req.outVal64 = mask;
            req.outAux64 = cnt;
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_AWE_ALLOC_PAGES: {
            uint64_t h = 0ULL, firstPfn = 0ULL;
            uint32_t got = 0u;
            req.status     = mm.aweAllocatePhysicalPages(callerPid, req.param1, req.param2, h, got, firstPfn);
            req.handle     = h;
            req.outVal64   = h;
            req.outAux64   = got;
            req.outExtra64 = firstPfn;
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_AWE_MAP_WINDOW: {
            req.status   = mm.aweMapPhysicalWindow(callerPid, callerCr3Phys, req.addrVa, req.handle, req.param1, req.param2);
            req.outVal64 = mm.getAweMapSwitchesTotal();
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_AWE_FREE_PAGES: {
            uint32_t freed = 0u;
            req.status   = mm.aweFreePhysicalPages(callerPid, req.handle, freed);
            req.outVal64 = freed;
            req.outAux64 = mm.getAwePfnsActive();
            return req.status;
        }
        case micant::abi::MICA_MM135_OP_POOL_TAG_QUERY: {
            uint32_t allocs = 0u, frees = 0u;
            uint64_t activeB = 0ULL;
            bool ok = mm.queryPoolTagUsage(req.param1, &allocs, &frees, &activeB);
            req.outVal64   = allocs;
            req.outAux64   = frees;
            req.outExtra64 = activeB;
            req.status     = ok ? 0u : 0xC0000034u;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteObSrm136Op(
    uint32_t callerPid,
    bool /*isAp*/,
    micant::abi::MicaObSrm136OpReq& req
) noexcept {
    auto& ob = micant::km::obsrm136::BareMetalObSrm136Engine::get();
    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_OB136_OP_TEST_PRIVATE_NS: {
            bool ok = ob.runPrivateNamespaceProof(callerPid);
            req.outVal64   = ob.getPrivateNsAllowChecks();
            req.outAux64   = ob.getPrivateNsDenyChecks();
            req.outExtra64 = ob.getPrivateNsActive();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_OB136_OP_TEST_4CORE_SYNCS: {
            uint32_t iters = req.param1 ? req.param1 : 200u;
            bool ok = ob.run4CoreSyncContentionProof(iters);
            req.outVal64   = ob.getPushLockObservedCount();
            req.outAux64   = ob.getPushLockCoresMask();
            req.outExtra64 = (static_cast<uint64_t>(ob.getGuardedMutexAcqTotal()) << 32) | ob.getRundownBlocksAfterStop();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_OB136_OP_TEST_APPCONTAINER: {
            bool ok = ob.runAppContainerAndSaclProof(callerPid);
            req.outVal64   = ob.getCapSidAllowCount();
            req.outAux64   = ob.getCapSidDenyCount();
            req.outExtra64 = ob.getSaclAuditEventsTotal();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_OB136_OP_TEST_IMPERSONATION: {
            bool ok = ob.runImpersonationLevelsProof(callerPid);
            req.outVal64   = ob.getImpersonationsTotal();
            req.outAux64   = ob.getImpersonationsActive();
            req.outExtra64 = ob.getSaclAuditEventsTotal();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_OB136_OP_TEST_ALPC_SECTION: {
            bool ok = ob.runAlpcZeroCopySectionProof(callerPid);
            req.outVal64   = ob.getAlpcZeroCopyBytesTotal();
            req.outAux64   = ob.getAlpcLastZeroCopyFnv64();
            req.outExtra64 = ob.getAlpcSectionViewsActive();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteIoFs137Op(
    uint32_t callerPid,
    bool /*isAp*/,
    micant::abi::MicaIoFs137OpReq& req
) noexcept {
    auto& io = micant::km::iofs137::BareMetalIoFs137Engine::get();
    req.status     = 0u;
    req.outVal64   = 0ULL;
    req.outAux64   = 0ULL;
    req.outExtra64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_IO137_OP_TEST_BYPASSIO: {
            bool ok = io.runBypassIoAndVetoProof(callerPid);
            req.outVal64   = io.getBypassLayersReady();
            req.outAux64   = io.getBypassFastReadsTotal();
            req.outExtra64 = io.getBypassVetoCount();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_IO137_OP_TEST_CSQ_UNWIND: {
            bool ok = io.runCsqAnd3LayerUnwindProof();
            req.outVal64   = io.getIrp3LayerUnwindTrace();
            req.outAux64   = io.getCsqIrpsCancelled();
            req.outExtra64 = io.getCsqIrpsPendingNow();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_IO137_OP_TEST_NTFS_ADS_REP: {
            bool ok = io.runNtfsAdsAndReparseProof(callerPid);
            req.outVal64   = io.getAdsRoundtripsTotal();
            req.outAux64   = io.getLastReparseTag();
            req.outExtra64 = io.getReparseResolvesTotal();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_IO137_OP_TEST_SPARSE_USN: {
            bool ok = io.runSparseAndUsnJournalProof(callerPid);
            req.outVal64   = io.getSparseAllocatedBytes();
            req.outAux64   = io.getSparseLogicalBytes();
            req.outExtra64 = io.getUsnRecordsEmitted();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        case micant::abi::MICA_IO137_OP_TEST_BYTERANGE_LOCK: {
            bool ok = io.runByteRangeLockProof();
            req.outVal64   = io.getByteLocksGranted();
            req.outAux64   = io.getByteLocksDenied();
            req.outExtra64 = io.getByteLocksActive();
            req.status     = ok ? 0u : 0xC0000001u;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteMmPartition138Op(
    uint32_t callerPid,
    uint64_t callerCr3Phys,
    bool /*isAp*/,
    micant::abi::MicaMmPartition138Req& req
) noexcept {
    auto& eng = micant::km::mm138::BareMetalMmHotPath138Engine::get();
    req.status   = 0u;
    req.outVal64 = 0ULL;
    req.outAux64 = 0ULL;

    switch (req.op) {
        case micant::abi::MICA_MM138_PART_CREATE: {
            uint32_t id = 0u;
            req.status   = eng.createPartition(callerPid, req.param1, req.param2, id);
            req.outVal64 = id;
            return req.status;
        }
        case micant::abi::MICA_MM138_PART_ATTACH_SELF: {
            req.status = eng.attachProcessToPartition(callerPid, req.param1);
            return req.status;
        }
        case micant::abi::MICA_MM138_PART_DETACH_SELF: {
            eng.detachProcessFromPartition(callerPid);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_MM138_PART_DESTROY: {
            req.status = eng.destroyPartition(req.param1);
            return req.status;
        }
        case micant::abi::MICA_MM138_PART_QUERY_VA_PHYS: {
            req.outVal64 = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(callerCr3Phys, req.inVal64);
            req.outAux64 = micant::km::mm_baremetal::BareMetalPaging::getRawPte(callerCr3Phys, req.inVal64);
            req.status   = (req.outVal64 != 0ULL) ? 0u : 0xC0000034u;
            return req.status;
        }
        default:
            req.status = 0xC000000Du;
            return 0xC000000Du;
    }
}

uint32_t HalpExecuteNetWtsOp75(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaNetWtsOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& nw = micant::km::net_wts_baremetal::BareMetalNetWtsEngine::get();
    if (isAp) nw.recordApCall();
    outBytes = 0u;

    auto countLiveSessionProcs = [&](uint32_t& s0, uint32_t& s1) noexcept {
        s0 = 2u; // Idle (0) + System (4)
        s1 = 0u;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        for (size_t i = 0; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS; ++i) {
            const auto* sl = mp.getSlot(i);
            if (!sl || !sl->inUse || sl->state == micant::km::ps_baremetal::Cr3ProcState::Terminated ||
                sl->state == micant::km::ps_baremetal::Cr3ProcState::Free) continue;
            if (micant::km::net_wts_baremetal::BareMetalNetWtsEngine::sessionIdForPid(sl->pid) == 0u) ++s0;
            else ++s1;
        }
    };

    switch (req.op) {
        case micant::abi::MICA_NW_OP_WTS_OPEN_SERVER: {
            uint64_t h = 0ULL;
            req.status = nw.openWtsServer(callerPid, req.name, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_NW_OP_WTS_CLOSE_SERVER: {
            req.status = nw.closeWtsServer(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_NW_OP_WTS_ENUM_SESSIONS: {
            uint32_t s0 = 0u, s1 = 0u;
            countLiveSessionProcs(s0, s1);
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaWtsSessionRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = nw.enumSessions(
                reinterpret_cast<micant::abi::MicaWtsSessionRecord*>(kOut), maxRecs, s0, s1, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaWtsSessionRecord));
            return 0u;
        }
        case micant::abi::MICA_NW_OP_WTS_QUERY_SESSION: {
            uint32_t s0 = 0u, s1 = 0u;
            countLiveSessionProcs(s0, s1);
            if (!kOut || outCap < sizeof(micant::abi::MicaWtsSessionRecord)) {
                req.status = 122u;
                return 0u;
            }
            micant::abi::MicaWtsSessionRecord rec{};
            req.status = nw.querySession(callerPid, req.param1, s0, s1, rec);
            if (req.status == 0u) {
                std::memcpy(kOut, &rec, sizeof(rec));
                outBytes = static_cast<uint32_t>(sizeof(rec));
                req.outCount = 1u;
            }
            return 0u;
        }
        case micant::abi::MICA_NW_OP_WTS_PID_TO_SESSION: {
            uint32_t targetPid = req.param1;
            bool exists = (targetPid == 0u || targetPid == 4u);
            if (!exists) {
                const auto* sl = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().findProcessByPid(targetPid);
                exists = (sl != nullptr && sl->inUse && sl->state != micant::km::ps_baremetal::Cr3ProcState::Free);
            }
            if (!exists) {
                req.status = 87u; // ERROR_INVALID_PARAMETER
            } else {
                req.outCount = micant::km::net_wts_baremetal::BareMetalNetWtsEngine::sessionIdForPid(targetPid);
                req.status   = 0u;
            }
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ENUM_USERS: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaLmUserRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = nw.enumUsers(reinterpret_cast<micant::abi::MicaLmUserRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount = cnt; req.totalCount = tot;
            outBytes = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaLmUserRecord));
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_GET_USER: {
            if (!kOut || outCap < sizeof(micant::abi::MicaLmUserRecord)) { req.status = 122u; return 0u; }
            micant::abi::MicaLmUserRecord rec{};
            req.status = nw.getUser(req.name, rec);
            if (req.status == 0u) { std::memcpy(kOut, &rec, sizeof(rec)); outBytes = sizeof(rec); req.outCount = 1u; }
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ADD_USER: {
            req.status = nw.addUser(req.name, req.text1, req.text2, req.param1, req.param2);
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_DEL_USER: {
            req.status = nw.delUser(req.name);
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ENUM_GROUPS: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaLmGroupRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = nw.enumGroups(reinterpret_cast<micant::abi::MicaLmGroupRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount = cnt; req.totalCount = tot;
            outBytes = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaLmGroupRecord));
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ADD_GROUP: {
            req.status = nw.addGroup(req.name, req.text1);
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_DEL_GROUP: {
            req.status = nw.delGroup(req.name);
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ENUM_USER_GROUPS: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaLmGroupRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = nw.enumUserGroups(req.name, reinterpret_cast<micant::abi::MicaLmGroupRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount = cnt; req.totalCount = tot;
            outBytes = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaLmGroupRecord));
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ENUM_SHARES: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaLmShareRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = nw.enumShares(reinterpret_cast<micant::abi::MicaLmShareRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount = cnt; req.totalCount = tot;
            outBytes = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaLmShareRecord));
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_GET_SHARE: {
            if (!kOut || outCap < sizeof(micant::abi::MicaLmShareRecord)) { req.status = 122u; return 0u; }
            micant::abi::MicaLmShareRecord rec{};
            req.status = nw.getShare(req.name, rec);
            if (req.status == 0u) { std::memcpy(kOut, &rec, sizeof(rec)); outBytes = sizeof(rec); req.outCount = 1u; }
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_ADD_SHARE: {
            req.status = nw.addShare(req.name, req.text1, req.text2, req.param1, req.param2);
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_DEL_SHARE: {
            req.status = nw.delShare(req.name);
            return 0u;
        }
        case micant::abi::MICA_NW_OP_LM_SERVER_INFO: {
            if (!kOut || outCap < sizeof(micant::abi::MicaLmServerInfo)) { req.status = 122u; return 0u; }
            micant::abi::MicaLmServerInfo info{};
            nw.queryServerInfo(info);
            std::memcpy(kOut, &info, sizeof(info));
            outBytes = sizeof(info);
            req.outCount = 1u;
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

KernelTuSingletonAddrs SeDbgProbeTuSingletons74() noexcept {
    return HalpCaptureLocalSingletons74();
}

namespace {

static micant::km::smp_baremetal::TicketSpinLock s_ioRingFsLock83{};
static micant::km::smp_baremetal::TicketSpinLock s_ioRingBounceLock83{};
static uint8_t s_ioRingBounce83[4096]{};

static uint32_t HalpIoRingReadFile83(
    uint64_t rawHandle, uint64_t fileOffset, uint8_t* kDst, uint32_t len, uint32_t& outRead
) noexcept {
    outRead = 0u;
    if (!kDst) return 0x80070057u;
    s_ioRingFsLock83.lock();
    auto* he = lookupKernelFileHandle(rawHandle);
    if (!he || he->isDirectory) {
        s_ioRingFsLock83.unlock();
        return 0x80070006u; // E_HANDLE
    }
    if (len == 0u) {
        s_ioRingFsLock83.unlock();
        return 0u;
    }
    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
        size_t ccRead = 0u;
        bool ok = micant::km::cc_baremetal::BareMetalCacheManager::get().copyRead(
            he->ccMapIdx, fileOffset, kDst, len, he->noBuffering, ccRead
        );
        s_ioRingFsLock83.unlock();
        if (!ok) return 0x8007001Fu; // HRESULT_FROM_WIN32(ERROR_GEN_FAILURE)
        outRead = static_cast<uint32_t>(ccRead);
        return 0u;
    }
    auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
    size_t total = 0u;
    if (!ntfs.readFile(he->path, s_ntfsSyscallReadBuf, sizeof(s_ntfsSyscallReadBuf), total)) {
        s_ioRingFsLock83.unlock();
        return 0x8007001Fu;
    }
    size_t avail = (fileOffset < total) ? (total - static_cast<size_t>(fileOffset)) : 0u;
    size_t toCopy = (len < avail) ? len : avail;
    if (toCopy > 0u) std::memcpy(kDst, s_ntfsSyscallReadBuf + fileOffset, toCopy);
    s_ioRingFsLock83.unlock();
    outRead = static_cast<uint32_t>(toCopy);
    return 0u;
}

static uint32_t HalpIoRingWriteFile83(
    uint64_t rawHandle, uint64_t fileOffset, const uint8_t* kSrc, uint32_t len, uint32_t& outWritten
) noexcept {
    outWritten = 0u;
    if (!kSrc && len > 0u) return 0x80070057u;
    s_ioRingFsLock83.lock();
    auto* he = lookupKernelFileHandle(rawHandle);
    if (!he || he->isDirectory) {
        s_ioRingFsLock83.unlock();
        return 0x80070006u;
    }
    if (len == 0u) {
        s_ioRingFsLock83.unlock();
        return 0u;
    }
    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
        size_t ccWritten = 0u;
        uint64_t newFileSz = he->fileSize;
        bool ok = micant::km::cc_baremetal::BareMetalCacheManager::get().copyWrite(
            he->ccMapIdx, fileOffset, kSrc, len, he->writeThrough, he->noBuffering, ccWritten, newFileSz
        );
        if (ok) he->fileSize = newFileSz;
        s_ioRingFsLock83.unlock();
        if (!ok) return 0x8007001Fu;
        outWritten = static_cast<uint32_t>(ccWritten);
        return 0u;
    }
    if (fileOffset + len > sizeof(s_ntfsSyscallWriteBuf)) {
        s_ioRingFsLock83.unlock();
        return 0x80070057u;
    }
    auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
    size_t existing = 0u;
    if (he->fileSize > 0u) {
        ntfs.readFile(he->path, s_ntfsSyscallWriteBuf, sizeof(s_ntfsSyscallWriteBuf), existing);
    }
    if (fileOffset > existing) {
        std::memset(s_ntfsSyscallWriteBuf + existing, 0, static_cast<size_t>(fileOffset) - existing);
    }
    std::memcpy(s_ntfsSyscallWriteBuf + fileOffset, kSrc, len);
    size_t newTotal = static_cast<size_t>(fileOffset) + len;
    if (existing > newTotal) newTotal = existing;
    bool ok = ntfs.writeFile(he->path, s_ntfsSyscallWriteBuf, newTotal);
    if (ok) he->fileSize = newTotal;
    s_ioRingFsLock83.unlock();
    if (!ok) return 0x8007001Fu;
    outWritten = len;
    return 0u;
}

static uint32_t HalpIoRingFlushFile83(uint64_t rawHandle) noexcept {
    s_ioRingFsLock83.lock();
    auto* he = lookupKernelFileHandle(rawHandle);
    if (!he || he->isDirectory) {
        s_ioRingFsLock83.unlock();
        return 0x80070006u;
    }
    bool ok = true;
    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
        ok = micant::km::cc_baremetal::BareMetalCacheManager::get().flushMap(
            he->ccMapIdx, true, false, false, nullptr
        );
    }
    s_ioRingFsLock83.unlock();
    return ok ? 0u : 0x8007001Fu;
}

[[gnu::noinline]] static uint32_t HalpExecuteIoRingSubmit83(
    uint32_t callerPid,
    uint64_t hIoRing,
    uint32_t& outSubmitted,
    const UserCopyCtx83& ucopy
) noexcept {
    auto& eng = micant::km::ioring_vm_theme83_baremetal::BareMetalIoRingVmTheme83Engine::get();
    micant::abi::MicaIoRingSqeWire sqes[micant::km::ioring_vm_theme83_baremetal::BareMetalIoRingVmTheme83Engine::MAX_SQ_ENTRIES]{};
    uint32_t count = 0u;
    uint64_t hCompEvent = 0ULL;
    uint32_t drHr = eng.drainSqForSubmit(callerPid, hIoRing, sqes, 16u, count, hCompEvent);
    if (drHr != 0u) return drHr;

    for (uint32_t i = 0u; i < count; ++i) {
        const auto& s = sqes[i];
        micant::abi::MicaIoRingCqe cqe{};
        cqe.userData = s.userData;
        uint32_t bytesXfer = 0u;

        switch (s.opCode) {
            case micant::abi::MICA_IORING_OP_NOP:
                cqe.resultCode  = 0;
                cqe.information = 0ULL;
                break;

            case micant::abi::MICA_IORING_OP_REGISTER_FILES: {
                uint32_t n = s.length;
                if (n > 8u) {
                    cqe.resultCode = static_cast<int32_t>(0x80070057u);
                } else {
                    uint64_t handles[8]{};
                    if (n > 0u && (s.bufRefVal == 0ULL || !ucopy.readUser(ucopy.ctx, handles, s.bufRefVal, n * sizeof(uint64_t)))) {
                        cqe.resultCode = static_cast<int32_t>(0x80070057u);
                    } else {
                        cqe.resultCode  = static_cast<int32_t>(eng.registerFiles(callerPid, hIoRing, handles, n));
                        cqe.information = n;
                    }
                }
                break;
            }

            case micant::abi::MICA_IORING_OP_REGISTER_BUFFERS: {
                struct IoRingBufWire { uint64_t addr; uint32_t len; uint32_t pad; };
                uint32_t n = s.length;
                if (n > 8u) {
                    cqe.resultCode = static_cast<int32_t>(0x80070057u);
                } else {
                    IoRingBufWire bw[8]{};
                    if (n > 0u && (s.bufRefVal == 0ULL || !ucopy.readUser(ucopy.ctx, bw, s.bufRefVal, n * sizeof(IoRingBufWire)))) {
                        cqe.resultCode = static_cast<int32_t>(0x80070057u);
                    } else {
                        uint64_t addrs[8]{};
                        uint32_t lens[8]{};
                        for (uint32_t k = 0u; k < n; ++k) { addrs[k] = bw[k].addr; lens[k] = bw[k].len; }
                        cqe.resultCode  = static_cast<int32_t>(eng.registerBuffers(callerPid, hIoRing, addrs, lens, n));
                        cqe.information = n;
                    }
                }
                break;
            }

            case micant::abi::MICA_IORING_OP_READ: {
                uint64_t rawFile = 0ULL, dstVa = 0ULL;
                uint32_t len = (s.length <= sizeof(s_ioRingBounce83)) ? s.length : static_cast<uint32_t>(sizeof(s_ioRingBounce83));
                if (!eng.resolveFileRef(callerPid, hIoRing, s.fileRefKind, s.fileRefVal, rawFile)) {
                    cqe.resultCode = static_cast<int32_t>(0x80070006u);
                } else if (!eng.resolveBufRef(callerPid, hIoRing, s.bufRefKind, s.bufRefVal, s.bufOffset, len, dstVa)) {
                    cqe.resultCode = static_cast<int32_t>(0x80070057u);
                } else {
                    s_ioRingBounceLock83.lock();
                    uint32_t got = 0u;
                    uint32_t hr = HalpIoRingReadFile83(rawFile, s.fileOffset, s_ioRingBounce83, len, got);
                    if (hr == 0u && got > 0u) {
                        if (!ucopy.writeUser(ucopy.ctx, dstVa, s_ioRingBounce83, got)) {
                            hr = 0x800703E6u; // ERROR_NOACCESS
                            got = 0u;
                        }
                    }
                    s_ioRingBounceLock83.unlock();
                    cqe.resultCode  = static_cast<int32_t>(hr);
                    cqe.information = got;
                    bytesXfer       = got;
                }
                break;
            }

            case micant::abi::MICA_IORING_OP_WRITE: {
                uint64_t rawFile = 0ULL, srcVa = 0ULL;
                uint32_t len = (s.length <= sizeof(s_ioRingBounce83)) ? s.length : static_cast<uint32_t>(sizeof(s_ioRingBounce83));
                if (!eng.resolveFileRef(callerPid, hIoRing, s.fileRefKind, s.fileRefVal, rawFile)) {
                    cqe.resultCode = static_cast<int32_t>(0x80070006u);
                } else if (!eng.resolveBufRef(callerPid, hIoRing, s.bufRefKind, s.bufRefVal, s.bufOffset, len, srcVa)) {
                    cqe.resultCode = static_cast<int32_t>(0x80070057u);
                } else {
                    s_ioRingBounceLock83.lock();
                    uint32_t wrote = 0u;
                    uint32_t hr = 0u;
                    if (len > 0u && !ucopy.readUser(ucopy.ctx, s_ioRingBounce83, srcVa, len)) {
                        hr = 0x800703E6u;
                    } else {
                        hr = HalpIoRingWriteFile83(rawFile, s.fileOffset, s_ioRingBounce83, len, wrote);
                    }
                    s_ioRingBounceLock83.unlock();
                    cqe.resultCode  = static_cast<int32_t>(hr);
                    cqe.information = wrote;
                    bytesXfer       = wrote;
                }
                break;
            }

            case micant::abi::MICA_IORING_OP_FLUSH: {
                uint64_t rawFile = 0ULL;
                if (!eng.resolveFileRef(callerPid, hIoRing, s.fileRefKind, s.fileRefVal, rawFile)) {
                    cqe.resultCode = static_cast<int32_t>(0x80070006u);
                } else {
                    cqe.resultCode  = static_cast<int32_t>(HalpIoRingFlushFile83(rawFile));
                    cqe.information = 0ULL;
                }
                break;
            }

            case micant::abi::MICA_IORING_OP_CANCEL: {
                cqe.resultCode  = 0;
                cqe.information = 0ULL;
                break;
            }

            default:
                cqe.resultCode  = static_cast<int32_t>(0x80070057u);
                cqe.information = 0ULL;
                break;
        }
        eng.pushCqe(callerPid, hIoRing, cqe, bytesXfer);
    }

    if (count > 0u && hCompEvent != 0ULL) {
        HalpSignalOverlappedEvent(callerPid, hCompEvent);
    }
    outSubmitted = count;
    return 0u;
}

} // anonymous namespace

uint32_t HalpExecuteIoRingVmThemeOp83(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaIoRingVmThemeOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes,
    const UserCopyCtx83& ucopy
) noexcept {
    auto& eng = micant::km::ioring_vm_theme83_baremetal::BareMetalIoRingVmTheme83Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M83_OP_IORING_QUERY_CAPS: {
            micant::abi::MicaIoRingCaps caps{};
            eng.queryCaps(caps);
            if (kOut && outCap >= sizeof(caps)) {
                std::memcpy(kOut, &caps, sizeof(caps));
                outBytes = static_cast<uint32_t>(sizeof(caps));
            }
            req.outLen = static_cast<uint32_t>(sizeof(caps));
            req.status = 0u;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_CREATE: {
            uint64_t h = 0ULL;
            req.status = eng.createIoRing(
                callerPid, req.param3, req.flags, req.param4, req.param1, req.param2, h
            );
            req.handle = h;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_GET_INFO: {
            micant::abi::MicaIoRingInfo info{};
            req.status = eng.getInfo(callerPid, req.handle, info);
            if (req.status == 0u && kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
            }
            req.outLen = static_cast<uint32_t>(sizeof(info));
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_CLOSE: {
            req.status = eng.closeIoRing(callerPid, req.handle) ? 0u : 0x80070006u;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_SET_EVENT: {
            req.status = eng.setCompletionEvent(callerPid, req.handle, req.val64B);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_QUEUE_SQE: {
            if (!kIn || inBytes < sizeof(micant::abi::MicaIoRingSqeWire)) {
                req.status = 0x80070057u;
                return 0u;
            }
            micant::abi::MicaIoRingSqeWire sqe{};
            std::memcpy(&sqe, kIn, sizeof(sqe));
            req.status = eng.queueSqe(callerPid, req.handle, sqe);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_SUBMIT: {
            uint32_t submitted = 0u;
            req.status = HalpExecuteIoRingSubmit83(callerPid, req.handle, submitted, ucopy);
            req.param4 = submitted;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_IORING_POP_CQE: {
            micant::abi::MicaIoRingCqe cqe{};
            req.status = eng.popCqe(callerPid, req.handle, cqe);
            if (req.status == 0u && kOut && outCap >= sizeof(cqe)) {
                std::memcpy(kOut, &cqe, sizeof(cqe));
                outBytes = static_cast<uint32_t>(sizeof(cqe));
            }
            req.outLen = static_cast<uint32_t>(sizeof(cqe));
            return 0u;
        }

        case micant::abi::MICA_M83_OP_VM_ALLOC2: {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            auto* proc = mp.findProcessByPidMut(callerPid);
            if (!proc || proc->cr3Phys == 0ULL) { req.status = 0xC000000Du; return 0u; }
            uint32_t allocType = req.flags;
            uint32_t protect   = req.param1;
            uint64_t baseVa    = req.val64;
            size_t   regSize   = static_cast<size_t>(req.val64B);
            micant::NtStatus st = micant::NtStatus::InvalidParameter;

            if ((allocType & micant::abi::MICA_MEM_RESERVE_PLACEHOLDER) != 0u) {
                s_procVmLock.lock();
                st = proc->vadTable.reservePlaceholder(baseVa, regSize, baseVa);
                s_procVmLock.unlock();
                if (NT_SUCCESS(st)) eng.noteVmPlaceholderCreated();
            } else if ((allocType & micant::abi::MICA_MEM_REPLACE_PLACEHOLDER) != 0u) {
                s_procVmLock.lock();
                st = proc->vadTable.replacePlaceholderPrivate(proc->cr3Phys, baseVa, regSize, allocType, protect);
                s_procVmLock.unlock();
                if (NT_SUCCESS(st)) eng.noteVmPlaceholderReplaced();
            } else {
                s_procVmLock.lock();
                st = proc->vadTable.allocateVirtualMemory(proc->cr3Phys, baseVa, regSize, allocType, protect);
                s_procVmLock.unlock();
            }
            req.val64  = baseVa;
            req.status = static_cast<uint32_t>(st);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_VM_FREE_PLACEHOLDER: {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            auto* proc = mp.findProcessByPidMut(callerPid);
            if (!proc || proc->cr3Phys == 0ULL) { req.status = 0xC000000Du; return 0u; }
            uint32_t freeType = req.flags;
            uint64_t baseVa   = req.val64;
            size_t   regSize  = static_cast<size_t>(req.val64B);
            micant::NtStatus st = micant::NtStatus::InvalidParameter;

            if ((freeType & micant::abi::MICA_MEM_PRESERVE_PLACEHOLDER) != 0u) {
                s_procVmLock.lock();
                st = proc->vadTable.splitPlaceholder(baseVa, regSize);
                s_procVmLock.unlock();
                if (NT_SUCCESS(st)) eng.noteVmPlaceholderSplit();
            } else if ((freeType & micant::abi::MICA_MEM_COALESCE_PLACEHOLDERS) != 0u) {
                s_procVmLock.lock();
                st = proc->vadTable.coalescePlaceholders(baseVa, regSize);
                s_procVmLock.unlock();
                if (NT_SUCCESS(st)) eng.noteVmPlaceholderCoalesced();
            } else {
                s_procVmLock.lock();
                st = proc->vadTable.freeVirtualMemory(proc->cr3Phys, baseVa, regSize, freeType);
                s_procVmLock.unlock();
            }
            req.status = static_cast<uint32_t>(st);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_VM_MAP_VIEW3: {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            auto* proc = mp.findProcessByPidMut(callerPid);
            if (!proc || proc->cr3Phys == 0ULL) { req.status = 0xC000000Du; return 0u; }
            bool replacePh = (req.flags & micant::abi::MICA_MEM_REPLACE_PLACEHOLDER) != 0u;
            uint64_t outVa = 0ULL, outSz = 0ULL;
            s_procVmLock.lock();
            uint32_t st = micant::km::section_baremetal::BareMetalSectionManager::get().mapViewOfSectionAtVa(
                req.handle, callerPid, proc->cr3Phys, proc->vadTable,
                req.val64, static_cast<uint64_t>(req.param3), req.val64B,
                req.param1, replacePh, outVa, outSz
            );
            s_procVmLock.unlock();
            if (st == 0u) {
                eng.noteVmMapView3();
                if (replacePh) eng.noteVmPlaceholderReplaced();
            }
            req.val64  = outVa;
            req.val64B = outSz;
            req.status = st;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_VM_OFFER:
        case micant::abi::MICA_M83_OP_VM_RECLAIM:
        case micant::abi::MICA_M83_OP_VM_DISCARD: {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            auto* proc = mp.findProcessByPidMut(callerPid);
            if (!proc || proc->cr3Phys == 0ULL) { req.status = 0xC000000Du; return 0u; }
            uint32_t vmOp = (req.op == micant::abi::MICA_M83_OP_VM_OFFER) ? 1u
                          : (req.op == micant::abi::MICA_M83_OP_VM_RECLAIM) ? 2u : 3u;
            uint32_t pagesAffected = 0u;
            s_procVmLock.lock();
            micant::NtStatus st = proc->vadTable.offerReclaimDiscardPages(
                proc->cr3Phys, req.val64, static_cast<size_t>(req.val64B), vmOp, pagesAffected
            );
            s_procVmLock.unlock();
            if (NT_SUCCESS(st)) {
                if (vmOp == 1u)      eng.noteVmOffered(pagesAffected);
                else if (vmOp == 2u) eng.noteVmReclaimed(pagesAffected);
                else                 eng.noteVmDiscarded(pagesAffected);
            }
            req.param4 = pagesAffected;
            req.status = static_cast<uint32_t>(st);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_THEME_OPEN: {
            uint64_t h = 0ULL;
            req.status = eng.openTheme(callerPid, req.handle, req.className, req.param3, h);
            req.handle = h;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_THEME_CLOSE: {
            req.status = eng.closeTheme(callerPid, req.handle) ? 0u : 0x80070006u;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_THEME_QUERY: {
            uint32_t val = 0u;
            req.status = eng.queryTheme(
                callerPid, req.handle, req.flags, req.param1, req.param2, req.param3, val
            );
            req.param4 = val;
            return 0u;
        }

        case micant::abi::MICA_M83_OP_THEME_DRAW: {
            req.status = eng.drawTheme(callerPid, req.handle);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_SHCORE_SET_DPI: {
            req.status = eng.setProcessDpiAwareness(callerPid, req.param1);
            return 0u;
        }

        case micant::abi::MICA_M83_OP_SHCORE_GET_DPI: {
            req.param1 = eng.getProcessDpiAwareness(callerPid);
            req.status = 0u;
            return 0u;
        }

        default:
            req.status = 0x80070057u;
            return 0u;
    }
}

uint32_t HalpExecuteCfgHidAuthzPdhOp84(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaCfgHidAuthzPdhOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::cfg_hid_authz_pdh84_baremetal::BareMetalCfgHidAuthzPdh84Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M84_OP_CM_LOCATE: {
            uint32_t di = 0u;
            req.status = eng.cmLocate(req.pathA[0] ? req.pathA : nullptr, di);
            req.param2 = di;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_CM_GET_CHILD:
        case micant::abi::MICA_M84_OP_CM_GET_SIBLING:
        case micant::abi::MICA_M84_OP_CM_GET_PARENT: {
            uint32_t nextDi = 0u;
            req.status = eng.cmNavigate(req.op, req.param1, nextDi);
            req.param2 = nextDi;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_CM_GET_STATUS: {
            uint32_t st = 0u, pr = 0u;
            req.status = eng.cmGetStatus(req.param1, st, pr);
            req.param2 = st;
            req.param3 = pr;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_CM_GET_DEV_ID: {
            uint32_t chars = 0u;
            req.status = eng.cmGetDevId(req.param1, reinterpret_cast<char*>(kOut), outCap, chars);
            req.outLen = chars;
            if (req.status == 0u && kOut && (chars + 1u) <= outCap) outBytes = chars + 1u;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_CM_GET_ID_LIST: {
            uint32_t bytes = 0u;
            req.status = eng.cmGetIdList(req.pathA[0] ? req.pathA : nullptr, reinterpret_cast<char*>(kOut), outCap, bytes);
            req.outLen = bytes;
            if (req.status == 0u && kOut && bytes <= outCap) outBytes = bytes;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_CM_GET_PROP: {
            uint32_t bytes = 0u;
            req.status = eng.cmGetProp(req.param1, req.param3, reinterpret_cast<char*>(kOut), outCap, bytes);
            req.outLen = bytes;
            if (req.status == 0u && kOut && bytes <= outCap) outBytes = bytes;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_HID_QUERY_ATTRS: {
            uint16_t vid = 0u, pid = 0u, ver = 0u;
            req.status = eng.hidQueryAttrs(req.handle, vid, pid, ver);
            req.param2 = (static_cast<uint32_t>(vid) << 16) | static_cast<uint32_t>(pid);
            req.param4 = ver;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_HID_GET_CAPS: {
            uint16_t caps[32]{};
            req.status = eng.hidGetCaps(req.handle, caps);
            req.outLen = 64u;
            if (kOut && outCap >= 64u) {
                std::memcpy(kOut, caps, 64u);
                outBytes = 64u;
            }
            return 0u;
        }
        case micant::abi::MICA_M84_OP_HID_GET_STRING: {
            uint32_t bytes = 0u;
            req.status = eng.hidGetString(req.handle, req.param1, reinterpret_cast<char*>(kOut), outCap, bytes);
            req.outLen = bytes;
            if (req.status == 0u && kOut && bytes <= outCap) outBytes = bytes;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_AUTHZ_INIT_RM: {
            uint64_t h = 0ULL;
            req.status = eng.authzInitRm(callerPid, req.flags, req.pathA, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_AUTHZ_FREE_RM: {
            req.status = eng.authzFreeRm(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_AUTHZ_INIT_CTX_SID: {
            uint64_t h = 0ULL;
            req.status = eng.authzInitCtxFromSid(callerPid, req.handle2, kIn, inBytes, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_AUTHZ_INIT_CTX_TOK: {
            static constexpr uint8_t kSysSid[12] = { 1, 1, 0,0,0,0,0,5, 18,0,0,0 };
            uint64_t h = 0ULL;
            req.status = eng.authzInitCtxFromSid(callerPid, req.handle2, kSysSid, sizeof(kSysSid), h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_AUTHZ_FREE_CTX: {
            req.status = eng.authzFreeCtx(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_AUTHZ_ACCESS_CHECK: {
            uint32_t granted = 0u, err = 5u;
            bool daclPresent = (req.flags & 1u) != 0u;
            req.status = eng.authzAccessCheck(callerPid, req.handle, req.param1, kIn, inBytes, daclPresent, granted, err);
            req.param2 = granted;
            req.param3 = err;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_OPEN_QUERY: {
            uint64_t h = 0ULL;
            req.status = eng.pdhOpenQuery(callerPid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_CLOSE_QUERY: {
            req.status = eng.pdhCloseQuery(callerPid, req.handle) ? 0u : 0xC0000BBCu;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_ADD_COUNTER: {
            uint64_t hc = 0ULL;
            req.status  = eng.pdhAddCounter(callerPid, req.handle, req.pathA, hc);
            req.handle2 = hc;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_REMOVE_COUNTER: {
            req.status = eng.pdhRemoveCounter(callerPid, req.handle) ? 0u : 0xC0000BBCu;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_COLLECT: {
            micant::km::cfg_hid_authz_pdh84_baremetal::BareMetalCfgHidAuthzPdh84Engine::LivePerfSnapshot snap{};
            snap.freeRamBytes = static_cast<uint64_t>(micant::km::mm_baremetal::BareMetalPfnAllocator::get().getFreePages()) * 4096ULL;
            snap.onlineCores  = micant::km::smp_baremetal::BareMetalSmpEngine::get().getOnlineCoreCount();
            snap.uptimeMs     = HalpQueryMonotonicMs();
            uint32_t procs = 2u;
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            for (size_t i = 0u; i < micant::km::ps_baremetal::BareMetalCr3ProcessManager::MAX_PROCS; ++i) {
                const auto* sl = mp.getSlot(i);
                if (sl && sl->inUse && sl->state != micant::km::ps_baremetal::Cr3ProcState::Terminated &&
                    sl->state != micant::km::ps_baremetal::Cr3ProcState::Free) {
                    ++procs;
                }
            }
            snap.activeProcs = procs;
            req.status = eng.pdhCollectQueryData(callerPid, req.handle, snap);
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_GET_FMT_VALUE: {
            uint64_t v = 0ULL;
            uint32_t cs = 0u;
            req.status = eng.pdhGetFormattedValue(callerPid, req.handle, req.param1, v, cs);
            req.val64  = v;
            req.param2 = cs;
            return 0u;
        }
        case micant::abi::MICA_M84_OP_PDH_VALIDATE_PATH: {
            req.status = (eng.classifyPdhPath(req.pathA) != 0u) ? 0u : 0xC0000BB8u;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM85Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaWinInetAvrtImmMsImgOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::wininet_avrt_imm_msimg85_baremetal::BareMetalM85Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M85_OP_INET_OPEN: {
            uint64_t h = 0ULL;
            req.status = eng.inetOpen(callerPid, req.textA, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_CONNECT: {
            uint64_t h = 0ULL;
            req.status = eng.inetConnect(callerPid, req.handle2, req.textA, static_cast<uint16_t>(req.param1), h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_OPEN_REQ: {
            uint64_t h = 0ULL;
            req.status = eng.inetOpenRequest(callerPid, req.handle2, req.textB, req.textA, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_SEND_REQ: {
            uint32_t code = 0u;
            req.status = eng.inetSendRequest(callerPid, req.handle, code);
            req.param3 = code;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_QUERY_INFO: {
            uint32_t bytes = 0u, num = 0u;
            req.status = eng.inetQueryInfo(callerPid, req.handle, req.param2, reinterpret_cast<char*>(kOut), outCap, bytes, num);
            req.outLen = bytes;
            req.param3 = num;
            if (req.status == 0u && kOut && bytes <= outCap) outBytes = bytes;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_READ: {
            uint32_t rd = 0u;
            req.status = eng.inetReadFile(callerPid, req.handle, kOut, outCap, rd);
            req.outLen = rd;
            outBytes   = rd;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_CLOSE: {
            req.status = eng.inetCloseHandle(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_SET_COOKIE: {
            char valA[64]{};
            uint32_t n = (kIn && inBytes > 0u) ? ((inBytes < sizeof(valA) - 1u) ? inBytes : static_cast<uint32_t>(sizeof(valA) - 1u)) : 0u;
            if (n > 0u) std::memcpy(valA, kIn, n);
            valA[n] = '\0';
            req.status = eng.inetSetCookie(callerPid, req.textA, req.textB, valA);
            return 0u;
        }
        case micant::abi::MICA_M85_OP_INET_GET_COOKIE: {
            uint32_t bytes = 0u;
            req.status = eng.inetGetCookie(callerPid, req.textA, req.textB, reinterpret_cast<char*>(kOut), outCap, bytes);
            req.outLen = bytes;
            if (req.status == 0u && kOut && bytes <= outCap) outBytes = bytes;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_AVRT_SET_CHARS: {
            uint64_t h = 0ULL;
            uint32_t idx = req.param2;
            req.status = eng.avrtSetTask(callerPid, req.textA, idx, h);
            req.handle = h;
            req.param2 = idx;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_AVRT_REVERT: {
            req.status = eng.avrtRevert(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_AVRT_SET_PRIO: {
            req.status = eng.avrtSetPriority(callerPid, req.handle, static_cast<int32_t>(req.param1));
            return 0u;
        }
        case micant::abi::MICA_M85_OP_AVRT_QUERY_RESP: {
            uint32_t resp = 0u;
            req.status = eng.avrtQueryResponsiveness(callerPid, req.handle, resp);
            req.param3 = resp;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_CREATE_CTX: {
            uint64_t h = 0ULL;
            req.status = eng.immCreateCtx(callerPid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_DESTROY_CTX: {
            req.status = eng.immDestroyCtx(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_ASSOC_CTX: {
            uint64_t prev = 0ULL;
            req.status  = eng.immAssocCtx(callerPid, req.handle, req.handle2, prev);
            req.handle2 = prev;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_GET_CTX: {
            uint64_t h = 0ULL;
            req.status  = eng.immGetCtx(callerPid, req.handle, h);
            req.handle2 = h;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_SET_OPEN: {
            req.status = eng.immSetOpen(callerPid, req.handle, req.param1);
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_GET_OPEN: {
            uint32_t op = 0u;
            req.status = eng.immGetOpen(callerPid, req.handle, op);
            req.param1 = op;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_SET_CONV: {
            req.status = eng.immSetConv(callerPid, req.handle, req.param1, req.param2);
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_GET_CONV: {
            uint32_t cv = 0u, sn = 0u;
            req.status = eng.immGetConv(callerPid, req.handle, cv, sn);
            req.param1 = cv;
            req.param2 = sn;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_SET_COMP: {
            req.status = eng.immSetComp(callerPid, req.handle, kIn, inBytes);
            return 0u;
        }
        case micant::abi::MICA_M85_OP_IMM_GET_COMP: {
            uint32_t bytes = 0u;
            req.status = eng.immGetComp(callerPid, req.handle, kOut, outCap, bytes);
            req.outLen = bytes;
            if (req.status == 0u && kOut && bytes <= outCap) outBytes = bytes;
            return 0u;
        }
        case micant::abi::MICA_M85_OP_MSIMG_RECORD_BLT: {
            eng.recordMsImgBlt(req.param1, req.param2);
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM86Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaCabMprXInputDsoundOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::cab_mpr_xinput_dsound86_baremetal::BareMetalM86Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M86_OP_CAB_CREATE_COMP: {
            uint64_t h = 0ULL;
            req.status = eng.cabCreate(callerPid, false, req.param1, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_CAB_COMPRESS: {
            uint32_t ol = 0u;
            req.status = eng.cabCompress(callerPid, req.handle, kIn, inBytes, kOut, outCap, ol);
            req.outLen = ol;
            if (req.status == 0u && kOut && ol <= outCap) outBytes = ol;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_CAB_CLOSE_COMP:
        case micant::abi::MICA_M86_OP_CAB_CLOSE_DECOMP: {
            req.status = eng.cabClose(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_CAB_CREATE_DECOMP: {
            uint64_t h = 0ULL;
            req.status = eng.cabCreate(callerPid, true, req.param1, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_CAB_DECOMPRESS: {
            uint32_t ol = 0u;
            req.status = eng.cabDecompress(callerPid, req.handle, kIn, inBytes, kOut, outCap, ol);
            req.outLen = ol;
            if (req.status == 0u && kOut && ol <= outCap) outBytes = ol;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_CAB_RESET: {
            req.status = eng.cabReset(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_CAB_QUERY_INFO: {
            uint32_t val = 0u;
            req.status = eng.cabQueryInfo(callerPid, req.handle, req.param1, val);
            req.param3 = val;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_MPR_ADD_CONN: {
            req.status = eng.mprAddConnection(callerPid, req.textA, req.textB, req.param1, req.flags);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_MPR_CANCEL_CONN: {
            req.status = eng.mprCancelConnection(callerPid, req.textA);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_MPR_GET_CONN: {
            req.status = eng.mprGetConnection(callerPid, req.textA, req.textB, sizeof(req.textB));
            size_t len = 0u;
            while (len < sizeof(req.textB) && req.textB[len]) ++len;
            req.outLen = static_cast<uint32_t>(len + 1u);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_MPR_OPEN_ENUM: {
            uint64_t h = 0ULL;
            req.status = eng.mprOpenEnum(callerPid, req.param1, req.param2, req.flags, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_MPR_ENUM_NEXT: {
            uint32_t tp = 0u, sc = 0u, us = 0u;
            req.status = eng.mprEnumNext(callerPid, req.handle, req.textA, sizeof(req.textA), req.textB, sizeof(req.textB), tp, sc, us);
            req.param1 = tp;
            req.param2 = sc;
            req.param3 = us;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_MPR_CLOSE_ENUM: {
            req.status = eng.mprCloseEnum(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_XINPUT_GET_STATE: {
            uint32_t pkt = 0u, bt = 0u;
            uint64_t stk = 0ULL;
            req.status  = eng.xinputGetState(req.param1, pkt, bt, stk);
            req.param2  = pkt;
            req.param3  = bt;
            req.handle2 = stk;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_XINPUT_SET_STATE: {
            uint16_t lm = static_cast<uint16_t>(req.param2 & 0xFFFFu);
            uint16_t rm = static_cast<uint16_t>((req.param2 >> 16) & 0xFFFFu);
            req.status = eng.xinputSetState(req.param1, lm, rm);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_XINPUT_GET_CAPS: {
            uint32_t tsf = 0u, vm = 0u;
            req.status = eng.xinputGetCaps(req.param1, tsf, vm);
            req.param2 = tsf;
            req.param3 = vm;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_XINPUT_GET_BATT: {
            uint32_t tl = 0u;
            req.status = eng.xinputGetBattery(req.param1, tl);
            req.param2 = tl;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_XINPUT_ENABLE: {
            eng.xinputEnable(req.param1 != 0u);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_CREATE_DEV: {
            uint64_t h = 0ULL;
            req.status = eng.dsoundCreateDev(callerPid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_CLOSE_DEV:
        case micant::abi::MICA_M86_OP_DSOUND_CLOSE_BUF: {
            req.status = eng.dsoundCloseHandle(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_SET_COOP: {
            req.status = eng.dsoundSetCoop(callerPid, req.handle, req.handle2, req.param1);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_CREATE_BUF: {
            uint64_t bh = 0ULL;
            uint16_t ch = static_cast<uint16_t>(req.param3 & 0xFFFFu);
            uint16_t bps = static_cast<uint16_t>((req.param3 >> 16) & 0xFFFFu);
            req.status  = eng.dsoundCreateBuf(callerPid, req.handle, req.param1, req.param2, ch, bps, req.flags, bh);
            req.handle2 = bh;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_PLAY: {
            req.status = eng.dsoundPlay(callerPid, req.handle, req.flags);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_STOP: {
            req.status = eng.dsoundStop(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_SET_VOL: {
            req.status = eng.dsoundSetVolume(callerPid, req.handle, static_cast<int32_t>(req.param1));
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_GET_VOL: {
            int32_t v = 0;
            req.status = eng.dsoundGetVolume(callerPid, req.handle, v);
            req.param1 = static_cast<uint32_t>(v);
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_GET_POS: {
            uint32_t pc = 0u, wc = 0u, sf = 0u;
            req.status = eng.dsoundGetPos(callerPid, req.handle, pc, wc, sf);
            req.param1 = pc;
            req.param2 = wc;
            req.param3 = sf;
            return 0u;
        }
        case micant::abi::MICA_M86_OP_DSOUND_COMMIT_PCM: {
            req.status = eng.dsoundCommitPcm(callerPid, req.handle, req.param2, req.param3);
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM87Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaPropWerCryptAccOpReq& req,
    const uint8_t* /*kIn*/, uint32_t /*inBytes*/,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::propsys_wer_cryptnet_oleacc87_baremetal::BareMetalM87Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M87_OP_PROP_CREATE_STORE: {
            uint64_t h = 0ULL;
            req.status = eng.propCreateStore(callerPid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_PROP_CLOSE_STORE: {
            req.status = eng.propCloseStore(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_PROP_SET_VALUE: {
            req.status = eng.propSetValue(callerPid, req.handle, req.guid, req.param1, req.param2, req.param3, req.textA);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_PROP_GET_VALUE: {
            uint32_t vt = 0u, u32 = 0u;
            req.status = eng.propGetValue(callerPid, req.handle, req.guid, req.param1, vt, u32, req.textA, sizeof(req.textA));
            req.param2 = vt;
            req.param3 = u32;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_PROP_GET_COUNT: {
            uint32_t cnt = 0u;
            req.status = eng.propGetCount(callerPid, req.handle, cnt);
            req.param1 = cnt;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_PROP_GET_AT: {
            uint32_t pid = 0u;
            req.status = eng.propGetAt(callerPid, req.handle, req.param1, req.guid, pid);
            req.param2 = pid;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_PROP_COMMIT: {
            req.status = eng.propCommit(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_CREATE: {
            uint64_t h = 0ULL;
            req.status = eng.werCreate(callerPid, req.textA, req.param1, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_SET_PARAM: {
            req.status = eng.werSetParam(callerPid, req.handle, req.param1, req.textA, req.textB);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_ADD_DUMP: {
            req.status = eng.werAddDump(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_SUBMIT: {
            uint32_t sr = 0u;
            req.status = eng.werSubmit(callerPid, req.handle, req.param1, sr);
            req.param2 = sr;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_CLOSE: {
            req.status = eng.werClose(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_REG_MEMBLK: {
            req.status = eng.werRegisterMemBlk(callerPid, req.handle2, req.param1);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_WER_UNREG_MEMBLK: {
            req.status = eng.werUnregisterMemBlk(callerPid, req.handle2);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_CNET_RETRIEVE: {
            uint32_t dl = 0u, ch = 0u;
            req.status = eng.cryptNetRetrieve(req.textA, req.param1, req.flags, kOut, outCap, dl, ch);
            req.outLen = dl;
            req.param3 = ch;
            if (req.status == 0u && kOut && dl <= outCap) outBytes = dl;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_CNET_FLUSH_CACHE: {
            uint32_t fl = 0u;
            req.status = eng.cryptNetFlushCache(req.textA, fl);
            req.param3 = fl;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_CNET_CANCEL_REG: {
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_ACC_CREATE: {
            uint64_t h = 0ULL;
            req.status = eng.accCreate(callerPid, req.handle2, req.param1, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_ACC_CLOSE: {
            req.status = eng.accClose(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M87_OP_ACC_SET_PROP: {
            req.status = eng.accSetProp(callerPid, req.handle, req.param1, req.param2, req.textA);
            return 0u;
        }
        case micant::abi::MICA_M87_OP_ACC_GET_PROP: {
            uint32_t uv = 0u;
            req.status = eng.accGetProp(callerPid, req.handle, req.param1, uv, req.textA, sizeof(req.textA));
            req.param2 = uv;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM88Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaNetWlanBthOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::net_wlan_bth88_baremetal::BareMetalM88Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M88_OP_MSWSOCK_ACCEPTEX:
        case micant::abi::MICA_M88_OP_MSWSOCK_TRANSMITFILE:
        case micant::abi::MICA_M88_OP_MSWSOCK_CONNECTEX:
        case micant::abi::MICA_M88_OP_MSWSOCK_DISCONNECTEX:
        case micant::abi::MICA_M88_OP_MSWSOCK_RECVMSG:
            req.status = eng.noteMswsockOp(req.op, req.param1);
            return 0u;

        case micant::abi::MICA_M88_OP_DHCP_INIT:
        case micant::abi::MICA_M88_OP_DHCP_CLEANUP:
        case micant::abi::MICA_M88_OP_DHCP_UNDO_PARAMS:
            req.status = 0u;
            return 0u;

        case micant::abi::MICA_M88_OP_DHCP_REQUEST_PARAM: {
            uint32_t ol = 0u;
            req.status = eng.dhcpRequestParam(req.param1, kOut, outCap, ol);
            req.outLen = ol;
            if (req.status == 0u && kOut && ol <= outCap) outBytes = ol;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_DHCP_REG_CHANGE: {
            uint64_t h = 0ULL;
            req.status = eng.dhcpRegisterChange(callerPid, req.textA, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_DHCP_DEREG_CHANGE: {
            req.status = eng.dhcpCloseHandle(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_WLAN_OPEN: {
            uint32_t nv = 0u;
            uint64_t h = 0ULL;
            req.status = eng.wlanOpen(callerPid, req.param1, nv, h);
            req.param2 = nv;
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_WLAN_CLOSE: {
            req.status = eng.wlanClose(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_WLAN_ENUM_IF: {
            uint32_t st = 0u;
            req.status = eng.wlanEnumIf(callerPid, req.handle, req.guid, req.textA, sizeof(req.textA), st);
            req.param2 = 1u;
            req.param3 = st;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_WLAN_GET_NETS: {
            uint32_t sig = 0u, fl = 0u, tot = 0u;
            req.status = eng.wlanGetNet(
                callerPid, req.handle, req.param1,
                req.textA, sizeof(req.textA), req.textB, sizeof(req.textB),
                sig, fl, tot
            );
            req.param2 = sig;
            req.param3 = fl;
            req.outLen = tot;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_WLAN_SCAN: {
            req.status = eng.wlanScan(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M88_OP_WLAN_QUERY_IF: {
            uint32_t val = 0u;
            req.status = eng.wlanQueryIf(callerPid, req.handle, req.flags, val);
            req.param2 = val;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_FIND_FIRST_RAD: {
            uint64_t hf = 0ULL, hr = 0ULL;
            req.status  = eng.bthFindFirstRadio(callerPid, hf, hr);
            req.handle  = hf;
            req.handle2 = hr;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_FIND_NEXT_RAD: {
            uint64_t hr = 0ULL;
            req.status  = eng.bthFindNextRadio(callerPid, req.handle, hr);
            req.handle2 = hr;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_FIND_CLOSE_RAD:
        case micant::abi::MICA_M88_OP_BTH_FIND_CLOSE_DEV:
        case micant::abi::MICA_M88_OP_BTH_CLOSE_RADIO: {
            req.status = eng.bthCloseHandle(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_GET_RAD_INFO: {
            uint64_t addr = 0ULL;
            uint32_t cls = 0u, sm = 0u;
            req.status = eng.bthGetRadioInfo(callerPid, req.handle, addr, req.textA, sizeof(req.textA), cls, sm);
            req.val64  = addr;
            req.param2 = cls;
            req.param3 = sm;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_FIND_FIRST_DEV: {
            uint64_t hf = 0ULL, addr = 0ULL;
            uint32_t cls = 0u, fl = 0u;
            req.status = eng.bthFindFirstDev(callerPid, hf, addr, req.textA, sizeof(req.textA), cls, fl);
            req.handle = hf;
            req.val64  = addr;
            req.param2 = cls;
            req.param3 = fl;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_FIND_NEXT_DEV: {
            uint64_t addr = 0ULL;
            uint32_t cls = 0u, fl = 0u;
            req.status = eng.bthFindNextDev(callerPid, req.handle, addr, req.textA, sizeof(req.textA), cls, fl);
            req.val64  = addr;
            req.param2 = cls;
            req.param3 = fl;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_IS_DISCOVERABLE: {
            uint32_t b = 0u;
            req.status = eng.bthIsDiscoverable(callerPid, req.handle, b);
            req.param2 = b;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_IS_CONNECTABLE: {
            uint32_t b = 0u;
            req.status = eng.bthIsConnectable(callerPid, req.handle, b);
            req.param2 = b;
            return 0u;
        }
        case micant::abi::MICA_M88_OP_BTH_ENABLE_DISCOVERY: {
            uint32_t prev = 0u;
            req.status = eng.bthEnableDiscovery(callerPid, req.handle, req.param1 != 0u, prev);
            req.param2 = prev;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM89Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaHttpUrlCredScardOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::http_url_cred_scard89_baremetal::BareMetalM89Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_M89_OP_HTTP_INIT:
        case micant::abi::MICA_M89_OP_HTTP_TERM:
            req.status = 0u;
            return 0u;

        case micant::abi::MICA_M89_OP_HTTP_CREATE_SESS: {
            uint64_t h = 0ULL;
            req.status = eng.httpCreateSession(callerPid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_HTTP_CLOSE_SESS:
        case micant::abi::MICA_M89_OP_HTTP_CLOSE_UG:
        case micant::abi::MICA_M89_OP_HTTP_CLOSE_QUEUE: {
            req.status = eng.httpCloseHandle(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_HTTP_CREATE_UG: {
            uint64_t ug = 0ULL;
            req.status  = eng.httpCreateUrlGroup(callerPid, req.handle, ug);
            req.handle2 = ug;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_HTTP_ADD_URL: {
            req.status = eng.httpAddUrl(callerPid, req.handle, req.textA);
            return 0u;
        }
        case micant::abi::MICA_M89_OP_HTTP_REM_URL: {
            req.status = eng.httpRemoveUrl(callerPid, req.handle, req.textA, req.flags);
            return 0u;
        }
        case micant::abi::MICA_M89_OP_HTTP_CREATE_QUEUE: {
            uint64_t q = 0ULL;
            req.status = eng.httpCreateReqQueue(callerPid, req.flags, q);
            req.handle = q;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_URLMON_SET_OPT: {
            req.status = eng.urlmonSetOption(req.param1, req.textA);
            return 0u;
        }
        case micant::abi::MICA_M89_OP_URLMON_GET_OPT: {
            uint32_t ol = 0u;
            req.status = eng.urlmonGetOption(req.param1, reinterpret_cast<char*>(kOut), outCap, ol);
            req.outLen = ol;
            if (req.status == 0u && kOut && ol <= outCap) outBytes = ol;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_URLMON_NOTE_SNIFF: {
            eng.noteUrlmonSniff();
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_CREDUI_NOTE_OP: {
            eng.noteCredUiOp();
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_ESTABLISH: {
            uint64_t c = 0ULL;
            req.status = eng.scardEstablish(callerPid, req.param1, c);
            req.handle = c;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_RELEASE: {
            req.status = eng.scardRelease(callerPid, req.handle) ? 0u : 0x80100003u;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_IS_VALID: {
            req.status = eng.scardIsValid(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_LIST_READERS: {
            req.status = eng.scardListReaders(callerPid, req.handle, req.textA, sizeof(req.textA));
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_GET_STATUS: {
            uint32_t evSt = 0u, atrL = 0u;
            req.status = eng.scardGetStatus(callerPid, req.handle, evSt, kOut, outCap, atrL);
            req.param2 = evSt;
            req.param3 = atrL;
            if (req.status == 0u && kOut && atrL <= outCap) outBytes = atrL;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_CONNECT: {
            uint64_t card = 0ULL;
            uint32_t ap = 0u;
            req.status  = eng.scardConnect(callerPid, req.handle, req.param2, card, ap);
            req.handle2 = card;
            req.param2  = ap;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_DISCONNECT: {
            req.status = eng.scardDisconnect(callerPid, req.handle) ? 0u : 0x80100003u;
            return 0u;
        }
        case micant::abi::MICA_M89_OP_SCARD_TRANSMIT: {
            uint32_t ol = 0u;
            req.status = eng.scardTransmit(callerPid, req.handle, kIn, inBytes, kOut, outCap, ol);
            req.outLen = ol;
            if (req.status == 0u && kOut && ol <= outCap) outBytes = ol;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM90Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaRasNormCmsVhdOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& eng = micant::km::ras_norm_cms_vhd90_baremetal::BareMetalM90Engine::get();
    if (isAp) eng.noteApOp();
    outBytes = 0u;
    switch (req.op) {
        case micant::abi::MICA_M90_OP_RAS_ENUM_ENTRIES: {
            uint32_t ol = 0u, cnt = 0u;
            req.status = eng.rasEnumEntries(reinterpret_cast<char*>(kOut), outCap, ol, cnt);
            req.outLen = ol;
            req.param1 = cnt;
            if (req.status == 0u && kOut && ol <= outCap) outBytes = ol;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_RAS_DIAL: {
            uint64_t h = 0ULL;
            req.status = eng.rasDial(callerPid, req.textA, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_RAS_HANGUP: {
            req.status = eng.rasHangUp(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_RAS_GET_STATUS: {
            uint32_t stState = 0u;
            req.status = eng.rasGetStatus(callerPid, req.handle, req.textA, sizeof(req.textA),
                                          req.textB, sizeof(req.textB), stState);
            req.param1 = stState;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_RAS_ENUM_CONNS: {
            uint64_t hs[16]{};
            uint32_t cnt = 0u;
            req.status = eng.rasEnumConns(callerPid, hs, 16u, req.textA, sizeof(req.textA), cnt);
            req.param1 = cnt;
            uint32_t copyCnt = (cnt > 16u) ? 16u : cnt;
            uint32_t need = copyCnt * 8u;
            req.outLen = need;
            if (req.status == 0u && kOut && need > 0u && need <= outCap) {
                std::memcpy(kOut, hs, need);
                outBytes = need;
            }
            return 0u;
        }
        case micant::abi::MICA_M90_OP_NORM_NOTE_OP: {
            eng.noteNormOp(req.flags != 0u);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_CMS_OPEN_PROFILE: {
            uint64_t h = 0ULL;
            req.status = eng.cmsOpenProfile(callerPid, req.textA, req.param1, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_CMS_CLOSE_PROFILE:
        case micant::abi::MICA_M90_OP_CMS_DELETE_XFORM: {
            req.status = eng.cmsCloseHandle(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_CMS_GET_HEADER: {
            uint32_t cs = 0u;
            req.status = eng.cmsIsProfileValid(callerPid, req.handle, cs) ? 0u : 6u;
            req.param1 = cs;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_CMS_CREATE_XFORM: {
            uint64_t h = 0ULL;
            req.status = eng.cmsCreateTransform(callerPid, req.handle, req.param1, h);
            req.handle2 = h;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_CMS_NOTE_TRANSLATE: {
            req.status = eng.cmsNoteTranslate(callerPid, req.handle, req.param2);
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_CREATE:
        case micant::abi::MICA_M90_OP_VHD_OPEN: {
            uint64_t h = 0ULL;
            req.status = eng.vhdCreateOrOpen(callerPid, req.op == micant::abi::MICA_M90_OP_VHD_CREATE,
                                             req.flags, req.textA, req.val64, req.param1, req.param2, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_CLOSE: {
            req.status = eng.vhdClose(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_ATTACH: {
            uint32_t dnum = 0u;
            req.status = eng.vhdAttach(callerPid, req.handle, dnum);
            req.param2 = dnum;
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_DETACH: {
            req.status = eng.vhdDetach(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_GET_INFO: {
            uint64_t vs = 0ULL, ps = 0ULL;
            uint32_t bs = 0u, ss = 0u;
            uint8_t gd[16]{};
            req.status  = eng.vhdGetInfo(callerPid, req.handle, vs, ps, bs, ss, gd);
            req.val64   = vs;
            req.handle2 = ps;
            req.param1  = bs;
            req.param2  = ss;
            req.outLen  = 16u;
            if (req.status == 0u && kOut && outCap >= 16u) {
                std::memcpy(kOut, gd, 16u);
                outBytes = 16u;
            }
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_SET_INFO: {
            const uint8_t* gd = (kIn && inBytes >= 16u) ? kIn : nullptr;
            req.status = eng.vhdSetInfo(callerPid, req.handle, req.param2, gd);
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_GET_PHYS_PATH: {
            req.status = eng.vhdGetPhysicalPath(callerPid, req.handle, req.textA, sizeof(req.textA));
            return 0u;
        }
        case micant::abi::MICA_M90_OP_VHD_COMPACT: {
            uint64_t np = 0ULL;
            req.status = eng.vhdCompact(callerPid, req.handle, np);
            req.val64  = np;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM91Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaGlD3d9DiImgOpReq& req
) noexcept {
    auto& eng = micant::km::gl_d3d9_di_img91_baremetal::BareMetalM91Engine::get();
    if (isAp) eng.noteApOp();
    switch (req.op) {
        case micant::abi::MICA_M91_OP_WGL_CREATE_CTX: {
            uint64_t h = 0ULL;
            req.status = eng.wglCreateContext(callerPid, req.handle2, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M91_OP_WGL_DELETE_CTX: {
            req.status = eng.wglDeleteContext(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M91_OP_WGL_NOTE_DRAW: {
            req.status = eng.wglNoteDraw(callerPid, req.handle, req.param1);
            return 0u;
        }
        case micant::abi::MICA_M91_OP_D3D9_CREATE_DEV: {
            uint64_t h = 0ULL;
            req.status = eng.d3d9CreateDevice(callerPid, req.param1, req.param2, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M91_OP_D3D9_RELEASE_DEV: {
            req.status = eng.d3d9ReleaseDevice(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M91_OP_D3D9_NOTE_FRAME: {
            req.status = eng.d3d9NoteFrame(callerPid, req.handle, req.param1, req.param2);
            return 0u;
        }
        case micant::abi::MICA_M91_OP_DI_CREATE_DEV: {
            uint64_t h = 0ULL;
            req.status = eng.diCreateDevice(callerPid, req.flags, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_M91_OP_DI_RELEASE_DEV: {
            req.status = eng.diReleaseDevice(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M91_OP_DI_SET_ACQUIRE: {
            req.status = eng.diSetAcquire(callerPid, req.handle, req.flags != 0u);
            return 0u;
        }
        case micant::abi::MICA_M91_OP_DI_NOTE_POLL: {
            req.status = eng.diNotePoll(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_M91_OP_IMG_NOTE_CHECKSUM: {
            eng.imgNoteChecksum(req.param1);
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM92Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaMfMsiTapiSnmpOpReq& req
) noexcept {
    auto& eng = micant::km::mf_msi_tapi_snmp92_baremetal::BareMetalM92Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M92_OP_MF_STARTUP: {
            uint64_t h = eng.mfStartup(callerPid, isAp, req.param1);
            req.handle = h;
            req.status = h ? 0u : 14u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_MF_SHUTDOWN: {
            req.status = eng.mfShutdown(callerPid, isAp, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_MF_NOTE_SAMPLE: {
            eng.mfNoteSample(callerPid, isAp, req.handle, req.param1);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_MSI_CREATE_REC: {
            uint64_t h = eng.msiCreateRecord(callerPid, isAp, req.param1);
            req.handle = h;
            req.status = h ? 0u : 14u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_MSI_CLOSE_HANDLE: {
            req.status = eng.msiCloseHandle(callerPid, isAp, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_MSI_NOTE_FORMAT: {
            eng.msiNoteFormat(isAp);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_TAPI_INIT_APP: {
            uint64_t h = eng.tapiAllocHandle(callerPid, isAp, 1u, 0u);
            req.handle = h;
            req.outVal1 = 2u; // 2 virtual sovereign telephony lines (VoIP + SoftModem)
            req.status = h ? 0u : 14u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_TAPI_SHUTDOWN: {
            req.status = eng.tapiCloseHandle(callerPid, isAp, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_TAPI_OPEN_LINE: {
            uint64_t h = eng.tapiAllocHandle(callerPid, isAp, 2u, req.param1);
            req.handle = h;
            req.status = h ? 0u : 14u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_TAPI_CLOSE_LINE: {
            req.status = eng.tapiCloseHandle(callerPid, isAp, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_M92_OP_SNMP_NOTE_OP: {
            eng.snmpNoteOp(isAp);
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteM93Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dcXmlFltWfpOpReq& req
) noexcept {
    auto& eng = micant::km::d3dc_xml_flt_wfp93_baremetal::BareMetalM93Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M93_OP_D3DC_NOTE_COMPILE:
            eng.d3dcNoteCompile(isAp); req.status = 0u; return 0u;
        case micant::abi::MICA_M93_OP_XML_NOTE_PARSE:
            eng.xmlNoteParse(isAp); req.status = 0u; return 0u;
        case micant::abi::MICA_M93_OP_D3DC_ALLOC_CTX: {
            uint64_t h = eng.d3dcAllocCtx(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M93_OP_D3DC_FREE_CTX:
            req.status = eng.d3dcFreeCtx(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M93_OP_FLT_CONNECT_PORT: {
            uint64_t h = eng.fltAllocHandle(callerPid, isAp, 1u);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M93_OP_FLT_SEND_MSG: {
            uint32_t rep = 0u;
            bool ok = eng.fltSendMsg(callerPid, isAp, req.handle, req.param1, rep);
            req.outVal1 = rep; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M93_OP_FLT_FIND_FIRST: {
            uint64_t h = eng.fltAllocHandle(callerPid, isAp, 2u);
            req.handle = h; req.outVal1 = 1u; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M93_OP_FLT_CLOSE_HANDLE:
            req.status = eng.fltCloseHandle(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M93_OP_WFP_OPEN_ENGINE: {
            uint64_t h = eng.wfpOpenEngine(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M93_OP_WFP_CLOSE_ENGINE:
            req.status = eng.wfpCloseEngine(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M93_OP_WFP_TX_BEGIN:
            req.status = eng.wfpTxOp(callerPid, isAp, req.handle, 1u) ? 0u : 87u; return 0u;
        case micant::abi::MICA_M93_OP_WFP_TX_COMMIT:
            req.status = eng.wfpTxOp(callerPid, isAp, req.handle, 2u) ? 0u : 87u; return 0u;
        case micant::abi::MICA_M93_OP_WFP_TX_ABORT:
            req.status = eng.wfpTxOp(callerPid, isAp, req.handle, 3u) ? 0u : 87u; return 0u;
        case micant::abi::MICA_M93_OP_WFP_FILTER_ADD: {
            uint64_t fid = 0ULL;
            bool ok = eng.wfpFilterAdd(callerPid, isAp, req.handle, req.param1, fid);
            req.val64 = fid; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M93_OP_WFP_FILTER_DELETE:
            req.status = eng.wfpFilterDelete(callerPid, isAp, req.handle, req.val64) ? 0u : 6u; return 0u;
        default:
            req.status = 87u; return 0u;
    }
}

uint32_t HalpExecuteM94Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaXa2LdapOdbcWusbOpReq& req
) noexcept {
    auto& eng = micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M94_OP_XA2_CREATE_ENGINE: {
            uint64_t h = eng.xa2CreateEngine(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M94_OP_XA2_CLOSE_ENGINE:
            req.status = eng.xa2CloseEngine(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M94_OP_XA2_SUBMIT_BUFFER: {
            uint32_t q = 0u;
            bool ok = eng.xa2SubmitBuffer(callerPid, isAp, req.handle, req.param1, q);
            req.outVal1 = q; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M94_OP_LDAP_INIT: {
            uint64_t h = eng.ldapInit(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M94_OP_LDAP_UNBIND:
            req.status = eng.ldapUnbind(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M94_OP_LDAP_BIND:
            req.status = eng.ldapBind(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M94_OP_LDAP_SEARCH: {
            uint32_t cnt = 0u;
            bool ok = eng.ldapSearch(callerPid, isAp, req.handle, cnt);
            req.outVal1 = cnt; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M94_OP_ODBC_ALLOC_HANDLE: {
            uint64_t h = eng.odbcAlloc(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M94_OP_ODBC_FREE_HANDLE:
            req.status = eng.odbcFree(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M94_OP_ODBC_EXEC_QUERY: {
            uint32_t cols = 0u;
            bool ok = eng.odbcExec(callerPid, isAp, req.handle, cols);
            req.outVal1 = cols; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M94_OP_WINUSB_INIT: {
            uint64_t h = eng.winUsbInit(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M94_OP_WINUSB_FREE:
            req.status = eng.winUsbFree(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M94_OP_WINUSB_CTRL_XFER: {
            uint32_t outL = 0u;
            bool ok = eng.winUsbCtrlXfer(callerPid, isAp, req.handle, req.param1, req.payload, outL);
            req.outVal1 = outL; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M94_OP_WINUSB_PIPE_WRITE: {
            uint32_t wr = 0u;
            bool ok = eng.winUsbPipeWrite(callerPid, isAp, req.handle, req.payload, req.param1, wr);
            req.outVal1 = wr; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M94_OP_WINUSB_PIPE_READ: {
            uint32_t rd = 0u;
            bool ok = eng.winUsbPipeRead(callerPid, isAp, req.handle, req.param1, req.payload, rd);
            req.outVal1 = rd; req.status = ok ? 0u : 6u; return 0u;
        }
        default:
            req.status = 87u; return 0u;
    }
}

uint32_t HalpExecuteM95Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaAcmGluD3d10ClfsOpReq& req
) noexcept {
    auto& eng = micant::km::acm_glu_d3d10_clfs95_baremetal::BareMetalM95Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M95_OP_ACM_OPEN_STREAM: {
            uint64_t h = eng.acmOpen(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M95_OP_ACM_CLOSE_STREAM:
            req.status = eng.acmClose(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M95_OP_ACM_CONVERT:
            req.status = eng.acmConvert(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M95_OP_GLU_NOTE_PROJECT:
            eng.gluNoteProject(isAp); req.status = 0u; return 0u;
        case micant::abi::MICA_M95_OP_D3D10_CREATE_DEV: {
            uint64_t h = eng.d3d10CreateDev(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M95_OP_D3D10_CLOSE_DEV:
            req.status = eng.d3d10CloseDev(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M95_OP_D3D10_NOTE_DRAW:
            req.status = eng.d3d10NoteDraw(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M95_OP_CLFS_CREATE_LOG: {
            uint64_t h = eng.clfsAlloc(callerPid, isAp, 1u);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M95_OP_CLFS_ADD_CONTAINER: {
            uint32_t c = 0u;
            bool ok = eng.clfsAddContainer(callerPid, isAp, req.handle, c);
            req.outVal1 = c; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M95_OP_CLFS_CREATE_MARSHAL: {
            uint64_t h = eng.clfsAlloc(callerPid, isAp, 2u);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M95_OP_CLFS_DELETE_MARSHAL:
        case micant::abi::MICA_M95_OP_CLFS_CLOSE_HANDLE:
            req.status = eng.clfsClose(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M95_OP_CLFS_APPEND_LOG: {
            uint64_t lsn = 0ULL;
            bool ok = eng.clfsAppendLog(callerPid, isAp, req.handle, req.param1, lsn);
            req.val64 = lsn; req.status = ok ? 0u : 6u; return 0u;
        }
        default:
            req.status = 87u; return 0u;
    }
}

uint32_t HalpExecuteM96Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaUspVfwNtdsLzOpReq& req
) noexcept {
    auto& eng = micant::km::usp_vfw_ntds_lz96_baremetal::BareMetalM96Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M96_OP_USP_NOTE_SHAPE:
            eng.uspNoteShape(isAp); req.status = 0u; return 0u;
        case micant::abi::MICA_M96_OP_VFW_OPEN: {
            uint64_t h = eng.vfwOpen(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M96_OP_VFW_CLOSE:
            req.status = eng.vfwClose(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M96_OP_NTDS_BIND: {
            uint64_t h = eng.ntdsBind(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M96_OP_NTDS_UNBIND:
            req.status = eng.ntdsUnbind(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M96_OP_NTDS_CRACK:
            req.status = eng.ntdsCrack(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M96_OP_LZ32_OPEN: {
            uint64_t h = eng.lz32Open(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return 0u;
        }
        case micant::abi::MICA_M96_OP_LZ32_CLOSE:
            req.status = eng.lz32Close(callerPid, isAp, req.handle) ? 0u : 6u; return 0u;
        case micant::abi::MICA_M96_OP_LZ32_READ: {
            uint32_t rd = 0u;
            bool ok = eng.lz32Read(callerPid, isAp, req.handle, req.param1, req.payload, rd);
            req.outVal1 = rd; req.status = ok ? 0u : 6u; return 0u;
        }
        case micant::abi::MICA_M96_OP_LZ32_SEEK: {
            uint32_t np = 0u;
            bool ok = eng.lz32Seek(callerPid, isAp, req.handle, static_cast<int32_t>(req.param1), req.param2, np);
            req.outVal1 = np; req.status = ok ? 0u : 6u; return 0u;
        }
        default:
            req.status = 87u; return 0u;
    }
}

uint32_t HalpExecuteM97Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaRmSlcSfcSensOpReq& req
) noexcept {
    auto& eng = micant::km::rm_slc_sfc_sens97_baremetal::BareMetalM97Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M97_OP_RM_START: {
            uint64_t h = eng.rmStart(callerPid, isAp, req.param1, req.text);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M97_OP_RM_REGISTER: {
            uint32_t tot = 0u;
            bool ok = eng.rmRegister(callerPid, isAp, req.handle, req.param1, req.text, tot);
            req.outVal1 = tot; req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M97_OP_RM_GET_LIST: {
            uint32_t cnt = 0u, opid = 0u;
            bool ok = eng.rmGetList(callerPid, isAp, req.handle, cnt, opid, req.text);
            req.outVal1 = cnt; req.outVal2 = opid; req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M97_OP_RM_SHUTDOWN:
        case micant::abi::MICA_M97_OP_RM_RESTART: {
            uint32_t stOut = 0u;
            bool ok = eng.rmShutdownOrRestart(callerPid, isAp, req.handle,
                                              req.op == micant::abi::MICA_M97_OP_RM_RESTART, stOut);
            req.outVal1 = stOut; req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M97_OP_RM_END: {
            bool ok = eng.rmEnd(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M97_OP_SLC_OPEN: {
            uint64_t h = eng.slcOpen(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M97_OP_SLC_CLOSE: {
            bool ok = eng.slcClose(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M97_OP_SLC_QUERY: {
            uint32_t dt = 0u, vl = 0u;
            bool ok = eng.slcQueryPolicy(callerPid, isAp, req.text, dt, vl, req.payload);
            req.outVal1 = dt; req.outVal2 = vl; req.status = ok ? 0u : 2u; return ok ? 0u : 0xC0000034u;
        }
        case micant::abi::MICA_M97_OP_SLC_SET: {
            bool ok = eng.slcSetPolicy(callerPid, isAp, req.text, req.param1, req.payload, req.param2);
            req.status = ok ? 0u : 14u; return ok ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M97_OP_SFC_CHECK_FILE: {
            bool prot = eng.sfcCheckFile(isAp, req.text);
            req.outVal1 = prot ? 1u : 0u; req.status = 0u; return 0u;
        }
        case micant::abi::MICA_M97_OP_SFC_ENUM_NEXT: {
            uint32_t nextN = 0u;
            bool ok = eng.sfcEnumNext(isAp, req.param1, req.text, nextN);
            req.outVal1 = ok ? 1u : 0u; req.outVal2 = nextN; req.status = ok ? 0u : 18u; return 0u;
        }
        case micant::abi::MICA_M97_OP_SENS_OPEN: {
            uint64_t h = eng.sensOpen(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M97_OP_SENS_CLOSE: {
            bool ok = eng.sensClose(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M97_OP_SENS_PROBE: {
            uint32_t flg = 0u, spd = 0u;
            bool ok = eng.sensProbe(isAp, req.text, flg, spd);
            req.outVal1 = flg; req.outVal2 = spd; req.status = ok ? 0u : 1231u; return 0u;
        }
        default:
            req.status = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM98Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaEseTdhDxvaWicOpReq& req
) noexcept {
    auto& eng = micant::km::ese_tdh_dxva_wic98_baremetal::BareMetalM98Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M98_OP_ESE_CREATE_INST: {
            uint64_t h = eng.eseCreate(callerPid, isAp, req.text);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M98_OP_ESE_TERM_INST: {
            bool ok = eng.eseTerm(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_ESE_PUT_ROW: {
            bool ok = eng.esePutRow(callerPid, isAp, req.handle, req.param1, req.payload, req.param2);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_ESE_GET_ROW: {
            uint32_t len = 0u;
            bool ok = eng.eseGetRow(callerPid, isAp, req.handle, req.payload, len);
            req.outVal1 = len; req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_TDH_ENUM: {
            eng.tdhNoteEnum(isAp);
            req.status = 0u; return 0u;
        }
        case micant::abi::MICA_M98_OP_DXVA_OPEN_MON: {
            uint64_t h = eng.dxvaOpen(callerPid, isAp);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M98_OP_DXVA_CLOSE_MON: {
            bool ok = eng.dxvaClose(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_DXVA_GET_BRIGHT: {
            uint32_t v = 0u;
            bool ok = eng.dxvaGetBrightOrContrast(callerPid, isAp, req.handle, req.param1 != 0u, v);
            req.outVal1 = v; req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_DXVA_SET_BRIGHT: {
            bool ok = eng.dxvaSetBrightOrContrast(callerPid, isAp, req.handle, req.param1 != 0u, req.param2);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_WIC_OPEN_CTX: {
            uint64_t h = eng.wicOpen(callerPid, isAp, req.param1, req.param2);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M98_OP_WIC_CLOSE_CTX: {
            bool ok = eng.wicClose(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M98_OP_WIC_NOTE_OP: {
            eng.wicNoteOp(isAp);
            req.status = 0u; return 0u;
        }
        default:
            req.status = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM99Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaGdipCuiT2eFrepOpReq& req
) noexcept {
    auto& eng = micant::km::gdip_cui_t2e_frep99_baremetal::BareMetalM99Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M99_OP_GDIP_STARTUP: {
            uint64_t h = eng.gdipStartup(callerPid, isAp, req.param1);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M99_OP_GDIP_SHUTDOWN: {
            bool ok = eng.gdipShutdown(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M99_OP_GDIP_NOTE_OP:
            eng.gdipNoteOp(isAp); req.status = 0u; return 0u;
        case micant::abi::MICA_M99_OP_CUI_NOTE_OP:
            eng.cuiNoteOp(isAp); req.status = 0u; return 0u;
        case micant::abi::MICA_M99_OP_T2E_LOAD: {
            uint64_t h = eng.t2eLoad(callerPid, isAp, req.param1, req.text);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M99_OP_T2E_DELETE: {
            bool ok = eng.t2eDelete(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M99_OP_FREP_OPEN: {
            uint64_t h = eng.frepOpen(callerPid, isAp, req.text);
            req.handle = h; req.status = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M99_OP_FREP_CLOSE: {
            bool ok = eng.frepClose(callerPid, isAp, req.handle);
            req.status = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M99_OP_FREP_ADD_EXCL:
        case micant::abi::MICA_M99_OP_FREP_REPORT:
            eng.frepNoteOp(isAp); req.status = 0u; return 0u;
        default:
            req.status = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM100Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaOleRtMgmtSrOpReq& req
) noexcept {
    auto& eng = micant::km::oledlg_rt_mgmt_sr100_baremetal::BareMetalM100Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M100_OP_OLEDLG_NOTE:
            eng.oleDlgNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M100_OP_RT_LOG_OPEN:
        case micant::abi::MICA_M100_OP_RT_TRACE_OPEN: {
            uint64_t h = eng.rtOpen(callerPid, isAp, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M100_OP_RT_LOG_CLOSE:
        case micant::abi::MICA_M100_OP_RT_TRACE_CLOSE: {
            bool ok = eng.rtClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M100_OP_RT_LOG_EVENT:
            eng.rtNoteEvent(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M100_OP_MGMT_OPEN: {
            uint64_t h = eng.mgmtOpen(callerPid, isAp, req.arg0, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M100_OP_MGMT_CLOSE: {
            bool ok = eng.mgmtClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M100_OP_MGMT_REQUEST:
            eng.mgmtNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M100_OP_SR_SET_RP: {
            uint64_t seq = eng.srSetRestorePoint(isAp, req.arg0);
            req.result0 = seq; req.statusOut = 0u; return 0u;
        }
        case micant::abi::MICA_M100_OP_SR_REMOVE_RP: {
            uint32_t err = eng.srRemoveRestorePoint(isAp, req.arg0);
            req.statusOut = err; return 0u;
        }
        case micant::abi::MICA_M100_OP_SR_SET_STATE:
            eng.srSetEnabled(isAp, req.arg0); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M100_OP_SR_OPEN_SNAP: {
            uint64_t h = eng.srOpenSnapshot(callerPid, isAp, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M100_OP_SR_CLOSE_SNAP: {
            bool ok = eng.srCloseSnapshot(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM101Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaTbsWscDavCscOpReq& req
) noexcept {
    auto& eng = micant::km::tbs_wsc_dav_csc101_baremetal::BareMetalM101Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M101_OP_TBS_OPEN: {
            uint64_t h = eng.tbsOpen(callerPid, isAp, req.arg0);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M101_OP_TBS_CLOSE: {
            bool ok = eng.tbsClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M101_OP_TBS_SUBMIT:
            eng.tbsNoteSubmit(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M101_OP_TBS_INFO:
            eng.tbsNoteInfo(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M101_OP_WSC_REG: {
            uint64_t h = eng.wscReg(callerPid, isAp, req.flags);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M101_OP_WSC_UNREG: {
            bool ok = eng.wscUnreg(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M101_OP_WSC_HEALTH:
            eng.wscNoteHealth(isAp); req.result1 = 0u; req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M101_OP_DAV_REG: {
            uint64_t h = eng.davReg(callerPid, isAp, req.arg0);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M101_OP_DAV_UNREG: {
            bool ok = eng.davUnreg(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M101_OP_DAV_NOTE:
            eng.davNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M101_OP_CSC_SET_STATE:
            req.result1 = eng.cscSetEnabled(isAp, req.arg0); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M101_OP_CSC_QUERY:
            req.result1 = eng.cscQuery(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM102Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaNdevLperfOdbccPtOpReq& req
) noexcept {
    auto& eng = micant::km::ndev_lperf_odbcc_pt102_baremetal::BareMetalM102Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M102_OP_NEWDEV_OPEN: {
            uint64_t h = eng.newDevOpen(callerPid, isAp, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M102_OP_NEWDEV_CLOSE: {
            bool ok = eng.newDevClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M102_OP_NEWDEV_UPDATE:
            eng.newDevNoteUpdate(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M102_OP_LPERF_ACQUIRE: {
            uint64_t h = eng.loadPerfAcquire(callerPid, isAp, req.flags);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M102_OP_LPERF_RELEASE: {
            bool ok = eng.loadPerfRelease(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M102_OP_LPERF_NOTE:
            eng.loadPerfNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M102_OP_ODBCC_NOTE:
            eng.odbcCpNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M102_OP_PT_OPEN: {
            uint64_t h = eng.ptOpen(callerPid, isAp, req.arg0, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M102_OP_PT_CLOSE: {
            bool ok = eng.ptClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M102_OP_PT_QUERY:
            eng.ptNoteOp(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM103Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDmoDdDcDciOpReq& req
) noexcept {
    auto& eng = micant::km::dmo_dd_dc_dci103_baremetal::BareMetalM103Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M103_OP_DMO_NOTE:
            eng.dmoNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M103_OP_DDRAW_OPEN: {
            uint64_t h = eng.ddrawOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M103_OP_DDRAW_CLOSE: {
            bool ok = eng.ddrawClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M103_OP_DDRAW_NOTE:
            eng.ddrawNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M103_OP_DCOMP_OPEN: {
            uint64_t h = eng.dcompOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M103_OP_DCOMP_CLOSE: {
            bool ok = eng.dcompClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M103_OP_DCOMP_COMMIT: {
            uint64_t c = eng.dcompCommit(callerPid, isAp, req.handle);
            req.result0 = c; req.statusOut = 0u; return 0u;
        }
        case micant::abi::MICA_M103_OP_DCI_OPEN: {
            uint64_t h = eng.dciOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M103_OP_DCI_CLOSE: {
            bool ok = eng.dciClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M103_OP_DCI_NOTE:
            eng.dciNoteOp(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM104Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaHlinkIcmTxfGpOpReq& req
) noexcept {
    auto& eng = micant::km::hlink_icm_txf_gp104_baremetal::BareMetalM104Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M104_OP_HLINK_OPEN: {
            uint64_t h = eng.hlinkOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M104_OP_HLINK_CLOSE: {
            bool ok = eng.hlinkClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M104_OP_HLINK_SET_REF:
            eng.hlinkSetRef(isAp, req.arg0, req.text); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M104_OP_HLINK_GET_REF: {
            char tmp[96]{};
            bool ok = eng.hlinkGetRef(isAp, req.arg0, tmp, sizeof(tmp));
            if (ok) {
                std::memset(req.text, 0, sizeof(req.text));
                size_t k = 0; while (tmp[k] && k + 1u < sizeof(req.text)) { req.text[k] = tmp[k]; ++k; }
            }
            req.statusOut = ok ? 0u : 2u; return ok ? 0u : 0xC0000034u;
        }
        case micant::abi::MICA_M104_OP_HLINK_NOTE:
            eng.hlinkNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M104_OP_ICM_OPEN: {
            uint64_t h = eng.icmOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M104_OP_ICM_CLOSE: {
            bool ok = eng.icmClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M104_OP_ICM_NOTE:
            eng.icmNoteOp(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M104_OP_TXF_OPEN: {
            uint64_t h = eng.txfOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M104_OP_TXF_CLOSE: {
            bool ok = eng.txfClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M104_OP_TXF_READ: {
            uint32_t rc = eng.txfRead(callerPid, isAp, req.handle);
            req.outCount = rc; req.statusOut = rc ? 0u : 6u; return rc ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M104_OP_GP_LINK_ADD: {
            // text encodes "gpo|container"
            char gpo[64]{}, cont[64]{};
            size_t i = 0, g = 0, c = 0;
            while (req.text[i] && req.text[i] != '|' && g + 1u < sizeof(gpo)) gpo[g++] = req.text[i++];
            if (req.text[i] == '|') ++i;
            while (req.text[i] && c + 1u < sizeof(cont)) cont[c++] = req.text[i++];
            bool ok = eng.gpoAddLink(isAp, gpo, cont);
            req.statusOut = ok ? 0u : 14u; return ok ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M104_OP_GP_LINK_DEL: {
            char gpo[64]{}, cont[64]{};
            size_t i = 0, g = 0, c = 0;
            while (req.text[i] && req.text[i] != '|' && g + 1u < sizeof(gpo)) gpo[g++] = req.text[i++];
            if (req.text[i] == '|') ++i;
            while (req.text[i] && c + 1u < sizeof(cont)) cont[c++] = req.text[i++];
            bool ok = eng.gpoDelLink(isAp, gpo, cont);
            req.statusOut = ok ? 0u : 2u; return ok ? 0u : 0xC0000034u;
        }
        case micant::abi::MICA_M104_OP_GP_LINK_DEL_ALL: {
            uint32_t rm = eng.gpoDelAllLinks(isAp, req.text);
            req.outCount = rm; req.statusOut = 0u; return 0u;
        }
        case micant::abi::MICA_M104_OP_GP_NOTE:
            eng.gpoNoteOp(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM105Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaAviShfUrlRasOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M105_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::avicap_shf_url_ras105_baremetal::BareMetalM105Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M105_OP_AVICAP_OPEN: {
            uint64_t h = eng.avicapOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M105_OP_AVICAP_CLOSE: {
            bool ok = eng.avicapClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M105_OP_AVICAP_NOTE:
            eng.avicapNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M105_OP_SHF_QUERY:
            eng.shfolderNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M105_OP_URL_OPEN: {
            uint64_t h = eng.urlOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M105_OP_URL_CLOSE: {
            bool ok = eng.urlClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M105_OP_URL_NOTE:
            eng.urlNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M105_OP_RASDLG_OPEN: {
            uint64_t h = eng.rasdlgOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M105_OP_RASDLG_CLOSE: {
            bool ok = eng.rasdlgClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M105_OP_RASDLG_NOTE:
            eng.rasdlgNote(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM106Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaScMqQosNdfOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M106_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::scard_mq_qos_ndf106_baremetal::BareMetalM106Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M106_OP_SCARD_NOTE:
            eng.scardNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M106_OP_MQ_OPEN: {
            uint64_t h = eng.mqOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M106_OP_MQ_CLOSE: {
            bool ok = eng.mqClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M106_OP_MQ_SEND: {
            bool ok = eng.mqSend(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M106_OP_MQ_RECV: {
            uint32_t rem = 0u;
            bool ok = eng.mqRecv(callerPid, isAp, req.handle, rem);
            req.outCount = rem; req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M106_OP_MQ_NOTE:
            eng.mqNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M106_OP_QOS_OPEN: {
            uint64_t h = eng.qosOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M106_OP_QOS_CLOSE: {
            bool ok = eng.qosClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M106_OP_QOS_ADD_FLOW: {
            uint32_t fid = eng.qosAddFlow(callerPid, isAp, req.handle);
            req.outCount = fid; req.statusOut = fid ? 0u : 6u; return fid ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M106_OP_QOS_NOTE:
            eng.qosNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M106_OP_NDF_OPEN: {
            uint64_t h = eng.ndfOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M106_OP_NDF_CLOSE: {
            bool ok = eng.ndfClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M106_OP_NDF_DIAG: {
            bool ok = eng.ndfDiag(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM107Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaAclAdsClusTcOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M107_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::acl_ads_clus_tc107_baremetal::BareMetalM107Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M107_OP_ACL_CREATE_PAGE: {
            uint64_t h = eng.aclCreatePage(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M107_OP_ACL_CLOSE_PAGE: {
            bool ok = eng.aclClosePage(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M107_OP_ACL_EDIT_NOTE:
            eng.aclEditNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M107_OP_ADS_NOTE:
            eng.adsNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M107_OP_CLUS_OPEN: {
            uint64_t h = eng.clusOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M107_OP_CLUS_CLOSE: {
            bool ok = eng.clusClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M107_OP_CLUS_NOTE:
            eng.clusNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M107_OP_TC_OPEN: {
            uint64_t h = eng.tcOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M107_OP_TC_CLOSE: {
            bool ok = eng.tcClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M107_OP_TC_NOTE:
            eng.tcNote(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM108Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaWsCpsWskMfrwOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M108_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::ws_cps_wsk_mfrw108_baremetal::BareMetalM108Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M108_OP_WS_OPEN: {
            uint64_t h = eng.wsOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M108_OP_WS_CLOSE: {
            bool ok = eng.wsClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M108_OP_WS_NOTE:
            eng.wsNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M108_OP_CPS_NOTE:
            eng.cpsNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M108_OP_WSK_OPEN: {
            uint64_t h = eng.wskOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M108_OP_WSK_CLOSE: {
            bool ok = eng.wskClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M108_OP_WSK_NOTE:
            eng.wskNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M108_OP_MFRW_OPEN: {
            uint64_t h = eng.mfrwOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M108_OP_MFRW_CLOSE: {
            bool ok = eng.mfrwClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M108_OP_MFRW_NOTE:
            eng.mfrwNote(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM109Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaWdsEvrP2pSchOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M109_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::wds_evr_p2p_sch109_baremetal::BareMetalM109Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M109_OP_WDS_OPEN: {
            uint64_t h = eng.wdsOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M109_OP_WDS_CLOSE: {
            bool ok = eng.wdsClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M109_OP_WDS_NOTE:
            eng.wdsNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M109_OP_EVR_OPEN: {
            uint64_t h = eng.evrOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M109_OP_EVR_CLOSE: {
            bool ok = eng.evrClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M109_OP_EVR_NOTE:
            eng.evrNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M109_OP_P2P_OPEN: {
            uint64_t h = eng.p2pOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M109_OP_P2P_CLOSE: {
            bool ok = eng.p2pClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M109_OP_P2P_NOTE:
            eng.p2pNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M109_OP_SCH_NOTE:
            eng.schNote(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM110Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaMfLanStiSamOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M110_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::mf_lan_sti_sam110_baremetal::BareMetalM110Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M110_OP_MF_OPEN: {
            uint64_t h = eng.mfOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M110_OP_MF_CLOSE: {
            bool ok = eng.mfClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M110_OP_MF_NOTE:
            eng.mfNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M110_OP_LAN_OPEN: {
            uint64_t h = eng.lanOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M110_OP_LAN_CLOSE: {
            bool ok = eng.lanClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M110_OP_LAN_NOTE:
            eng.lanNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M110_OP_STI_NOTE:
            eng.stiNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M110_OP_SAM_OPEN: {
            uint64_t h = eng.samOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M110_OP_SAM_CLOSE: {
            bool ok = eng.samClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M110_OP_SAM_NOTE:
            eng.samNote(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM111Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaP2pgMprDpDh6OpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M111_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::p2pg_mpr_dp_dh6_111_baremetal::BareMetalM111Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M111_OP_P2PG_OPEN: {
            uint64_t h = eng.p2pgOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M111_OP_P2PG_CLOSE: {
            bool ok = eng.p2pgClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M111_OP_P2PG_NOTE:
            eng.p2pgNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M111_OP_MPRA_OPEN: {
            uint64_t h = eng.mpraOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M111_OP_MPRA_CLOSE: {
            bool ok = eng.mpraClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M111_OP_MPRC_OPEN: {
            uint64_t h = eng.mprcOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M111_OP_MPRC_CLOSE: {
            bool ok = eng.mprcClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M111_OP_MPR_NOTE:
            eng.mprNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M111_OP_DPAPI_NOTE:
            eng.dpapiNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M111_OP_DHCP6_NOTE:
            eng.dhcp6Note(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM112Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaKsDbgAviRnsOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M112_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::ks_dbg_avi_rns112_baremetal::BareMetalM112Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M112_OP_KS_OPEN: {
            uint64_t h = eng.ksOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M112_OP_KS_CLOSE: {
            bool ok = eng.ksClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M112_OP_DBG_OPEN: {
            uint64_t h = eng.dbgOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M112_OP_DBG_CLOSE: {
            bool ok = eng.dbgClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M112_OP_DBG_NOTE:
            eng.dbgNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M112_OP_AVI_NOTE:
            eng.aviNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M112_OP_RNS_OPEN: {
            uint64_t h = eng.rnsOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M112_OP_RNS_CLOSE: {
            bool ok = eng.rnsClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M112_OP_RNS_NOTE:
            eng.rnsNote(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM113Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaRtmPatMapiXi9OpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M113_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    auto& eng = micant::km::rtm_pat_mapi_xi9_113_baremetal::BareMetalM113Engine::get();
    switch (req.op) {
        case micant::abi::MICA_M113_OP_RTM_OPEN: {
            uint64_t h = eng.rtmOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M113_OP_RTM_CLOSE: {
            bool ok = eng.rtmClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M113_OP_RTME_OPEN: {
            uint64_t h = eng.rtmeOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M113_OP_RTME_CLOSE: {
            bool ok = eng.rtmeClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M113_OP_RTM_NOTE:
            eng.rtmNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M113_OP_PATCH_NOTE:
            eng.patchNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M113_OP_MAPI_OPEN: {
            uint64_t h = eng.mapiOpen(callerPid, isAp, req.arg0, req.flags, req.text);
            req.handle = h; req.result0 = h; req.statusOut = h ? 0u : 14u; return h ? 0u : 0xC0000017u;
        }
        case micant::abi::MICA_M113_OP_MAPI_CLOSE: {
            bool ok = eng.mapiClose(callerPid, isAp, req.handle);
            req.statusOut = ok ? 0u : 6u; return ok ? 0u : 0xC0000008u;
        }
        case micant::abi::MICA_M113_OP_MAPI_NOTE:
            eng.mapiNote(isAp); req.statusOut = 0u; return 0u;
        case micant::abi::MICA_M113_OP_XI9_NOTE:
            eng.xi9Note(isAp); req.statusOut = 0u; return 0u;
        default:
            req.statusOut = 87u; return 0xC000000Du;
    }
}

uint32_t HalpExecuteM114Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M114_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m114_baremetal::BareMetalM114Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM115Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaMiUiaDiQtzOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M115_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m115_baremetal::BareMetalM115Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM116Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDxofCspD3dc46Xi2OpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M116_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m116_baremetal::BareMetalM116Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM117Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc42Xi1SfcCatOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M117_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m117_baremetal::BareMetalM117Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM118Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M118_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m118_baremetal::BareMetalM118Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM119Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc40DsuiRichBcpOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M119_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m119_baremetal::BareMetalM119Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM120Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc39IcmpVssIpropOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M120_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m120_baremetal::BareMetalM120Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM121Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M121_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m121_baremetal::BareMetalM121Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM122Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M122_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m122_baremetal::BareMetalM122Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM123Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M123_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m123_baremetal::BareMetalM123Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM124Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx940WhveDrmDismOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M124_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m124_baremetal::BareMetalM124Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM125Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx939WslXapoX3dOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M125_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m125_baremetal::BareMetalM125Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM126Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx938MfpBcprimXiuapOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M126_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m126_baremetal::BareMetalM126Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteM127Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq& req
) noexcept {
    if (req.magic != micant::abi::MICA_M127_MAGIC) { req.statusOut = 87u; return 0xC000000Du; }
    return static_cast<uint32_t>(
        micant::km::m127_baremetal::BareMetalM127Engine::get().handleOp(req, callerPid, isAp));
}

uint32_t HalpExecuteFirmwareOp128(
    bool isAp,
    micant::abi::MicaFirmwareOpReq& req,
    MicaFwCopyInFn copyIn,
    MicaFwCopyOutFn copyOut,
    void* copyCtx
) noexcept {
    auto& uefi = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get();
    req.status      = 0u;
    req.efiStatusLo = 0u;
    req.outBytes    = 0u;

    switch (req.op) {
        case micant::abi::MICA_FW_OP_ENUM_TABLES: {
            uint32_t ids[32]{};
            uint32_t count = uefi.enumFirmwareTables(req.providerSig, ids, 32u, isAp);
            uint32_t neededBytes = count * 4u;
            req.outBytes = neededBytes;
            if (neededBytes == 0u) {
                req.status = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
                return 0u;
            }
            if (req.bufVa != 0ULL && req.bufLen >= neededBytes) {
                if (!copyOut(copyCtx, req.bufVa, ids, neededBytes)) {
                    req.status = 0xC0000005u;
                    return 0xC0000005u;
                }
            }
            return 0u;
        }
        case micant::abi::MICA_FW_OP_GET_TABLE: {
            uefi.recordFwApiCall(isAp);
            if (req.providerSig == micant::abi::MICA_FW_TABLE_SIG_RSMB) {
                const uint8_t* rawPtr = nullptr;
                uint32_t rawLen = 0u;
                micant::km::uefi128_baremetal::RawSmbiosDataHeader hdr{};
                if (!uefi.getSmbiosRawSlice(rawPtr, rawLen, hdr)) {
                    req.status = 0xC0000034u;
                    return 0u;
                }
                uint32_t total = static_cast<uint32_t>(sizeof(hdr)) + rawLen;
                req.outBytes = total;
                if (req.bufVa != 0ULL && req.bufLen >= total) {
                    if (!copyOut(copyCtx, req.bufVa, &hdr, sizeof(hdr)) ||
                        !copyOut(copyCtx, req.bufVa + sizeof(hdr), rawPtr, rawLen)) {
                        req.status = 0xC0000005u;
                        return 0xC0000005u;
                    }
                }
                return 0u;
            }
            if (req.providerSig == micant::abi::MICA_FW_TABLE_SIG_ACPI) {
                uefi.recordAcpiTableOp();
                const void* tblPtr = nullptr;
                uint32_t tblLen = 0u;
                if (!micant::km::acpi_baremetal::BareMetalAcpiHal::get().getRawAcpiTablePtr(
                        req.tableId, tblPtr, tblLen) || !tblPtr || tblLen == 0u) {
                    req.status = 0xC0000034u;
                    return 0u;
                }
                req.outBytes = tblLen;
                if (req.bufVa != 0ULL && req.bufLen >= tblLen) {
                    if (!copyOut(copyCtx, req.bufVa, tblPtr, tblLen)) {
                        req.status = 0xC0000005u;
                        return 0xC0000005u;
                    }
                }
                return 0u;
            }
            req.status = 0xC000000Du;
            return 0u;
        }
        case micant::abi::MICA_FW_OP_GET_ENV_VAR: {
            uefi.recordFwApiCall(isAp);
            req.nameW[63] = 0u;
            if (req.nameW[0] == 0u) { req.status = 0xC000000Du; return 0u; }
            micant::km::uefi128_baremetal::UefiGuid128 g{};
            g.data1 = req.guidData1;
            g.data2 = req.guidData2;
            g.data3 = req.guidData3;
            std::memcpy(g.data4, req.guidData4, 8u);
            uint8_t kVal[1024]{};
            uint64_t sz = (req.bufLen < sizeof(kVal)) ? static_cast<uint64_t>(req.bufLen) : static_cast<uint64_t>(sizeof(kVal));
            uint32_t attrs = 0u;
            uint64_t efiSt = uefi.getRuntimeVariable(req.nameW, g, &attrs, kVal, sz);
            req.efiStatusLo = static_cast<uint32_t>(efiSt & 0xFFFFFFFFULL);
            req.attributes  = attrs;
            req.outBytes    = static_cast<uint32_t>(sz);
            if (efiSt == 0ULL) {
                if (req.bufVa != 0ULL && sz > 0ULL && sz <= req.bufLen) {
                    if (!copyOut(copyCtx, req.bufVa, kVal, static_cast<size_t>(sz))) {
                        req.status = 0xC0000005u;
                        return 0xC0000005u;
                    }
                }
                req.status = 0u;
            } else if (efiSt == 0x8000000000000005ULL) {
                req.status = 0xC0000023u; // STATUS_BUFFER_TOO_SMALL
            } else if (efiSt == 0x800000000000000EULL) {
                req.status = 0xC0000100u; // STATUS_VARIABLE_NOT_FOUND
            } else {
                req.status = 0xC0000001u;
            }
            return 0u;
        }
        case micant::abi::MICA_FW_OP_SET_ENV_VAR: {
            uefi.recordFwApiCall(isAp);
            req.nameW[63] = 0u;
            if (req.nameW[0] == 0u || req.bufLen > 1024u) { req.status = 0xC000000Du; return 0u; }
            micant::km::uefi128_baremetal::UefiGuid128 g{};
            g.data1 = req.guidData1;
            g.data2 = req.guidData2;
            g.data3 = req.guidData3;
            std::memcpy(g.data4, req.guidData4, 8u);
            uint8_t kVal[1024]{};
            if (req.bufLen > 0u) {
                if (req.bufVa == 0ULL || !copyIn(copyCtx, kVal, req.bufVa, req.bufLen)) {
                    req.status = 0xC0000005u;
                    return 0xC0000005u;
                }
            }
            uint32_t attrs = req.attributes;
            if (attrs == 0u && req.bufLen > 0u) {
                attrs = micant::abi::MICA_EFI_VAR_NON_VOLATILE |
                        micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS |
                        micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS;
            }
            uint64_t efiSt = uefi.setRuntimeVariable(
                req.nameW, g, (req.bufLen > 0u) ? attrs : 0u,
                (req.bufLen > 0u) ? kVal : nullptr, static_cast<uint64_t>(req.bufLen)
            );
            req.efiStatusLo = static_cast<uint32_t>(efiSt & 0xFFFFFFFFULL);
            req.status      = (efiSt == 0ULL) ? 0u : ((efiSt == 0x800000000000000EULL) ? 0xC0000100u : 0xC0000001u);
            req.outBytes    = req.bufLen;
            return 0u;
        }
        case micant::abi::MICA_FW_OP_QUERY_VAR_INFO: {
            uefi.recordFwApiCall(isAp);
            uint64_t info[3]{};
            uint32_t attrs = req.attributes
                ? req.attributes
                : (micant::abi::MICA_EFI_VAR_NON_VOLATILE |
                   micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS |
                   micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS);
            uint64_t efiSt = uefi.queryVariableInfoRuntime(attrs, info[0], info[1], info[2]);
            req.efiStatusLo = static_cast<uint32_t>(efiSt & 0xFFFFFFFFULL);
            if (efiSt == 0ULL && req.bufVa != 0ULL && req.bufLen >= sizeof(info)) {
                if (!copyOut(copyCtx, req.bufVa, info, sizeof(info))) {
                    req.status = 0xC0000005u;
                    return 0xC0000005u;
                }
                req.outBytes = sizeof(info);
                req.status = 0u;
            } else {
                req.status = (efiSt == 0ULL) ? 0u : 0xC0000001u;
            }
            return 0u;
        }
        default:
            req.status = 0xC000000Du;
            return 0u;
    }
}

uint32_t HalpExecutePnpPwrOp76(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaPnpPwrOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& pp = micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get();
    if (isAp) pp.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_PP_OP_OPEN_DEVINFO_SET: {
            uint64_t h = pp.openDevInfoSet(callerPid, req.guid1, req.flags);
            if (h == 0ULL) { req.status = 8u; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_PP_OP_CLOSE_DEVINFO_SET: {
            req.status = pp.closeDevInfoSet(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_PP_OP_ENUM_DEVICES: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaPnpDeviceRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = pp.enumDevices(
                callerPid, req.handle,
                reinterpret_cast<micant::abi::MicaPnpDeviceRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaPnpDeviceRecord));
            return 0u;
        }
        case micant::abi::MICA_PP_OP_ENUM_INTERFACES: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaDeviceInterfaceRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            bool includeDisabled = (req.flags & 0x80000000u) != 0u;
            req.status = pp.enumInterfaces(
                req.guid1, includeDisabled,
                reinterpret_cast<micant::abi::MicaDeviceInterfaceRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaDeviceInterfaceRecord));
            return 0u;
        }
        case micant::abi::MICA_PP_OP_REGISTER_INTERFACE: {
            bool ok = pp.registerDeviceInterface(req.guid1, req.param1 ? req.param1 : 3u, req.text, req.param2 != 0u);
            req.status = ok ? 0u : 8u;
            return 0u;
        }
        case micant::abi::MICA_PP_OP_QUERY_POWER_CAPS: {
            if (!kOut || outCap < sizeof(micant::abi::MicaPowerCapsRecord)) { req.status = 122u; return 0u; }
            micant::abi::MicaPowerCapsRecord caps{};
            pp.queryPowerCaps(caps);
            std::memcpy(kOut, &caps, sizeof(caps));
            outBytes     = static_cast<uint32_t>(sizeof(caps));
            req.outCount = 1u;
            req.status   = 0u;
            return 0u;
        }
        case micant::abi::MICA_PP_OP_ENUM_SCHEMES: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaPowerSchemeRecord)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = pp.enumSchemes(
                reinterpret_cast<micant::abi::MicaPowerSchemeRecord*>(kOut), maxRecs, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaPowerSchemeRecord));
            return 0u;
        }
        case micant::abi::MICA_PP_OP_GET_ACTIVE_SCHEME: {
            req.guid1  = pp.getActiveScheme();
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_PP_OP_SET_ACTIVE_SCHEME: {
            req.status = pp.setActiveScheme(req.guid1);
            return 0u;
        }
        case micant::abi::MICA_PP_OP_READ_SCHEME_VALUE: {
            uint32_t val = 0u;
            req.status = pp.readSchemeValue(req.guid1, req.param1, val);
            req.param2 = val;
            return 0u;
        }
        case micant::abi::MICA_PP_OP_WRITE_SCHEME_VALUE: {
            req.status = pp.writeSchemeValue(req.guid1, req.param1, req.param2);
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteDnsTrustOp77(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDnsTrustOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& dt = micant::km::dns_trust77_baremetal::BareMetalDnsTrust77Engine::get();
    if (isAp) dt.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_DT_OP_DNS_QUERY: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaDnsRecordEntry)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = dt.dnsQuery(
                req.name, static_cast<uint16_t>(req.param1),
                reinterpret_cast<micant::abi::MicaDnsRecordEntry*>(kOut), maxRecs, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaDnsRecordEntry));
            return 0u;
        }
        case micant::abi::MICA_DT_OP_DNS_CACHE_LIST: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaDnsRecordEntry)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            req.status = dt.dnsCacheList(
                reinterpret_cast<micant::abi::MicaDnsRecordEntry*>(kOut), maxRecs, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaDnsRecordEntry));
            return 0u;
        }
        case micant::abi::MICA_DT_OP_DNS_CACHE_FLUSH: {
            req.outCount = dt.dnsCacheFlush(nullptr);
            req.status   = 0u;
            return 0u;
        }
        case micant::abi::MICA_DT_OP_DNS_CACHE_FLUSH_ENTRY: {
            req.outCount = dt.dnsCacheFlush(req.name);
            req.status   = 0u;
            return 0u;
        }
        case micant::abi::MICA_DT_OP_DNS_CACHE_ADD: {
            req.status = dt.dnsCacheAdd(req.name, static_cast<uint16_t>(req.param1), req.param2, req.flags, req.extra);
            return 0u;
        }
        case micant::abi::MICA_DT_OP_CAT_ACQUIRE: {
            uint64_t h = dt.acquireCatAdmin(callerPid);
            if (h == 0ULL) { req.status = 8u; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DT_OP_CAT_RELEASE: {
            req.status = dt.releaseCatAdmin(callerPid, req.handle) ? 0u : 6u;
            return 0u;
        }
        case micant::abi::MICA_DT_OP_CAT_ENUM_BY_HASH: {
            char catPath[128]{};
            req.status = dt.enumCatalogByHash(callerPid, req.handle, req.hash32, req.hashLen, catPath, sizeof(catPath));
            if (req.status == 0u && kOut && outCap > 0u) {
                size_t len = 0u;
                while (catPath[len] && len + 1u < outCap) { kOut[len] = static_cast<uint8_t>(catPath[len]); ++len; }
                kOut[len] = 0u;
                outBytes = static_cast<uint32_t>(len + 1u);
                req.outCount = 1u;
            }
            return 0u;
        }
        case micant::abi::MICA_DT_OP_WIN_VERIFY_FILE: {
            req.status  = dt.verifyFileTrust(req.name, req.hash32);
            req.hashLen = 32u;
            return 0u;
        }
        default:
            req.status = 87u;
            return 0u;
    }
}

uint32_t HalpExecuteComRtOp78(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaComRtOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& com = micant::km::com_runtime78_baremetal::BareMetalComRuntime78Engine::get();
    if (isAp) com.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_COM_OP_REGISTER_CLASS: {
            uint32_t cookie = 0u;
            uint64_t h = com.registerClass(callerPid, req.guid, req.param1, req.flags, req.classId, cookie);
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; } // E_OUTOFMEMORY
            req.handle = h;
            req.param2 = cookie;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_REVOKE_CLASS: {
            req.status = com.revokeClass(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_QUERY_CLASS: {
            micant::abi::MicaComClassEntry ent{};
            bool ok = com.queryClass(&req.guid, req.classId, ent);
            if (!ok) { req.status = 0x80040154u; return 0u; } // REGDB_E_CLASSNOTREG
            if (kOut && outCap >= sizeof(ent)) {
                std::memcpy(kOut, &ent, sizeof(ent));
                outBytes     = static_cast<uint32_t>(sizeof(ent));
                req.outCount = 1u;
            }
            req.guid   = ent.clsid;
            req.handle = ent.regHandle;
            req.param2 = ent.cookie;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_LIST_CLASSES: {
            uint32_t maxRecs = (kOut != nullptr) ? (outCap / sizeof(micant::abi::MicaComClassEntry)) : 0u;
            uint32_t cnt = 0u, tot = 0u;
            com.listClasses(reinterpret_cast<micant::abi::MicaComClassEntry*>(kOut), maxRecs, cnt, tot);
            req.outCount   = cnt;
            req.totalCount = tot;
            outBytes       = cnt * static_cast<uint32_t>(sizeof(micant::abi::MicaComClassEntry));
            req.status     = 0u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_GEN_GUID: {
            com.generateGuid(req.guid);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_MTA_INC: {
            req.param2 = com.incMtaUsage();
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_MTA_DEC: {
            req.param2 = com.decMtaUsage();
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_COM_OP_NOTE_WINRT: {
            com.noteWinRtOp(req.param1, req.param2);
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 0x80070057u;
            return 0u;
    }
}

uint32_t HalpExecuteDwmDxgiOp79(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDwmDxgiOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& dd = micant::km::dwm_dxgi79_baremetal::BareMetalDwmDxgi79Engine::get();
    if (isAp) dd.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_DD_OP_DWM_QUERY_ENABLED: {
            req.val32  = 1u;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_SET_ATTR: {
            req.status = dd.dwmSetAttr(req.hwnd, req.param1, req.val32);
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_GET_ATTR: {
            req.status = dd.dwmGetAttr(req.hwnd, req.param1, req.val32, req.mLeft, req.mTop, req.mRight, req.mBottom);
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_EXTEND_FRAME: {
            req.status = dd.dwmExtendFrame(req.hwnd, req.mLeft, req.mRight, req.mTop, req.mBottom);
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_TIMING_FLUSH: {
            micant::abi::MicaDwmTimingReply rep{};
            dd.dwmTimingOrFlush(req.param1 != 0u, rep);
            if (kOut && outCap >= sizeof(rep)) {
                std::memcpy(kOut, &rep, sizeof(rep));
                outBytes = static_cast<uint32_t>(sizeof(rep));
                req.outCount = 1u;
            }
            req.val32  = rep.colorizationArgb;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_BLUR_BEHIND: {
            req.status = dd.dwmBlurBehind(req.hwnd, req.val32);
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_THUMB_REGISTER: {
            uint64_t h = dd.registerThumbnail(callerPid, req.hwnd, req.hwnd2);
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_THUMB_UPDATE: {
            req.status = dd.updateThumbnail(callerPid, req.handle, req.param1, req.param2,
                                            req.mLeft, req.mTop, req.mRight, req.mBottom) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_THUMB_QUERY_SZ: {
            uint32_t w = 0u, h = 0u;
            if (!dd.queryThumbnailSourceSize(callerPid, req.handle, w, h)) {
                req.status = 0x80070057u;
                return 0u;
            }
            req.param1 = w;
            req.param2 = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DWM_THUMB_UNREG: {
            req.status = dd.unregisterThumbnail(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_QUERY_ADAPTER: {
            micant::abi::MicaDxgiAdapterInfo info{};
            dd.queryAdapter(info);
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
                req.outCount = 1u;
            }
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_QUERY_OUTPUT: {
            micant::abi::MicaDxgiOutputInfo info{};
            dd.queryOutput(info);
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
                req.outCount = 1u;
            }
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_WAIT_VBLANK: {
            uint64_t ticks = dd.waitForVBlank();
            req.param1 = static_cast<uint32_t>(ticks);
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_SC_CREATE: {
            uint64_t h = dd.createSwapChain(
                callerPid, req.hwnd, req.param1, req.param2, req.param3, req.param4,
                req.val32 & 1u, (req.val32 >> 8) & 0xFFu, static_cast<uint32_t>(req.mLeft)
            );
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_SC_PRESENT: {
            micant::abi::MicaDxgiSwapChainInfo info{};
            if (!dd.presentSwapChain(callerPid, req.handle, req.param1, info)) {
                req.status = 0x80070057u;
                return 0u;
            }
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
                req.outCount = 1u;
            }
            req.param2 = info.presentCount;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_SC_RESIZE: {
            req.status = dd.resizeSwapChain(
                callerPid, req.handle, req.param4, req.param1, req.param2, req.param3, req.val32
            ) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_SC_STATS: {
            micant::abi::MicaDxgiSwapChainInfo info{};
            if (!dd.querySwapChainStats(callerPid, req.handle, info)) {
                req.status = 0x80070057u;
                return 0u;
            }
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
                req.outCount = 1u;
            }
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_DD_OP_DXGI_SC_DESTROY: {
            req.status = dd.destroySwapChain(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        default:
            req.status = 0x80070057u;
            return 0u;
    }
}

uint32_t HalpExecuteD3dD2dOp80(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dD2dOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& g80 = micant::km::d3d_d2d80_baremetal::BareMetalD3dD2d80Engine::get();
    if (isAp) g80.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_G80_OP_D3D11_DEV_CREATE: {
            uint64_t h = g80.createD3dDevice(callerPid, req.param1, req.param2);
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D3D11_DEV_DESTROY: {
            req.status = g80.destroyD3dDevice(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D3D11_RES_ALLOC: {
            req.status = g80.recordD3dResAlloc(callerPid, req.handle, req.param1) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D3D11_CMD_CLEAR: {
            req.status = g80.recordD3dClear(callerPid, req.handle, req.crc32) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D3D11_CMD_DRAW: {
            req.status = g80.recordD3dDraw(callerPid, req.handle, req.param1, req.crc32) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D3D11_CMD_FLUSH: {
            req.status = g80.recordD3dFlush(callerPid, req.handle, req.crc32) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D3D11_DEV_QUERY: {
            micant::abi::MicaD3d11DevInfo info{};
            if (!g80.queryD3dDevice(callerPid, req.handle, info)) {
                req.status = 0x80070057u;
                return 0u;
            }
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
            }
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D2D1_RT_CREATE: {
            uint64_t h = g80.createD2dRenderTarget(callerPid, req.hwnd, req.param1, req.param2, req.param3, req.param4);
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D2D1_RT_DESTROY: {
            req.status = g80.destroyD2dRenderTarget(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D2D1_RT_RESIZE: {
            req.status = g80.resizeD2dRenderTarget(callerPid, req.handle, req.param1, req.param2) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D2D1_RT_ENDDRAW: {
            req.status = g80.recordD2dEndDraw(callerPid, req.handle, req.param1, req.crc32) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G80_OP_D2D1_RT_QUERY: {
            micant::abi::MicaD2d1RtInfo info{};
            if (!g80.queryD2dRenderTarget(callerPid, req.handle, info)) {
                req.status = 0x80070057u;
                return 0u;
            }
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
            }
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 0x80070057u;
            return 0u;
    }
}

uint32_t HalpExecuteD3d12DWriteOp81(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3d12DWriteOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& g81 = micant::km::d3d12_dwrite81_baremetal::BareMetalD3d12DWrite81Engine::get();
    if (isAp) g81.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_G81_OP_D3D12_DEV_CREATE: {
            uint64_t h = g81.createDevice(callerPid, req.param1);
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_DEV_DESTROY: {
            req.status = g81.destroyDevice(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_ALLOC_GPU_VA: {
            uint64_t va = 0ULL;
            if (!g81.allocGpuVa(callerPid, req.handle, req.param1, va)) {
                req.status = 0x80070057u;
                return 0u;
            }
            req.val64  = va;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_EXEC_CMDLISTS: {
            req.status = g81.recordExecCmdLists(
                callerPid, req.handle, req.param1, req.param2, req.param3, req.param4, req.crc32
            ) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_DEV_QUERY: {
            micant::abi::MicaD3d12DevInfo info{};
            if (!g81.queryDevice(callerPid, req.handle, info)) {
                req.status = 0x80070057u;
                return 0u;
            }
            if (kOut && outCap >= sizeof(info)) {
                std::memcpy(kOut, &info, sizeof(info));
                outBytes = static_cast<uint32_t>(sizeof(info));
            }
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_FENCE_CREATE: {
            uint64_t h = g81.createFence(callerPid, req.val64);
            if (h == 0ULL) { req.status = 0x8007000Eu; return 0u; }
            req.handle = h;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_FENCE_DESTROY: {
            req.status = g81.destroyFence(callerPid, req.handle) ? 0u : 0x80070057u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_FENCE_SIGNAL: {
            uint64_t cur = 0ULL;
            if (!g81.signalFence(callerPid, req.handle, req.val64, cur)) {
                req.status = 0x80070057u;
                return 0u;
            }
            req.val64  = cur;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_D3D12_FENCE_QUERY: {
            uint64_t cur = 0ULL;
            if (!g81.queryFence(callerPid, req.handle, cur)) {
                req.status = 0x80070057u;
                return 0u;
            }
            req.val64  = cur;
            req.status = 0u;
            return 0u;
        }
        case micant::abi::MICA_G81_OP_DWRITE_LAYOUT_NOTE: {
            g81.noteDWriteLayout(req.param1);
            req.status = 0u;
            return 0u;
        }
        default:
            req.status = 0x80070057u;
            return 0u;
    }
}

uint32_t HalpExecuteKtmWnfKspOp82(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaKtmWnfKspOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept {
    auto& k82 = micant::km::ktm_wnf_ksp82_baremetal::BareMetalKtmWnfKsp82Engine::get();
    if (isAp) k82.noteApCall();
    outBytes = 0u;

    switch (req.op) {
        case micant::abi::MICA_K82_OP_TX_CREATE: {
            uint64_t h = 0ULL;
            req.status = k82.txCreate(
                callerPid, 0u, req.guid, req.param1, req.param2, req.param3, req.name, h, req.guid
            );
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_OBJ_CREATE: {
            uint64_t h = 0ULL;
            req.status = k82.txCreate(
                callerPid, static_cast<uint8_t>(req.param1 ? req.param1 : 1u),
                req.guid, 0u, 0u, 0u, req.name, h, req.guid
            );
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_OPEN: {
            uint64_t h = 0ULL;
            req.status = k82.txOpenByGuid(callerPid, req.guid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_COMMIT: {
            req.status = k82.txCommit(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_ROLLBACK: {
            req.status = k82.txRollback(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_QUERY: {
            micant::abi::MicaKtmTxInfo info{};
            char fullDesc[64]{};
            req.status = k82.txQuery(callerPid, req.handle, info, fullDesc, sizeof(fullDesc));
            if (req.status == 0u) {
                std::memcpy(req.guid, info.uowGuid, 16u);
                std::memcpy(req.name, fullDesc, sizeof(req.name));
                req.param1 = info.outcome;
                req.param2 = info.isolationLevel;
                req.param3 = info.isolationFlags;
                req.param4 = info.timeoutMs;
                req.outLen = info.stagedRegOps;
                if (kOut && outCap >= sizeof(info)) {
                    std::memcpy(kOut, &info, sizeof(info));
                    outBytes = static_cast<uint32_t>(sizeof(info));
                }
            }
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_SET_INFO: {
            req.status = k82.txSetInfo(callerPid, req.handle, req.param1, req.param2, req.param3, req.name);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_STAGE_REG: {
            req.status = k82.txStageRegWrite(
                callerPid, req.handle, req.subKey, req.name, req.param1, kIn, inBytes
            );
            return 0u;
        }
        case micant::abi::MICA_K82_OP_TX_CLOSE: {
            req.status = k82.txClose(callerPid, req.handle) ? 0u : 0xC0000008u;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_WNF_CREATE: {
            uint64_t sn = 0ULL;
            req.status = k82.wnfCreate(callerPid, req.param1, req.val64, sn);
            req.val64  = sn;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_WNF_UPDATE: {
            uint32_t newStamp = 0u;
            req.status = k82.wnfUpdate(req.val64, kIn, inBytes, req.param1, req.param2 != 0u, newStamp);
            req.param1 = newStamp;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_WNF_QUERY: {
            uint32_t stamp = 0u, sz = 0u;
            req.status = k82.wnfQuery(req.val64, kOut, outCap, stamp, sz);
            req.param1 = stamp;
            req.outLen = sz;
            if (req.status == 0u && kOut && sz <= outCap) outBytes = sz;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_WNF_DELETE_DATA: {
            uint32_t stamp = 0u;
            req.status = k82.wnfDeleteData(req.val64, stamp);
            req.param1 = stamp;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_WNF_DELETE_NAME: {
            req.status = k82.wnfDeleteName(req.val64);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_OPEN_PROV: {
            uint64_t h = 0ULL;
            req.status = k82.kspOpenProvider(callerPid, h);
            req.handle = h;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_CREATE_KEY: {
            uint64_t hKey = 0ULL;
            req.status = k82.kspCreateKey(callerPid, req.handle, req.subKey, req.name, req.flags, hKey);
            req.val64  = hKey;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_OPEN_KEY: {
            uint64_t hKey = 0ULL;
            req.status = k82.kspOpenKey(callerPid, req.handle, req.name, hKey);
            req.val64  = hKey;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_FINALIZE_KEY: {
            req.status = k82.kspFinalizeKey(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_DELETE_KEY: {
            req.status = k82.kspDeleteKey(callerPid, req.handle);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_FREE_OBJ: {
            req.status = k82.kspFreeObject(callerPid, req.handle) ? 0u : 0x80090026u;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_SET_PROP: {
            req.status = k82.kspSetProperty(callerPid, req.handle, req.subKey, kIn, inBytes);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_GET_PROP: {
            uint32_t gotLen = 0u;
            req.status = k82.kspGetProperty(callerPid, req.handle, req.subKey, kOut, outCap, gotLen);
            req.outLen = gotLen;
            if (req.status == 0u && kOut && gotLen <= outCap) outBytes = gotLen;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_ENCRYPT: {
            uint32_t gotLen = 0u;
            req.status = k82.kspEncrypt(callerPid, req.handle, kIn, inBytes, kOut, outCap, gotLen);
            req.outLen = gotLen;
            if (req.status == 0u && kOut && gotLen <= outCap) outBytes = gotLen;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_DECRYPT: {
            uint32_t gotLen = 0u;
            req.status = k82.kspDecrypt(callerPid, req.handle, kIn, inBytes, kOut, outCap, gotLen);
            req.outLen = gotLen;
            if (req.status == 0u && kOut && gotLen <= outCap) outBytes = gotLen;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_SIGN_HASH: {
            uint32_t gotLen = 0u;
            req.status = k82.kspSignHash(callerPid, req.handle, kIn, inBytes, kOut, outCap, gotLen);
            req.outLen = gotLen;
            if (req.status == 0u && kOut && gotLen <= outCap) outBytes = gotLen;
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_VERIFY_SIG: {
            uint32_t hLen = req.param1;
            uint32_t sLen = req.param2;
            if (!kIn || hLen == 0u || hLen > inBytes || sLen > inBytes - hLen) {
                req.status = 0x80090027u;
                return 0u;
            }
            req.status = k82.kspVerifySignature(callerPid, req.handle, kIn, hLen, kIn + hLen, sLen);
            return 0u;
        }
        case micant::abi::MICA_K82_OP_KSP_ENUM_KEY: {
            req.status = k82.kspEnumKey(callerPid, req.handle, req.param1, req.name, req.subKey);
            return 0u;
        }
        default:
            req.status = 0xC000000Du;
            return 0u;
    }
}

} // namespace micant::kernel
