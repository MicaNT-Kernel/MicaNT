// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Utility (Milestone 100 CENTURY SEAL!)
// Compiled with stock LLVM-MinGW C++23 (-loledlg -lrtutils -lmgmtapi -lsrclient -luuid),
// ZERO MicaNT headers! Exercises 114 Sovereign Known System32 DLLs:
//   111th: oledlg.dll, 112th: rtutils.dll, 113th: mgmtapi.dll, 114th: srclient.dll
// ============================================================================

#include <windows.h>
#include <oledlg.h>
#include <rtutils.h>
#include <mgmtapi.h>
#include <srrestoreptapi.h>
#include <cstdio>

int main() {
    // 1. oledlg.dll (111th): OleUIInsertObjectW + OleUICanConvertOrActivateAs + OleUIAddVerbMenuW
    OLEUIINSERTOBJECTW io{};
    io.cbStruct = sizeof(io);
    if (OleUIInsertObjectW(&io) != OLEUI_OK || io.sc != S_OK) return 1;
    if (!OleUICanConvertOrActivateAs(io.clsid, FALSE, 0)) return 2;
    HMENU hOutMenu = nullptr;
    if (!OleUIAddVerbMenuW(nullptr, L"MicaObj", nullptr, 0, 1, 10, TRUE, 11, &hOutMenu) || !hOutMenu) return 3;

    // 2. rtutils.dll (112th): RouterLogRegisterW -> RouterLogEventW -> RouterGetErrorStringW -> TraceRegisterExW
    HANDLE hLog = RouterLogRegisterW(L"MicaM100Router");
    if (!hLog) return 4;
    RouterLogEventW(hLog, EVENTLOG_INFORMATION_TYPE, 100u, 0u, nullptr, 0u);
    LPWSTR errStr = nullptr;
    if (RouterGetErrorStringW(100u, &errStr) != 0u || !errStr) { RouterLogDeregisterW(hLog); return 5; }
    LocalFree(errStr);
    RouterLogDeregisterW(hLog);
    DWORD trId = TraceRegisterExW(L"MicaM100Trace", TRACE_USE_CONSOLE);
    if (trId == INVALID_TRACEID) return 6;
    if (TraceDeregisterW(trId) != 0u) return 7;

    // 3. mgmtapi.dll (113th): SnmpMgrOpen -> StrToOid -> Request -> OidToStr -> TrapListen -> Close
    char agent[] = "127.0.0.1";
    char comm[]  = "public";
    LPSNMP_MGR_SESSION sess = SnmpMgrOpen(agent, comm, 1000, 1);
    if (!sess) return 8;
    char oidIn[] = "1.3.6.1.4.1.100";
    AsnObjectIdentifier oid{};
    if (!SnmpMgrStrToOid(oidIn, &oid) || oid.idLength != 7u || oid.ids[6] != 100u) { SnmpMgrClose(sess); return 9; }
    LPSTR oidOut = nullptr;
    if (!SnmpMgrOidToStr(&oid, &oidOut) || !oidOut) { GlobalFree(oid.ids); SnmpMgrClose(sess); return 10; }
    GlobalFree(oidOut);
    SnmpVarBind vb{};
    vb.name = oid;
    RFC1157VarBindList vbl{ &vb, 1u };
    AsnInteger errSt = -1, errIdx = -1;
    if (!SnmpMgrRequest(sess, SNMP_PDU_GET, &vbl, &errSt, &errIdx) || errSt != 0 || vb.value.asnValue.number != 100) {
        GlobalFree(oid.ids); SnmpMgrClose(sess); return 11;
    }
    GlobalFree(oid.ids);
    HANDLE hTrap = nullptr;
    if (!SnmpMgrTrapListen(&hTrap) || !hTrap) { SnmpMgrClose(sess); return 12; }
    CloseHandle(hTrap);
    if (!SnmpMgrClose(sess)) return 13;

    // 4. srclient.dll (114th): SRSetRestorePointW -> SRRemoveRestorePoint
    RESTOREPOINTINFOW rp{};
    rp.dwEventType     = BEGIN_SYSTEM_CHANGE;
    rp.dwRestorePtType = CHECKPOINT;
    lstrcpyW(rp.szDescription, L"MicaNT Milestone 100 Century Seal");
    STATEMGRSTATUS st{};
    if (!SRSetRestorePointW(&rp, &st) || st.nStatus != 0u || st.llSequenceNumber <= 100) return 14;
    if (SRRemoveRestorePoint(static_cast<DWORD>(st.llSequenceNumber)) != 0u) return 15;

    std::printf("M100_UNMOD_OK seq=%lld oidLen=7\n", static_cast<long long>(st.llSequenceNumber));
    return 0x100;
}
