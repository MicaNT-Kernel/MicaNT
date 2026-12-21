// Unmodified Retail C++23 RPC (rpcrt4.dll), Classic Event Log (advapi32.dll) &
// Modern Windows Eventing (wevtapi.dll) Binary (Milestone 72)
// Compiled with stock clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc -Wl,-s
// -lrpcrt4 -lwevtapi -ladvapi32 (ZERO MicaNT headers!)

#include <windows.h>
#include <rpc.h>
#include <winevt.h>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

int main() {
    // 1. rpcrt4.dll: Hardware-entropy UUID creation, formatting, parsing, compare/hash/nil
    UUID u1{}, u2{}, uSeq{}, uNil{}, uParsed{};
    RPC_STATUS st1 = UuidCreate(&u1);
    RPC_STATUS st2 = UuidCreate(&u2);
    RPC_STATUS st3 = UuidCreateSequential(&uSeq);
    RPC_STATUS st4 = UuidCreateNil(&uNil);

    RPC_STATUS eqSt = 0, cmpSt = 0, nilSt = 0, hashSt = 0;
    RPC_WSTR uStr = nullptr;
    RPC_STATUS stToStr = UuidToStringW(&u1, &uStr);
    RPC_STATUS stFromStr = (stToStr == RPC_S_OK && uStr) ? UuidFromStringW(uStr, &uParsed) : RPC_S_INVALID_STRING_UUID;
    if (uStr) RpcStringFreeW(&uStr);

    bool uuidOk = (st1 == RPC_S_OK && st2 == RPC_S_OK && st3 == RPC_S_OK && st4 == RPC_S_OK &&
                   stToStr == RPC_S_OK && stFromStr == RPC_S_OK &&
                   UuidEqual(&u1, &uParsed, &eqSt) != 0 && eqSt == RPC_S_OK &&
                   UuidEqual(&u1, &u2, &eqSt) == 0 &&
                   UuidCompare(&u1, &uParsed, &cmpSt) == 0 &&
                   UuidIsNil(&uNil, &nilSt) != 0 && UuidIsNil(&u1, &nilSt) == 0 &&
                   UuidHash(&u1, &hashSt) == UuidHash(&uParsed, &hashSt));

    // 2. rpcrt4.dll: String Binding Compose/Parse & Binding Handle From/To/Copy/Free
    RPC_WSTR composed = nullptr, parsedProt = nullptr, parsedEp = nullptr, backStr = nullptr;
    RPC_STATUS sb1 = RpcStringBindingComposeW(
        nullptr,
        const_cast<RPC_WSTR>(reinterpret_cast<const unsigned short*>(L"ncalrpc")),
        nullptr,
        const_cast<RPC_WSTR>(reinterpret_cast<const unsigned short*>(L"MicaRetail72")),
        nullptr,
        &composed
    );
    RPC_STATUS sb2 = (sb1 == RPC_S_OK && composed)
        ? RpcStringBindingParseW(composed, nullptr, &parsedProt, nullptr, &parsedEp, nullptr)
        : RPC_S_INVALID_STRING_BINDING;
    RPC_BINDING_HANDLE hBind = nullptr, hCopy = nullptr;
    RPC_STATUS sb3 = (sb1 == RPC_S_OK && composed) ? RpcBindingFromStringBindingW(composed, &hBind) : RPC_S_INVALID_BINDING;
    RPC_STATUS sb4 = (sb3 == RPC_S_OK && hBind) ? RpcBindingCopy(hBind, &hCopy) : RPC_S_INVALID_BINDING;
    RPC_STATUS sb5 = (sb4 == RPC_S_OK && hCopy) ? RpcBindingToStringBindingW(hCopy, &backStr) : RPC_S_INVALID_BINDING;

    bool bindOk = (sb1 == RPC_S_OK && sb2 == RPC_S_OK && sb3 == RPC_S_OK && sb4 == RPC_S_OK && sb5 == RPC_S_OK &&
                   parsedProt && _wcsicmp(reinterpret_cast<const wchar_t*>(parsedProt), L"ncalrpc") == 0 &&
                   parsedEp   && _wcsicmp(reinterpret_cast<const wchar_t*>(parsedEp), L"MicaRetail72") == 0 &&
                   backStr    && _wcsicmp(reinterpret_cast<const wchar_t*>(backStr), L"ncalrpc:[MicaRetail72]") == 0);
    if (hCopy) RpcBindingFree(&hCopy);
    if (hBind) RpcBindingFree(&hBind);
    if (composed)   RpcStringFreeW(&composed);
    if (parsedProt) RpcStringFreeW(&parsedProt);
    if (parsedEp)   RpcStringFreeW(&parsedEp);
    if (backStr)    RpcStringFreeW(&backStr);

    // 3. advapi32.dll: Classic Event Log (RegisterEventSourceW -> ReportEventW -> OpenEventLogW -> ReadEventLogW)
    bool classicEvtOk = false;
    HANDLE hSrc = RegisterEventSourceW(nullptr, L"UnmodRetail72");
    if (hSrc) {
        const wchar_t* strs[1] = { L"Retail C++23 EventLog entry verified on MicaNT!" };
        uint32_t rawWord = 0x72727272u;
        BOOL repOk = ReportEventW(hSrc, EVENTLOG_INFORMATION_TYPE, 72, 7250, nullptr, 1, sizeof(rawWord), strs, &rawWord);
        DeregisterEventSource(hSrc);

        HANDLE hLog = OpenEventLogW(nullptr, L"Application");
        if (repOk && hLog) {
            DWORD recCount = 0, oldest = 0;
            BOOL cOk = GetNumberOfEventLogRecords(hLog, &recCount);
            BOOL oOk = GetOldestEventLogRecord(hLog, &oldest);
            std::vector<uint8_t> buf(4096);
            DWORD bytesRead = 0, minNeeded = 0;
            BOOL rOk = ReadEventLogW(
                hLog,
                EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ,
                0,
                buf.data(),
                static_cast<DWORD>(buf.size()),
                &bytesRead,
                &minNeeded
            );
            CloseEventLog(hLog);
            if (cOk && oOk && rOk && bytesRead >= sizeof(EVENTLOGRECORD)) {
                const auto* rec = reinterpret_cast<const EVENTLOGRECORD*>(buf.data());
                classicEvtOk = (recCount >= 2 && oldest >= 1 &&
                                rec->Reserved == 0x654C664Cu &&
                                rec->EventID == 7250u &&
                                rec->EventType == EVENTLOG_INFORMATION_TYPE &&
                                rec->DataLength == sizeof(rawWord));
            }
        }
    }

    // 4. wevtapi.dll: Modern Channel Enum, EvtOpenLog/EvtGetLogInfo, EvtQuery XPath + EvtRender XML!
    bool wevtOk = false;
    EVT_HANDLE hEnum = EvtOpenChannelEnum(nullptr, 0);
    int chanCount = 0;
    if (hEnum) {
        wchar_t chBuf[64]{};
        DWORD used = 0;
        while (EvtNextChannelPath(hEnum, 64, chBuf, &used)) {
            ++chanCount;
        }
        EvtClose(hEnum);
    }

    EVT_HANDLE hLog2 = EvtOpenLog(nullptr, L"Application", EvtOpenChannelPath);
    uint64_t logRecs = 0;
    if (hLog2) {
        EVT_VARIANT var{};
        DWORD used = 0;
        if (EvtGetLogInfo(hLog2, EvtLogNumberOfLogRecords, sizeof(var), &var, &used)) {
            logRecs = var.UInt64Val;
        }
        EvtClose(hLog2);
    }

    EVT_HANDLE hQ = EvtQuery(nullptr, L"Application", L"*[System[(EventID=7250)]]", EvtQueryChannelPath | EvtQueryReverseDirection);
    bool xmlOk = false;
    if (hQ) {
        EVT_HANDLE evs[4]{};
        DWORD ret = 0;
        if (EvtNext(hQ, 4, evs, 1000, 0, &ret) && ret >= 1) {
            DWORD bufUsed = 0, propCnt = 0;
            std::vector<wchar_t> xmlBuf(512);
            if (EvtRender(nullptr, evs[0], EvtRenderEventXml, static_cast<DWORD>(xmlBuf.size() * sizeof(wchar_t)),
                          xmlBuf.data(), &bufUsed, &propCnt)) {
                std::wstring xml(xmlBuf.data());
                xmlOk = (xml.find(L"<EventID>7250</EventID>") != std::wstring::npos &&
                         xml.find(L"UnmodRetail72") != std::wstring::npos &&
                         xml.find(L"MICANT-HOST") != std::wstring::npos);
            }
            for (DWORD i = 0; i < ret; ++i) EvtClose(evs[i]);
        }
        EvtClose(hQ);
    }
    wevtOk = (chanCount == 4 && logRecs >= 2 && xmlOk);

    bool allOk = uuidOk && bindOk && classicEvtOk && wevtOk;
    std::cout << "[UNMOD_RPC_EVT_CXX23] " << (allOk ? "PASS" : "FAIL")
              << " uuid=" << (uuidOk ? "OK" : "NO")
              << " bind=" << (bindOk ? "OK" : "NO")
              << " evt=" << (classicEvtOk ? "OK" : "NO")
              << " wevt=" << (wevtOk ? "OK" : "NO")
              << " ch=" << chanCount << " recs=" << logRecs << std::endl;
    return allOk ? 0x72 : 1;
}
