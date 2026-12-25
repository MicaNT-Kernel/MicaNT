// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m113_cxx23.cpp)
// 166 Sovereign Known System32 DLLs & LANDMARK 536 WDK!
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <windows.h>, <rtmv2.h>, <patchapi.h>, <mapi.h>, <xinput.h>
// Links standard MinGW-w64 -lrtm -lmspatcha -lmapi32 -lxinput9_1_0!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rtmv2.h>
#include <patchapi.h>
#include <mapi.h>
#include <xinput.h>
#include <cstdio>
#include <cwchar>

int main() {
    // 1. rtm.dll (163rd)
    RTM_ENTITY_INFO ei{};
    RTM_REGN_PROFILE prof{};
    RTM_ENTITY_HANDLE hRtm = nullptr;
    RTM_ENUM_HANDLE hEnum = nullptr;
    DWORD r1 = RtmRegisterEntity(&ei, nullptr, nullptr, FALSE, &prof, &hRtm);
    DWORD r2 = hRtm ? RtmCreateDestEnum(hRtm, RTM_VIEW_MASK_UCAST, 0u, nullptr, 0u, &hEnum) : 1u;
    DWORD r3 = (hRtm && hEnum) ? RtmDeleteEnumHandle(hRtm, hEnum) : 1u;
    DWORD r4 = hRtm ? RtmDeregisterEntity(hRtm) : 1u;
    bool rtmOk = (r1 == NO_ERROR && hRtm && prof.MaxNextHopsInRoute == 64u &&
                  r2 == NO_ERROR && hEnum && r3 == NO_ERROR && r4 == NO_ERROR);

    // 2. mspatcha.dll (164th)
    BOOL p1 = TestApplyPatchToFileW(L"update.pat", L"target.bin", 0u);
    wchar_t sigBuf[32]{};
    BOOL p2 = GetFilePatchSignatureW(L"target.bin", 0u, nullptr, 0u, nullptr, 0u, nullptr, sizeof(sigBuf), sigBuf);
    bool patchOk = (p1 == TRUE && p2 == TRUE && wcsncmp(sigBuf, L"4D494341", 8) == 0);

    // 3. mapi32.dll (165th)
    LHANDLE hMapi = 0;
    ULONG m1 = MAPILogon(0, nullptr, nullptr, 0u, 0u, &hMapi);
    ULONG m2 = hMapi ? MAPILogoff(hMapi, 0, 0u, 0u) : 1u;
    bool mapiOk = (m1 == SUCCESS_SUCCESS && hMapi != 0 && m2 == SUCCESS_SUCCESS);

    // 4. xinput9_1_0.dll (166th)
    XINPUT_STATE st1{}, st2{};
    XINPUT_CAPABILITIES caps{};
    DWORD x1 = XInputGetState(0u, &st1);
    DWORD x2 = XInputGetState(0u, &st2);
    DWORD x3 = XInputGetCapabilities(0u, XINPUT_FLAG_GAMEPAD, &caps);
    bool xi9Ok = (x1 == ERROR_SUCCESS && x2 == ERROR_SUCCESS && st2.dwPacketNumber > st1.dwPacketNumber &&
                  x3 == ERROR_SUCCESS && caps.Type == XINPUT_DEVTYPE_GAMEPAD);

    if (rtmOk && patchOk && mapiOk && xi9Ok) {
        std::printf("M113_UNMOD_OK rtm=1 pat=1 mapi=1 xi9=%lu\n", static_cast<unsigned long>(st2.dwPacketNumber));
        std::fflush(stdout);
        return 0x113;
    }
    std::printf("M113_UNMOD_FAIL rtm=%d pat=%d mapi=%d xi9=%d\n", rtmOk ? 1 : 0, patchOk ? 1 : 0, mapiOk ? 1 : 0, xi9Ok ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
