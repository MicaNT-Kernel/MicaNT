// ============================================================================
// MicaNT: Milestone 115 Unmodified Retail C++23 4-DLL Application
// Official Retail Headers ONLY: <windows.h>, <mi.h>, <uiautomation.h>,
//   <dinput.h>, <errors.h>, <cstdio>
// Links: -lmi -luiautomationcore -ldinput -lquartz -lole32 -luuid
// Verifies genuine PE32+ dynamic imports against:
//   mi.dll (171st), uiautomationcore.dll (172nd),
//   dinput.dll (173rd), quartz.dll (174th)
// Exits with 0x00000115 on full success.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#define DIRECTINPUT_VERSION 0x0700
#include <windows.h>
#include <mi.h>
#include <uiautomation.h>
#include <dinput.h>
#include <errors.h>
#include <cstdio>
#include <cstring>

int main() {
    // 1. mi.dll (171st Known DLL): MI_Application_InitializeV1 -> NewSession -> Close
    MI_Application app = MI_APPLICATION_NULL;
    MI_Result mr1 = MI_Application_InitializeV1(0, L"MicaM115", nullptr, &app);
    if (mr1 != MI_RESULT_OK || !app.ft) return 0x11;

    MI_Session sess = MI_SESSION_NULL;
    MI_Result mr2 = MI_Application_NewSession(&app, nullptr, nullptr, nullptr, nullptr, nullptr, &sess);
    if (mr2 != MI_RESULT_OK || !sess.ft) {
        MI_Application_Close(&app);
        return 0x12;
    }
    MI_Result mr3 = MI_Session_Close(&sess, nullptr, nullptr);
    MI_Result mr4 = MI_Application_Close(&app);
    if (mr3 != MI_RESULT_OK || mr4 != MI_RESULT_OK) return 0x13;

    // 2. uiautomationcore.dll (172nd Known DLL): UiaClientsAreListening + RootNode + LookupId
    if (!UiaClientsAreListening()) return 0x21;
    HUIANODE rootNode = nullptr;
    if (FAILED(UiaGetRootNode(&rootNode)) || !rootNode) return 0x22;
    int propId = UiaLookupId(AutomationIdentifierType_Property, &Name_Property_GUID);
    BOOL relOk = UiaNodeRelease(rootNode);
    if (propId <= 0 || !relOk) return 0x23;

    // 3. dinput.dll (173rd Known DLL): DirectInputCreateA -> EnumDevices + GetDeviceStatus + Release
    IDirectInputA* pDI = nullptr;
    HRESULT hrDi = DirectInputCreateA(GetModuleHandleA(nullptr), DIRECTINPUT_VERSION, &pDI, nullptr);
    if (FAILED(hrDi) || !pDI) return 0x31;
    HRESULT hrEnum = pDI->EnumDevices(DIDEVTYPE_KEYBOARD, nullptr, nullptr, DIEDFL_ALLDEVICES);
    HRESULT hrStat = pDI->GetDeviceStatus(GUID_SysKeyboard);
    ULONG rem = pDI->Release();
    if (FAILED(hrEnum) || FAILED(hrStat) || rem != 0u) return 0x32;

    // 4. quartz.dll (174th Known DLL): AMGetErrorTextA + AMGetErrorTextW
    char errA[128]{};
    DWORD lenA = AMGetErrorTextA(S_OK, errA, 128);
    wchar_t errW[128]{};
    DWORD lenW = AMGetErrorTextW(E_FAIL, errW, 128);
    if (lenA < 10u || lenW < 10u || std::strstr(errA, "completed") == nullptr) return 0x41;

    std::printf("M115_OK mi=1 uia=%d di=1 qtz=%lu\n", propId, static_cast<unsigned long>(lenA));
    std::fflush(stdout);
    return 0x00000115;
}
