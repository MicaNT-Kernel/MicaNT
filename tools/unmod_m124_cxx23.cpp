// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility for Milestone 124 LANDMARK (#210 DLLs!)
// Links against REAL upstream llvm-mingw import libraries:
//   -ld3dx9_40 -lwinhvemulation -lmsdrm -ldismapi -luuid
// Exercises ALL 4 new Sovereign Known System32 DLLs (207th..#210th)!
// -Wall -Wextra -Werror clean.
// ============================================================================

#include <windows.h>
#include <d3dx9.h>
#include <winhvemulation.h>
#include <msdrm.h>
#include <dismapi.h>
#include <cstdio>

static HRESULT CALLBACK DummyIoCb(VOID*, WHV_EMULATOR_IO_ACCESS_INFO*) { return S_OK; }
static HRESULT CALLBACK DummyMemCb(VOID*, WHV_EMULATOR_MEMORY_ACCESS_INFO*) { return S_OK; }
static HRESULT CALLBACK DummyGetRegCb(VOID*, const WHV_REGISTER_NAME*, UINT32, WHV_REGISTER_VALUE*) { return S_OK; }
static HRESULT CALLBACK DummySetRegCb(VOID*, const WHV_REGISTER_NAME*, UINT32, const WHV_REGISTER_VALUE*) { return S_OK; }
static HRESULT CALLBACK DummyXlatCb(VOID*, UINT64, WHV_TRANSLATE_GVA_FLAGS, WHV_TRANSLATE_GVA_RESULT_CODE*, UINT64*) { return S_OK; }

int main() {
    BOOL ver9 = D3DXCheckVersion(D3D_SDK_VERSION, D3DX_SDK_VERSION);
    ID3DXBuffer* buf = nullptr;
    HRESULT hr1 = D3DXCreateBuffer(64, &buf);
    if (buf) buf->Release();

    WHV_EMULATOR_CALLBACKS cbs{};
    cbs.Size = sizeof(cbs);
    cbs.WHvEmulatorIoPortCallback = DummyIoCb;
    cbs.WHvEmulatorMemoryCallback = DummyMemCb;
    cbs.WHvEmulatorGetVirtualProcessorRegisters = DummyGetRegCb;
    cbs.WHvEmulatorSetVirtualProcessorRegisters = DummySetRegCb;
    cbs.WHvEmulatorTranslateGvaPage = DummyXlatCb;
    WHV_EMULATOR_HANDLE hEmu = nullptr;
    HRESULT hr2 = WHvEmulatorCreateEmulator(&cbs, &hEmu);
    HRESULT hr3 = hEmu ? WHvEmulatorDestroyEmulator(hEmu) : E_FAIL;

    wchar_t auth[] = L"Passport";
    DRMHSESSION hCli = 0;
    HRESULT hr4 = DRMCreateClientSession(nullptr, 0, auth, nullptr, &hCli);
    HRESULT hr5 = hCli ? DRMCloseSession(hCli) : E_FAIL;

    HRESULT hr6 = DismInitialize(DismLogErrorsWarnings, nullptr, nullptr);
    DismSession hDism = 0;
    HRESULT hr7 = DismOpenSession(DISM_ONLINE_IMAGE, nullptr, nullptr, &hDism);
    HRESULT hr8 = hDism ? DismCloseSession(hDism) : E_FAIL;
    HRESULT hr9 = DismShutdown();

    if (!ver9 || hr1 != S_OK || hr2 != S_OK || hr3 != S_OK ||
        hr4 != S_OK || hr5 != S_OK || hr6 != S_OK || hr7 != S_OK ||
        hr8 != S_OK || hr9 != S_OK) {
        std::printf("M124 FAIL %d/%ld/%ld/%ld/%ld/%ld/%ld/%ld/%ld/%ld\n",
            (int)ver9, (long)hr1, (long)hr2, (long)hr3, (long)hr4,
            (long)hr5, (long)hr6, (long)hr7, (long)hr8, (long)hr9);
        return 1;
    }
    std::printf("M124_210DLL_OK %d/%ld/%ld/%ld\n", (int)ver9, (long)hr2, (long)hr4, (long)hr7);
    return 0x124;
}
