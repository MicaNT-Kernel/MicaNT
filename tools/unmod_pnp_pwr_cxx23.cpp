// ============================================================================
// Unmodified Retail C++23 Windows Hardware & Power Utility
// (setupapi.dll + powrprof.dll)
// Compiled with ZERO MicaNT headers, stock clang++ -std=c++23 -O2
// -static-libstdc++ -static-libgcc -Wl,-s -lsetupapi -lpowrprof
// ============================================================================

#include <initguid.h>
#include <windows.h>
#include <setupapi.h>
#include <powrprof.h>
#include <devguid.h>
#include <iostream>
#include <string>
#include <vector>

static const GUID kIfaceDisk =
    {0x53F56307, 0xB6BF, 0x11D0, {0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B}};

struct LocalProcPowerInfo {
    ULONG Number;
    ULONG MaxMhz;
    ULONG CurrentMhz;
    ULONG MhzLimit;
    ULONG MaxIdleState;
    ULONG CurrentIdleState;
};

static std::string toAscii(const wchar_t* ws) {
    std::string out;
    if (!ws) return out;
    while (*ws) {
        out.push_back((*ws < 128) ? static_cast<char>(*ws) : '?');
        ++ws;
    }
    return out;
}

int main() {
    bool ok = true;

    // 1. SetupAPI: Enumerate all live present PnP hardware devices + properties
    HDEVINFO hDev = SetupDiGetClassDevsW(nullptr, nullptr, nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    DWORD devCount = 0u;
    bool sawPci = false;
    if (hDev != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        for (DWORD i = 0u; SetupDiEnumDeviceInfo(hDev, i, &did); ++i) {
            ++devCount;
            wchar_t hwId[128]{};
            DWORD regType = 0u, reqSz = 0u;
            if (SetupDiGetDeviceRegistryPropertyW(hDev, &did, SPDRP_HARDWAREID, &regType,
                                                  reinterpret_cast<PBYTE>(hwId), sizeof(hwId), &reqSz)) {
                std::string s = toAscii(hwId);
                if (s.rfind("PCI\\VEN_", 0) == 0) sawPci = true;
            }
        }
        if (!SetupDiDestroyDeviceInfoList(hDev)) ok = false;
    } else {
        ok = false;
    }
    if (devCount < 4u || !sawPci) ok = false;

    // 2. SetupAPI: Enumerate live GUID_DEVINTERFACE_DISK symbolic link
    HDEVINFO hIf = SetupDiGetClassDevsW(&kIfaceDisk, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    std::string diskPath;
    if (hIf != INVALID_HANDLE_VALUE) {
        SP_DEVICE_INTERFACE_DATA ifData{};
        ifData.cbSize = sizeof(ifData);
        if (SetupDiEnumDeviceInterfaces(hIf, nullptr, &kIfaceDisk, 0u, &ifData)) {
            DWORD needBytes = 0u;
            SetupDiGetDeviceInterfaceDetailW(hIf, &ifData, nullptr, 0u, &needBytes, nullptr);
            if (needBytes > sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)) {
                std::vector<BYTE> buf(needBytes, 0);
                auto* det = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(buf.data());
                det->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
                if (SetupDiGetDeviceInterfaceDetailW(hIf, &ifData, det, needBytes, nullptr, nullptr)) {
                    diskPath = toAscii(det->DevicePath);
                }
            }
        }
        SetupDiDestroyDeviceInfoList(hIf);
    }
    if (diskPath.find("PCI#") == std::string::npos) ok = false;

    // 3. PowrProf: ACPI Capabilities, 4-Core ProcessorInformation, Active Scheme & Friendly Name
    SYSTEM_POWER_CAPABILITIES spc{};
    if (!GetPwrCapabilities(&spc) || !spc.SystemS5 || !spc.ProcessorThrottle) ok = false;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    DWORD nCpus = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1u;
    std::vector<LocalProcPowerInfo> ppi(nCpus);
    if (CallNtPowerInformation(ProcessorInformation, nullptr, 0u,
                               ppi.data(), static_cast<ULONG>(ppi.size() * sizeof(LocalProcPowerInfo))) != 0) {
        ok = false;
    }
    if (ppi.empty() || ppi[0].MaxMhz < 1000u) ok = false;

    GUID* pActive = nullptr;
    std::string schemeName;
    if (PowerGetActiveScheme(nullptr, &pActive) == ERROR_SUCCESS && pActive) {
        DWORD nameBytes = 0u;
        PowerReadFriendlyName(nullptr, pActive, nullptr, nullptr, nullptr, &nameBytes);
        if (nameBytes >= sizeof(wchar_t)) {
            std::vector<BYTE> nb(nameBytes, 0);
            if (PowerReadFriendlyName(nullptr, pActive, nullptr, nullptr, nb.data(), &nameBytes) == ERROR_SUCCESS) {
                schemeName = toAscii(reinterpret_cast<const wchar_t*>(nb.data()));
            }
        }
        DWORD acMax = 0u;
        if (PowerReadACValueIndex(nullptr, pActive, &GUID_PROCESSOR_SETTINGS_SUBGROUP,
                                  &GUID_PROCESSOR_THROTTLE_MAXIMUM, &acMax) != ERROR_SUCCESS || acMax != 100u) {
            ok = false;
        }
        LocalFree(pActive);
    } else {
        ok = false;
    }
    if (schemeName != "Balanced") ok = false;

    POWER_PLATFORM_ROLE role = PowerDeterminePlatformRole();
    if (role != PlatformRoleWorkstation) ok = false;

    std::cout << "M76_UNMOD_CXX23: devs=" << devCount
              << " pci=" << (sawPci ? 1 : 0)
              << " cpus=" << nCpus
              << " mhz=" << (ppi.empty() ? 0 : ppi[0].MaxMhz)
              << " scheme=" << schemeName
              << " role=" << static_cast<int>(role) << "\n";
    return ok ? 0x76 : 1;
}
