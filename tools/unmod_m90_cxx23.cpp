// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <ras.h> (rasapi32.dll), <winnls.h> (normaliz.dll),
//   <icm.h> (mscms.dll), <virtdisk.h> (virtdisk.dll)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ras.h>
#include <winnls.h>
#include <icm.h>
#include <virtdisk.h>
#include <cstdio>
#include <cstring>

int main() {
    // 1. rasapi32.dll: Enumerate entries + Dial VPN + Query connected status + HangUp
    RASENTRYNAMEW entries[4]{};
    for (auto& e : entries) e.dwSize = sizeof(RASENTRYNAMEW);
    DWORD cbEnt = sizeof(entries), cEnt = 0;
    DWORD r1 = RasEnumEntriesW(nullptr, nullptr, entries, &cbEnt, &cEnt);
    RASDIALPARAMSW dp{};
    dp.dwSize = sizeof(RASDIALPARAMSW);
    wcscpy(dp.szEntryName, L"MicaNT-VPN");
    HRASCONN hConn = nullptr;
    DWORD r2 = RasDialW(nullptr, nullptr, &dp, 0, nullptr, &hConn);
    RASCONNSTATUSW st{};
    st.dwSize = sizeof(RASCONNSTATUSW);
    DWORD r3 = RasGetConnectStatusW(hConn, &st);
    DWORD r4 = RasHangUpW(hConn);
    bool rasOk = (r1 == 0 && cEnt >= 2 && r2 == 0 && hConn != nullptr &&
                  r3 == 0 && st.rasconnstate == RASCS_Connected && r4 == 0);

    // 2. normaliz.dll: NFD/NFC normalization + RFC 3492 Punycode IDNA roundtrip
    const wchar_t kDecomp[] = { L'c', L'a', L'f', L'e', 0x0301, 0 }; // cafe + combining acute
    wchar_t nfc[32]{};
    int nfcLen = NormalizeString(NormalizationC, kDecomp, -1, nfc, 32);
    const wchar_t kIdn[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
    wchar_t asciiDom[64]{};
    wchar_t uniDom[64]{};
    int aLen = IdnToAscii(0, kIdn, -1, asciiDom, 64);
    int uLen = IdnToUnicode(0, asciiDom, -1, uniDom, 64);
    bool normOk = (nfcLen == 5 && nfc[3] == 0x00E9 &&
                   aLen > 10 && wcscmp(asciiDom, L"xn--mnchen-3ya.de") == 0 &&
                   uLen == 11 && wcscmp(uniDom, kIdn) == 0);

    // 3. mscms.dll: Open ICC profile + Verify 'acsp' header + Transform + Translate RGB->Gray
    wchar_t profName[] = L"sRGB Color Space Profile.icm";
    PROFILE prof{};
    prof.dwType = PROFILE_FILENAME;
    prof.pProfileData = profName;
    prof.cbDataSize = static_cast<DWORD>((wcslen(profName) + 1) * sizeof(wchar_t));
    HPROFILE hProf = OpenColorProfileW(&prof, PROFILE_READ, FILE_SHARE_READ, OPEN_EXISTING);
    PROFILEHEADER hdr{};
    BOOL hdrOk = GetColorProfileHeader(hProf, &hdr);
    LOGCOLORSPACEW lcs{};
    lcs.lcsSignature = LCS_SIGNATURE;
    lcs.lcsSize = sizeof(LOGCOLORSPACEW);
    lcs.lcsCSType = LCS_sRGB;
    HTRANSFORM hXform = CreateColorTransformW(&lcs, hProf, nullptr, 0);
    COLOR inC{}, outC{};
    inC.rgb.red = 65535; inC.rgb.green = 65535; inC.rgb.blue = 65535;
    BOOL trOk = TranslateColors(hXform, &inC, 1, COLOR_RGB, &outC, COLOR_GRAY);
    DeleteColorTransform(hXform);
    CloseColorProfile(hProf);
    bool cmsOk = (hProf != nullptr && hdrOk && hdr.phSignature == 0x61637370u &&
                  hXform != nullptr && trOk && outC.gray.gray >= 65000u);

    // 4. virtdisk.dll: Create VHDX + Attach + Query Physical Path + Compact + Detach + CloseHandle
    VIRTUAL_STORAGE_TYPE vst{};
    vst.DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHDX;
    CREATE_VIRTUAL_DISK_PARAMETERS cp{};
    cp.Version = CREATE_VIRTUAL_DISK_VERSION_1;
    cp.Version1.MaximumSize = 128ULL * 1024ULL * 1024ULL;
    cp.Version1.BlockSizeInBytes = 32u * 1024u * 1024u;
    cp.Version1.SectorSizeInBytes = 4096u;
    HANDLE hVhd = nullptr;
    DWORD v1 = CreateVirtualDisk(&vst, L"C:\\Temp\\retail_m90.vhdx", VIRTUAL_DISK_ACCESS_ALL,
                                 nullptr, CREATE_VIRTUAL_DISK_FLAG_NONE, 0, &cp, nullptr, &hVhd);
    DWORD v2 = AttachVirtualDisk(hVhd, nullptr, ATTACH_VIRTUAL_DISK_FLAG_NONE, 0, nullptr, nullptr);
    wchar_t physPath[128]{};
    ULONG physSz = sizeof(physPath);
    DWORD v3 = GetVirtualDiskPhysicalPath(hVhd, &physSz, physPath);
    DWORD v4 = CompactVirtualDisk(hVhd, COMPACT_VIRTUAL_DISK_FLAG_NONE, nullptr, nullptr);
    DWORD v5 = DetachVirtualDisk(hVhd, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
    BOOL  v6 = CloseHandle(hVhd);
    bool vhdOk = (v1 == 0 && hVhd != nullptr && v2 == 0 && v3 == 0 &&
                  wcsncmp(physPath, L"\\\\.\\PhysicalDrive", 17) == 0 &&
                  v4 == 0 && v5 == 0 && v6 != 0);

    std::printf("[unmod_m90_cxx23] ras=%d norm=%d cms=%d vhd=%d idn=%ls phys=%ls\n",
                rasOk ? 1 : 0, normOk ? 1 : 0, cmsOk ? 1 : 0, vhdOk ? 1 : 0, asciiDom, physPath);
    std::fflush(stdout);
    return (rasOk && normOk && cmsOk && vhdOk) ? 0x90 : 1;
}
