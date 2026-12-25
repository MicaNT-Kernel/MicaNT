// ============================================================================
// unmod_m86_cxx23.cpp
// Unmodified Retail C++23 Application Exercising 4 Sovereign Known DLLs:
//   - cabinet.dll    (55th): CreateCompressor / Compress / CreateDecompressor / Decompress
//   - mpr.dll        (56th): WNetAddConnection2W / WNetGetConnectionW / WNetOpenEnumW / WNetEnumResourceW / WNetCancelConnection2W
//   - xinput1_4.dll  (57th): XInputGetState / XInputSetState / XInputGetCapabilities / XInputGetBatteryInformation
//   - dsound.dll     (58th): DirectSoundCreate8 / IDirectSound8 / IDirectSoundBuffer8 Lock+Unlock+Play+Volume+Stop
//
// ZERO MicaNT headers! Stock <windows.h>, <compressapi.h>, <winnetwk.h>,
// <xinput.h>, <dsound.h>, standard C++23 STL. Compiled with stock g++ / clang++.
// Returns 0x86 on full verification!
// ============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <compressapi.h>
#include <winnetwk.h>
#include <xinput.h>
#include <dsound.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

int main() {
    // 1. cabinet.dll (55th): Compress + Decompress roundtrip (two-call size probe + shrinkage verify)
    COMPRESSOR_HANDLE hComp = nullptr;
    DECOMPRESSOR_HANDLE hDecomp = nullptr;
    if (!CreateCompressor(COMPRESS_ALGORITHM_MSZIP, nullptr, &hComp) || !hComp) return 11;
    if (!CreateDecompressor(COMPRESS_ALGORITHM_MSZIP, nullptr, &hDecomp) || !hDecomp) return 12;

    std::vector<uint8_t> src(256, 'A');
    for (size_t i = 0; i < 64; ++i) src[i] = 'M';
    for (size_t i = 64; i < 128; ++i) src[i] = 'I';
    for (size_t i = 128; i < 192; ++i) src[i] = 'C';
    for (size_t i = 192; i < 256; ++i) src[i] = 'A';
    src[10] = '8'; src[11] = '6';

    SIZE_T compNeed = 0;
    if (Compress(hComp, src.data(), src.size(), nullptr, 0, &compNeed) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || compNeed == 0 || compNeed >= src.size()) {
        return 13;
    }
    std::vector<uint8_t> compBuf(compNeed);
    SIZE_T compActual = 0;
    if (!Compress(hComp, src.data(), src.size(), compBuf.data(), compBuf.size(), &compActual) || compActual != compNeed) {
        return 14;
    }

    SIZE_T decNeed = 0;
    if (Decompress(hDecomp, compBuf.data(), compActual, nullptr, 0, &decNeed) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || decNeed != src.size()) {
        return 15;
    }
    std::vector<uint8_t> decBuf(decNeed);
    SIZE_T decActual = 0;
    if (!Decompress(hDecomp, compBuf.data(), compActual, decBuf.data(), decBuf.size(), &decActual) || decActual != src.size()) {
        return 16;
    }
    if (std::memcmp(src.data(), decBuf.data(), src.size()) != 0) return 17;
    if (!CloseDecompressor(hDecomp) || !CloseCompressor(hComp)) return 18;

    // 2. mpr.dll (56th): WNetAddConnection2W + WNetGetConnectionW + WNetOpenEnumW/EnumResourceW + Cancel
    NETRESOURCEW nr{};
    wchar_t locDrive[] = L"Z:";
    wchar_t remShare[] = L"\\\\micant-srv\\m86share";
    nr.dwType       = RESOURCETYPE_DISK;
    nr.lpLocalName  = locDrive;
    nr.lpRemoteName = remShare;
    if (WNetAddConnection2W(&nr, nullptr, nullptr, 0) != NO_ERROR) return 21;

    wchar_t gotRem[128]{};
    DWORD gotLen = 128;
    if (WNetGetConnectionW(L"Z:", gotRem, &gotLen) != NO_ERROR || std::wcscmp(gotRem, remShare) != 0) return 22;

    HANDLE hEnum = nullptr;
    if (WNetOpenEnumW(RESOURCE_CONNECTED, RESOURCETYPE_DISK, 0, nullptr, &hEnum) != NO_ERROR || !hEnum) return 23;
    uint8_t enumBuf[1024]{};
    DWORD cnt = 0xFFFFFFFFu;
    DWORD bufSz = sizeof(enumBuf);
    if (WNetEnumResourceW(hEnum, &cnt, enumBuf, &bufSz) != NO_ERROR || cnt < 1) return 24;
    auto* recs = reinterpret_cast<NETRESOURCEW*>(enumBuf);
    if (!recs[0].lpRemoteName || std::wcscmp(recs[0].lpRemoteName, remShare) != 0) return 25;
    if (WNetCloseEnum(hEnum) != NO_ERROR) return 26;
    if (WNetCancelConnection2W(L"Z:", 0, TRUE) != NO_ERROR) return 27;

    // 3. xinput1_4.dll (57th): GetState, SetState, GetCapabilities, GetBatteryInformation
    XINPUT_STATE st1{}, st2{};
    if (XInputGetState(0, &st1) != ERROR_SUCCESS) return 31;
    if ((st1.Gamepad.wButtons & XINPUT_GAMEPAD_A) == 0) return 32;
    if (XInputGetState(2, &st2) != ERROR_DEVICE_NOT_CONNECTED) return 33;

    XINPUT_VIBRATION vib{ 24000, 12000 };
    if (XInputSetState(0, &vib) != ERROR_SUCCESS) return 34;
    if (XInputGetState(0, &st2) != ERROR_SUCCESS || st2.dwPacketNumber <= st1.dwPacketNumber) return 35;

    XINPUT_CAPABILITIES caps{};
    if (XInputGetCapabilities(0, XINPUT_FLAG_GAMEPAD, &caps) != ERROR_SUCCESS) return 36;
    if (caps.Type != XINPUT_DEVTYPE_GAMEPAD || caps.Vibration.wLeftMotorSpeed != 24000) return 37;

    XINPUT_BATTERY_INFORMATION batt{};
    if (XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &batt) != ERROR_SUCCESS || batt.BatteryLevel != BATTERY_LEVEL_FULL) return 38;

    // 4. dsound.dll (58th): DirectSoundCreate8 + IDirectSound8 + IDirectSoundBuffer8 Lock/Unlock/Volume/Play/Stop
    IDirectSound8* pDS = nullptr;
    if (FAILED(DirectSoundCreate8(nullptr, &pDS, nullptr)) || !pDS) return 41;
    if (FAILED(pDS->SetCooperativeLevel(nullptr, DSSCL_PRIORITY))) return 42;

    WAVEFORMATEX wfx{};
    wfx.wFormatTag      = WAVE_FORMAT_PCM;
    wfx.nChannels       = 2;
    wfx.nSamplesPerSec  = 48000;
    wfx.wBitsPerSample  = 16;
    wfx.nBlockAlign     = 4;
    wfx.nAvgBytesPerSec = 192000;

    DSBUFFERDESC desc{};
    desc.dwSize        = sizeof(desc);
    desc.dwFlags       = DSBCAPS_CTRLVOLUME | DSBCAPS_GETCURRENTPOSITION2;
    desc.dwBufferBytes = 4096;
    desc.lpwfxFormat   = &wfx;

    IDirectSoundBuffer* pBuf = nullptr;
    if (FAILED(pDS->CreateSoundBuffer(&desc, &pBuf, nullptr)) || !pBuf) return 43;

    void* p1 = nullptr; void* p2 = nullptr;
    DWORD b1 = 0, b2 = 0;
    if (FAILED(pBuf->Lock(0, 1024, &p1, &b1, &p2, &b2, 0)) || !p1 || b1 != 1024) return 44;
    auto* samples = static_cast<int16_t*>(p1);
    for (DWORD i = 0; i < b1 / 2; ++i) samples[i] = static_cast<int16_t>((i & 1) ? 4096 : -4096);
    if (FAILED(pBuf->Unlock(p1, b1, p2, b2))) return 45;

    if (FAILED(pBuf->SetVolume(-600))) return 46;
    LONG gotVol = 0;
    if (FAILED(pBuf->GetVolume(&gotVol)) || gotVol != -600) return 47;

    if (FAILED(pBuf->Play(0, 0, DSBPLAY_LOOPING))) return 48;
    DWORD playPos = 0, writePos = 0, dsbStat = 0;
    if (FAILED(pBuf->GetCurrentPosition(&playPos, &writePos)) || FAILED(pBuf->GetStatus(&dsbStat))) return 49;
    if ((dsbStat & DSBSTATUS_PLAYING) == 0 || playPos == 0) return 50;
    if (FAILED(pBuf->Stop())) return 51;

    pBuf->Release();
    pDS->Release();

    std::printf("[unmod_m86_cxx23] OK: comp=%zu->%zuB mpr=%lu xinput_pkt=%lu dsound_vol=%ld play=%lu\n",
                src.size(), compActual, static_cast<unsigned long>(cnt),
                static_cast<unsigned long>(st2.dwPacketNumber),
                static_cast<long>(gotVol), static_cast<unsigned long>(playPos));
    return 0x86;
}
