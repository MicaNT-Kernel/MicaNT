// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <msacm.h> (msacm32.dll 91st), <GL/glu.h> (glu32.dll 92nd),
//   <d3d10.h> (d3d10.dll 93rd), <clfsw32.h> (clfsw32.dll 94th)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <cstdio>
#include <cstring>
#include <cmath>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <GL/gl.h>
#include <GL/glu.h>
#include <d3d10.h>
#include <clfsw32.h>

int main() {
    // 1. msacm32.dll (91st): acmGetVersion + acmMetrics + acmStreamOpen/Size/Prepare/Convert/Unprepare/Close
    bool acmOk = false;
    DWORD acmVer = acmGetVersion();
    DWORD drvCnt = 0;
    acmMetrics(nullptr, ACM_METRIC_COUNT_DRIVERS, &drvCnt);
    WAVEFORMATEX wf{};
    wf.wFormatTag = WAVE_FORMAT_PCM; wf.nChannels = 2; wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16; wf.nBlockAlign = 4; wf.nAvgBytesPerSec = 192000;
    HACMSTREAM hStream = nullptr;
    if (acmStreamOpen(&hStream, nullptr, &wf, &wf, nullptr, 0, 0, 0) == 0 && hStream) {
        DWORD outSz = 0;
        acmStreamSize(hStream, 32, &outSz, ACM_STREAMSIZEF_SOURCE);
        BYTE src[32]{}, dst[32]{};
        for (size_t i = 0; i < 32; ++i) src[i] = static_cast<BYTE>(i + 1);
        ACMSTREAMHEADER hdr{};
        hdr.cbStruct    = sizeof(hdr);
        hdr.pbSrc       = src;
        hdr.cbSrcLength = 32;
        hdr.pbDst       = dst;
        hdr.cbDstLength = 32;
        if (acmStreamPrepareHeader(hStream, &hdr, 0) == 0 &&
            acmStreamConvert(hStream, &hdr, 0) == 0 &&
            acmStreamUnprepareHeader(hStream, &hdr, 0) == 0) {
            acmOk = (acmVer >= 0x05000000u && drvCnt >= 2u && outSz == 32u &&
                     hdr.cbSrcLengthUsed == 32u && hdr.cbDstLengthUsed == 32u &&
                     dst[0] == static_cast<BYTE>(src[0] ^ 0x5Au));
        }
        acmStreamClose(hStream, 0);
    }

    // 2. glu32.dll (92nd): gluGetString + gluErrorString + gluProject + gluUnProject round-trip!
    bool gluOk = false;
    const char* gVer = reinterpret_cast<const char*>(gluGetString(GLU_VERSION));
    const char* gErr = reinterpret_cast<const char*>(gluErrorString(0));
    const double ident[16] = {
        1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1
    };
    const int vp[4] = { 0, 0, 1920, 1080 };
    double wx = 0, wy = 0, wz = 0, ox = 0, oy = 0, oz = 0;
    if (gluProject(0.5, -0.25, 0.0, ident, ident, vp, &wx, &wy, &wz) &&
        gluUnProject(wx, wy, wz, ident, ident, vp, &ox, &oy, &oz)) {
        bool nearWin = (std::fabs(wx - 1440.0) < 1e-4 && std::fabs(wy - 405.0) < 1e-4 && std::fabs(wz - 0.5) < 1e-4);
        bool nearObj = (std::fabs(ox - 0.5) < 1e-4 && std::fabs(oy + 0.25) < 1e-4 && std::fabs(oz) < 1e-4);
        gluOk = (gVer && std::strstr(gVer, "MicaNT") != nullptr &&
                 gErr && std::strcmp(gErr, "no error") == 0 && nearWin && nearObj);
    }

    // 3. d3d10.dll (93rd): D3D10CreateDevice (98-slot) + CreateBuffer (13-slot) + Map/Unmap + Draw + D3D10CreateBlob
    bool d3d10Ok = false;
    ID3D10Device* dev = nullptr;
    if (SUCCEEDED(D3D10CreateDevice(nullptr, D3D10_DRIVER_TYPE_HARDWARE, nullptr, 0, D3D10_SDK_VERSION, &dev)) && dev) {
        UINT initData[4] = { 0x95000001u, 0x95000002u, 0x95000003u, 0x95000004u };
        D3D10_BUFFER_DESC bd{};
        bd.ByteWidth      = sizeof(initData);
        bd.Usage          = D3D10_USAGE_DYNAMIC;
        bd.BindFlags      = D3D10_BIND_VERTEX_BUFFER;
        bd.CPUAccessFlags = D3D10_CPU_ACCESS_WRITE;
        D3D10_SUBRESOURCE_DATA sd{};
        sd.pSysMem = initData;
        ID3D10Buffer* buf = nullptr;
        ID3D10Blob* blob = nullptr;
        if (SUCCEEDED(dev->CreateBuffer(&bd, &sd, &buf)) && buf &&
            SUCCEEDED(D3D10CreateBlob(64, &blob)) && blob) {
            void* mapped = nullptr;
            D3D10_BUFFER_DESC gotDesc{};
            buf->GetDesc(&gotDesc);
            bool mapOk = (SUCCEEDED(buf->Map(D3D10_MAP_READ, 0, &mapped)) && mapped &&
                          static_cast<const UINT*>(mapped)[2] == 0x95000003u);
            buf->Unmap();
            dev->IASetPrimitiveTopology(D3D10_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            dev->Draw(3, 0);
            dev->Flush();
            d3d10Ok = (mapOk && gotDesc.ByteWidth == 16u &&
                       dev->GetDeviceRemovedReason() == S_OK && blob->GetBufferSize() == 64u);
        }
        if (blob) blob->Release();
        if (buf)  buf->Release();
        dev->Release();
    }

    // 4. clfsw32.dll (94th): CreateLogFile + AddLogContainer + CreateLogMarshallingArea + ReserveAndAppendLog + LsnGreater
    bool clfsOk = false;
    HANDLE hLog = CreateLogFile(L"log:C:\\MicaNT_M95.blf", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, 0);
    if (hLog && hLog != INVALID_HANDLE_VALUE) {
        ULONGLONG cSize = 524288ULL;
        wchar_t contPath[] = L"C:\\MicaNT_M95_C0.dat";
        PVOID pMarshal = nullptr;
        if (AddLogContainer(hLog, &cSize, contPath, nullptr) &&
            CreateLogMarshallingArea(hLog, nullptr, nullptr, nullptr, 4096, 4, 4, &pMarshal) && pMarshal) {
            char rec1[] = "MicaNT-CLFS-TX-1";
            char rec2[] = "MicaNT-CLFS-TX-2";
            CLFS_WRITE_ENTRY e1{ rec1, static_cast<ULONG>(sizeof(rec1)) };
            CLFS_WRITE_ENTRY e2{ rec2, static_cast<ULONG>(sizeof(rec2)) };
            CLFS_LSN lsn1{}, lsn2{};
            if (ReserveAndAppendLog(pMarshal, &e1, 1, nullptr, nullptr, 0, nullptr, 0, &lsn1, nullptr) &&
                ReserveAndAppendLog(pMarshal, &e2, 1, nullptr, nullptr, 0, nullptr, 0, &lsn2, nullptr)) {
                clfsOk = (LsnGreater(&lsn2, &lsn1) != 0 && LsnEqual(&lsn1, &lsn1) != 0 && LsnEqual(&lsn1, &lsn2) == 0);
            }
            DeleteLogMarshallingArea(pMarshal);
        }
        CloseHandle(hLog);
    }

    std::printf("[unmod_m95_cxx23] acm=%d glu=%d d3d10=%d clfs=%d\n",
                acmOk ? 1 : 0, gluOk ? 1 : 0, d3d10Ok ? 1 : 0, clfsOk ? 1 : 0);
    std::fflush(stdout);
    return (acmOk && gluOk && d3d10Ok && clfsOk) ? 0x95 : 1;
}
