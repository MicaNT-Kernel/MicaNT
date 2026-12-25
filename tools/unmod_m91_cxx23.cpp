// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <gl/gl.h> (opengl32.dll), <d3d9.h> (d3d9.dll),
//   <dinput.h> (dinput8.dll), <imagehlp.h> (imagehlp.dll)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <gl/gl.h>
#include <d3d9.h>
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <imagehlp.h>
#include <cstdio>
#include <cstring>

int main() {
    // 1. opengl32.dll: WGL context + GL strings + viewport + clear + triangle
    HGLRC hglrc = wglCreateContext(reinterpret_cast<HDC>(0x1234));
    BOOL mc = wglMakeCurrent(reinterpret_cast<HDC>(0x1234), hglrc);
    const char* vendor = reinterpret_cast<const char*>(glGetString(GL_VENDOR));
    glViewport(0, 0, 1280, 720);
    glClearColor(0.0f, 0.2f, 0.4f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glBegin(GL_TRIANGLES);
    glVertex3f(0.0f, 0.5f, 0.0f);
    glVertex3f(-0.5f, -0.5f, 0.0f);
    glVertex3f(0.5f, -0.5f, 0.0f);
    glEnd();
    glFlush();
    BOOL dc = wglDeleteContext(hglrc);
    bool glOk = (hglrc != nullptr && mc && vendor && std::strstr(vendor, "MicaNT") != nullptr && dc);

    // 2. d3d9.dll: Direct3DCreate9 + Adapter info + CreateDevice + Begin/Clear/Draw/End/Present
    IDirect3D9* d3d = Direct3DCreate9(D3D_SDK_VERSION);
    D3DADAPTER_IDENTIFIER9 aid{};
    D3DDISPLAYMODE dm{};
    IDirect3DDevice9* dev = nullptr;
    bool d3dOk = false;
    if (d3d) {
        UINT cnt = d3d->GetAdapterCount();
        HRESULT hr1 = d3d->GetAdapterIdentifier(0, 0, &aid);
        HRESULT hr2 = d3d->GetAdapterDisplayMode(0, &dm);
        D3DPRESENT_PARAMETERS pp{};
        pp.BackBufferWidth = 1280;
        pp.BackBufferHeight = 720;
        pp.BackBufferFormat = D3DFMT_X8R8G8B8;
        pp.Windowed = TRUE;
        HRESULT hr3 = d3d->CreateDevice(0, D3DDEVTYPE_HAL, nullptr, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &dev);
        if (SUCCEEDED(hr3) && dev) {
            dev->BeginScene();
            dev->Clear(0, nullptr, D3DCLEAR_TARGET, 0xFF102030u, 1.0f, 0);
            dev->DrawPrimitive(D3DPT_TRIANGLELIST, 0, 2);
            dev->EndScene();
            dev->Present(nullptr, nullptr, nullptr, nullptr);
            UINT vram = dev->GetAvailableTextureMem();
            dev->Release();
            d3dOk = (cnt == 1 && SUCCEEDED(hr1) && aid.VendorId == 0x1414u &&
                     SUCCEEDED(hr2) && dm.Width == 1920 && vram >= 1024u * 1024u * 1024u);
        }
        d3d->Release();
    }

    // 3. dinput8.dll: DirectInput8Create + CreateDevice(SysKeyboard) + Caps + Acquire + GetDeviceState
    IDirectInput8W* di = nullptr;
    HRESULT diHr = DirectInput8Create(GetModuleHandleW(nullptr), DIRECTINPUT_VERSION, IID_IDirectInput8W,
                                      reinterpret_cast<void**>(&di), nullptr);
    bool diOk = false;
    if (SUCCEEDED(diHr) && di) {
        IDirectInputDevice8W* kbd = nullptr;
        HRESULT hrC = di->CreateDevice(GUID_SysKeyboard, &kbd, nullptr);
        if (SUCCEEDED(hrC) && kbd) {
            DIDEVCAPS caps{};
            caps.dwSize = sizeof(caps);
            HRESULT hrCaps = kbd->GetCapabilities(&caps);
            kbd->Acquire();
            BYTE keys[256]{};
            HRESULT hrSt = kbd->GetDeviceState(sizeof(keys), keys);
            kbd->Unacquire();
            kbd->Release();
            diOk = (SUCCEEDED(hrCaps) && caps.dwButtons == 104 && SUCCEEDED(hrSt));
        }
        di->Release();
    }

    // 4. imagehlp.dll: Real NTFS PE32+ CheckSum via MapFileAndCheckSumW
    DWORD hdrSum = 0, chkSum = 0;
    DWORD imgRc = MapFileAndCheckSumW(L"C:\\Windows\\System32\\cmd.exe", &hdrSum, &chkSum);
    bool imgOk = (imgRc == CHECKSUM_SUCCESS && chkSum != 0u);

    std::printf("[unmod_m91_cxx23] gl=%d d3d9=%d di8=%d img=%d csum=0x%08lX\n",
                glOk ? 1 : 0, d3dOk ? 1 : 0, diOk ? 1 : 0, imgOk ? 1 : 0, static_cast<unsigned long>(chkSum));
    std::fflush(stdout);
    return (glOk && d3dOk && diOk && imgOk) ? 0x91 : 1;
}
