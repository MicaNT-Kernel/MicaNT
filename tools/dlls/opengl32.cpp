// ============================================================================
// MicaNT: Sovereign Windows NT x64 opengl32.dll (75th Known System32 DLL, M91)
// (tools/dlls/opengl32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM91Engine (0xAA tag)
// through ntdll.dll!NtGlD3d9DiImgOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtGlD3d9DiImgOpMica(
        micant::abi::MicaGlD3d9DiImgOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void SetLastError(uint32_t dwErrCode) noexcept;
}

namespace {

static uint64_t g_curCtx = 0ULL;
static void*    g_curDc  = nullptr;
static int32_t  g_vp[4]  = { 0, 0, 1920, 1080 };
static uint32_t g_curVerts = 0u;
static uint32_t g_lastGlErr = 0u;
static bool     g_inBegin = false;

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) void* wglCreateContext(void* hdc) noexcept {
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_WGL_CREATE_CTX;
    req.handle2 = reinterpret_cast<uint64_t>(hdc);
    if (NtGlD3d9DiImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 31u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t wglDeleteContext(void* hglrc) noexcept {
    if (!hglrc) { SetLastError(6u); return 0; }
    uint64_t h = reinterpret_cast<uint64_t>(hglrc);
    if (g_curCtx == h) { g_curCtx = 0ULL; g_curDc = nullptr; }
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_WGL_DELETE_CTX;
    req.handle = h;
    if (NtGlD3d9DiImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t wglMakeCurrent(void* hdc, void* hglrc) noexcept {
    g_curDc  = hglrc ? hdc : nullptr;
    g_curCtx = reinterpret_cast<uint64_t>(hglrc);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* wglGetCurrentContext() noexcept {
    return reinterpret_cast<void*>(g_curCtx);
}

__declspec(dllexport) void* wglGetCurrentDC() noexcept {
    return g_curDc;
}

__declspec(dllexport) const uint8_t* glGetString(uint32_t name) noexcept {
    switch (name) {
        case 0x1F00u: return reinterpret_cast<const uint8_t*>("MicaNT Sovereign");
        case 0x1F01u: return reinterpret_cast<const uint8_t*>("PrismX OpenGL 4.6 Compatibility");
        case 0x1F02u: return reinterpret_cast<const uint8_t*>("4.6.0 MicaNT-91");
        case 0x1F03u: return reinterpret_cast<const uint8_t*>("GL_ARB_framebuffer_object GL_ARB_vertex_buffer_object");
        default:      g_lastGlErr = 0x0500u; return nullptr;
    }
}

__declspec(dllexport) void glGetIntegerv(uint32_t pname, int32_t* params) noexcept {
    if (!params) return;
    switch (pname) {
        case 0x0BA2u: // GL_VIEWPORT
            params[0] = g_vp[0]; params[1] = g_vp[1]; params[2] = g_vp[2]; params[3] = g_vp[3];
            break;
        case 0x0D33u: // GL_MAX_TEXTURE_SIZE
            params[0] = 16384;
            break;
        case 0x821Bu: // GL_MAJOR_VERSION
            params[0] = 4;
            break;
        case 0x821Cu: // GL_MINOR_VERSION
            params[0] = 6;
            break;
        default:
            params[0] = 0;
            break;
    }
}

__declspec(dllexport) uint32_t glGetError() noexcept {
    uint32_t e = g_lastGlErr;
    g_lastGlErr = 0u;
    return e;
}

__declspec(dllexport) void glViewport(int32_t x, int32_t y, int32_t w, int32_t h) noexcept {
    g_vp[0] = x; g_vp[1] = y; g_vp[2] = w; g_vp[3] = h;
}

__declspec(dllexport) void glClearColor(float /*r*/, float /*g*/, float /*b*/, float /*a*/) noexcept {
}

__declspec(dllexport) void glClear(uint32_t /*mask*/) noexcept {
    if (g_curCtx != 0ULL) {
        micant::abi::MicaGlD3d9DiImgOpReq req{};
        req.op = micant::abi::MICA_M91_OP_WGL_NOTE_DRAW;
        req.handle = g_curCtx;
        req.param1 = 0u;
        (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
    }
}

__declspec(dllexport) void glBegin(uint32_t /*mode*/) noexcept {
    g_inBegin = true;
    g_curVerts = 0u;
}

__declspec(dllexport) void glVertex3f(float /*x*/, float /*y*/, float /*z*/) noexcept {
    if (g_inBegin) ++g_curVerts;
}

__declspec(dllexport) void glEnd() noexcept {
    g_inBegin = false;
    if (g_curCtx != 0ULL) {
        micant::abi::MicaGlD3d9DiImgOpReq req{};
        req.op = micant::abi::MICA_M91_OP_WGL_NOTE_DRAW;
        req.handle = g_curCtx;
        req.param1 = g_curVerts;
        (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
    }
    g_curVerts = 0u;
}

__declspec(dllexport) void glFlush() noexcept {}
__declspec(dllexport) void glFinish() noexcept {}

__declspec(dllexport) void* wglGetProcAddress(const char* lpszProc) noexcept {
    if (!lpszProc) return nullptr;
    auto eq = [](const char* a, const char* b) noexcept {
        while (*a && *b) { if (*a++ != *b++) return false; }
        return *a == 0 && *b == 0;
    };
    if (eq(lpszProc, "glGetString")) return reinterpret_cast<void*>(&glGetString);
    if (eq(lpszProc, "glClear"))     return reinterpret_cast<void*>(&glClear);
    if (eq(lpszProc, "glViewport"))  return reinterpret_cast<void*>(&glViewport);
    return nullptr;
}

} // extern "C"
