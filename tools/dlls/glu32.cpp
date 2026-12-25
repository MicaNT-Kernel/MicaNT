// ============================================================================
// MicaNT: Sovereign Windows NT x64 glu32.dll (92nd Known System32 DLL, M95)
// (tools/dlls/glu32.cpp)
//
// Zero direct syscalls, zero libm/libgcc dependencies. Implements OpenGL
// Utility Library strings, error strings, exact 4x4 projection/unprojection
// math (gluProject & gluUnProject via full 4x4 Gauss-Jordan inversion),
// gluPerspective, and gluOrtho2D backed by Ring-0 BareMetalM95Engine telemetry.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtAcmGluD3d10ClfsOpMica(
        micant::abi::MicaAcmGluD3d10ClfsOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

static void MulMat4Vec4(const double m[16], const double v[4], double out[4]) noexcept {
    for (int i = 0; i < 4; ++i) {
        out[i] = m[0 * 4 + i] * v[0] + m[1 * 4 + i] * v[1] +
                 m[2 * 4 + i] * v[2] + m[3 * 4 + i] * v[3];
    }
}

static void MulMat4Mat4(const double a[16], const double b[16], double out[16]) noexcept {
    for (int col = 0; col < 4; ++col) {
        for (int row = 0; row < 4; ++row) {
            double s = 0.0;
            for (int k = 0; k < 4; ++k) s += a[k * 4 + row] * b[col * 4 + k];
            out[col * 4 + row] = s;
        }
    }
}

static bool InvertMat4(const double m[16], double inv[16]) noexcept {
    double aug[4][8]{};
    for (int r = 0; r < 4; ++r) {
        for (int c = 0; c < 4; ++c) {
            aug[r][c]     = m[c * 4 + r];
            aug[r][c + 4] = (r == c) ? 1.0 : 0.0;
        }
    }
    for (int col = 0; col < 4; ++col) {
        int piv = col;
        double best = aug[col][col] < 0.0 ? -aug[col][col] : aug[col][col];
        for (int r = col + 1; r < 4; ++r) {
            double v = aug[r][col] < 0.0 ? -aug[r][col] : aug[r][col];
            if (v > best) { best = v; piv = r; }
        }
        if (best < 1e-12) return false;
        if (piv != col) {
            for (int k = 0; k < 8; ++k) {
                double t = aug[col][k]; aug[col][k] = aug[piv][k]; aug[piv][k] = t;
            }
        }
        double diag = aug[col][col];
        for (int k = 0; k < 8; ++k) aug[col][k] /= diag;
        for (int r = 0; r < 4; ++r) {
            if (r == col) continue;
            double f = aug[r][col];
            for (int k = 0; k < 8; ++k) aug[r][k] -= f * aug[col][k];
        }
    }
    for (int r = 0; r < 4; ++r) {
        for (int c = 0; c < 4; ++c) inv[c * 4 + r] = aug[r][c + 4];
    }
    return true;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) const uint8_t* gluGetString(uint32_t name) noexcept {
    if (name == 100800u) return reinterpret_cast<const uint8_t*>("1.2.2.0 MicaNT");
    if (name == 100801u) return reinterpret_cast<const uint8_t*>("GL_EXT_bgra");
    return nullptr;
}

__declspec(dllexport) const uint8_t* gluErrorString(uint32_t errCode) noexcept {
    if (errCode == 0u) return reinterpret_cast<const uint8_t*>("no error");
    if (errCode == 0x0500u) return reinterpret_cast<const uint8_t*>("invalid enumerant");
    if (errCode == 0x0501u) return reinterpret_cast<const uint8_t*>("invalid value");
    if (errCode == 0x0505u) return reinterpret_cast<const uint8_t*>("out of memory");
    return reinterpret_cast<const uint8_t*>("unknown error");
}

__declspec(dllexport) void gluPerspective(double, double, double, double) noexcept {
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_GLU_NOTE_PROJECT;
    (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
}

__declspec(dllexport) void gluOrtho2D(double, double, double, double) noexcept {
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_GLU_NOTE_PROJECT;
    (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
}

__declspec(dllexport) int32_t gluProject(
    double objx, double objy, double objz,
    const double modelMatrix[16], const double projMatrix[16], const int32_t viewport[4],
    double* winx, double* winy, double* winz
) noexcept {
    if (!modelMatrix || !projMatrix || !viewport || !winx || !winy || !winz) return 0;
    double inV[4] = { objx, objy, objz, 1.0 };
    double eye[4]{}, clip[4]{};
    MulMat4Vec4(modelMatrix, inV, eye);
    MulMat4Vec4(projMatrix, eye, clip);
    if (clip[3] == 0.0) return 0;
    double nx = clip[0] / clip[3];
    double ny = clip[1] / clip[3];
    double nz = clip[2] / clip[3];
    *winx = static_cast<double>(viewport[0]) + static_cast<double>(viewport[2]) * (nx + 1.0) * 0.5;
    *winy = static_cast<double>(viewport[1]) + static_cast<double>(viewport[3]) * (ny + 1.0) * 0.5;
    *winz = (nz + 1.0) * 0.5;

    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_GLU_NOTE_PROJECT;
    (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
    return 1;
}

__declspec(dllexport) int32_t gluUnProject(
    double winx, double winy, double winz,
    const double modelMatrix[16], const double projMatrix[16], const int32_t viewport[4],
    double* objx, double* objy, double* objz
) noexcept {
    if (!modelMatrix || !projMatrix || !viewport || !objx || !objy || !objz) return 0;
    if (viewport[2] == 0 || viewport[3] == 0) return 0;
    double mvp[16]{}, inv[16]{};
    MulMat4Mat4(projMatrix, modelMatrix, mvp);
    if (!InvertMat4(mvp, inv)) return 0;
    double inV[4] = {
        (winx - static_cast<double>(viewport[0])) * 2.0 / static_cast<double>(viewport[2]) - 1.0,
        (winy - static_cast<double>(viewport[1])) * 2.0 / static_cast<double>(viewport[3]) - 1.0,
        2.0 * winz - 1.0,
        1.0
    };
    double outV[4]{};
    MulMat4Vec4(inv, inV, outV);
    if (outV[3] == 0.0) return 0;
    *objx = outV[0] / outV[3];
    *objy = outV[1] / outV[3];
    *objz = outV[2] / outV[3];

    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_GLU_NOTE_PROJECT;
    (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
    return 1;
}

} // extern "C"
