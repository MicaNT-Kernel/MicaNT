// ============================================================================
// MicaNT Milestone 122 DOUBLE-CENTURY LANDMARK (#200+ -> 202 Known DLLs!!):
//   Unmodified Retail C++23 4-DLL Verification Utility
//   Imports genuinely from: D3DCompiler_37.dll, d3dx9_42.dll (#200!),
//   computecore.dll (201st), computenetwork.dll (202nd)
// ============================================================================

#include <windows.h>
#include <d3dcompiler.h>
#include <d3dx9.h>
#include <computecore.h>
#include <computenetwork.h>
#include <cstdio>

extern "C" HRESULT WINAPI D3DCompileFromMemory(
    LPCVOID, SIZE_T, LPCSTR, const D3D_SHADER_MACRO*, ID3DInclude*,
    LPCSTR, LPCSTR, UINT, UINT, ID3DBlob**, ID3DBlob**
);
extern "C" HRESULT WINAPI D3DDisassembleCode(
    LPCVOID, SIZE_T, UINT, LPCSTR, ID3DBlob**
);

int main() {
    ID3DBlob* code = nullptr;
    ID3DBlob* err = nullptr;
    const char src[] = "float4 main():SV_Target{return 1;}";
    HRESULT hr1 = D3DCompileFromMemory(src, sizeof(src) - 1, "m122.hlsl", nullptr, nullptr, "main", "ps_4_0", 0, 0, &code, &err);
    HRESULT hr2 = E_FAIL;
    if (SUCCEEDED(hr1) && code) {
        ID3DBlob* dis = nullptr;
        hr2 = D3DDisassembleCode(code->GetBufferPointer(), code->GetBufferSize(), 0, nullptr, &dis);
        if (dis) dis->Release();
        code->Release();
    }
    if (err) err->Release();

    BOOL ver9 = D3DXCheckVersion(D3D_SDK_VERSION, D3DX_SDK_VERSION);
    ID3DXBuffer* buf = nullptr;
    HRESULT hr3 = D3DXCreateBuffer(64, &buf);
    DWORD bsz = buf ? buf->GetBufferSize() : 0;
    if (buf) buf->Release();

    HCS_OPERATION hOp = HcsCreateOperation(nullptr, nullptr);
    HCS_SYSTEM hSys = nullptr;
    HRESULT hr4 = HcsCreateComputeSystem(L"MicaVm122", L"{}", hOp, nullptr, &hSys);
    if (hSys) HcsCloseComputeSystem(hSys);
    if (hOp) HcsCloseOperation(hOp);

    GUID netId = { 0x12200001, 0x1220, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x22 } };
    HCN_NETWORK hNet = nullptr;
    PWSTR errRec = nullptr;
    HRESULT hr5 = HcnCreateNetwork(netId, L"{}", &hNet, &errRec);
    HRESULT hr6 = hNet ? HcnCloseNetwork(hNet) : E_FAIL;

    std::printf("M122 %ld/%ld/%d/%ld/%lu/%ld/%ld/%ld\n",
        (long)hr1, (long)hr2, (int)ver9, (long)hr3, (unsigned long)bsz, (long)hr4, (long)hr5, (long)hr6);
    if (hr1 != 0 || hr2 != 0 || !ver9 || hr3 != 0 || bsz != 64 || hr4 != 0 || hr5 != 0 || hr6 != 0) return 1;
    return 0x122;
}
