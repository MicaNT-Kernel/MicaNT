// Unmodified Retail Windows C++23 Direct3D 12 + DirectWrite Typography Application
// Compiled with stock llvm-mingw clang++ (-std=c++23 -O2 -ld3d12 -ldwrite -luuid).
// ZERO MicaNT headers. Genuine Win64 COM calls against System32\d3d12.dll & dwrite.dll.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d12.h>
#include <dwrite.h>
#include <cmath>
#include <cstdio>
#include <cstdint>

int main() {
    // 1. Direct3D 12 Explicit Pipeline: Device, RootSig, Queue, Alloc, RTV Heap, RT + Upload Buffer,
    //    CommandList (Barrier + OMSetRenderTargets + Clear + Draw + Close), ExecuteCommandLists,
    //    Explicit Fence + Win32 Event Signal/Wait!
    ID3D12Device* pDev = nullptr;
    HRESULT hr = D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_12_1, __uuidof(ID3D12Device), reinterpret_cast<void**>(&pDev));
    if (FAILED(hr) || !pDev) {
        std::printf("ERR_D3D12_DEV hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 1;
    }

    LUID luid = pDev->GetAdapterLuid();
    if (luid.LowPart == 0 && luid.HighPart == 0) {
        std::printf("ERR_D3D12_LUID\n");
        return 2;
    }

    D3D12_ROOT_SIGNATURE_DESC rsDesc{};
    rsDesc.Flags = D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT;
    ID3DBlob* pSigBlob = nullptr;
    ID3DBlob* pErrBlob = nullptr;
    hr = D3D12SerializeRootSignature(&rsDesc, D3D_ROOT_SIGNATURE_VERSION_1, &pSigBlob, &pErrBlob);
    if (FAILED(hr) || !pSigBlob || pSigBlob->GetBufferSize() < 4) {
        std::printf("ERR_D3D12_SERIALIZE_RS hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 3;
    }

    ID3D12RootSignature* pRootSig = nullptr;
    hr = pDev->CreateRootSignature(0, pSigBlob->GetBufferPointer(), pSigBlob->GetBufferSize(),
                                   __uuidof(ID3D12RootSignature), reinterpret_cast<void**>(&pRootSig));
    if (FAILED(hr) || !pRootSig) {
        std::printf("ERR_D3D12_CREATE_RS hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 4;
    }

    D3D12_COMMAND_QUEUE_DESC qDesc{};
    qDesc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    ID3D12CommandQueue* pQueue = nullptr;
    hr = pDev->CreateCommandQueue(&qDesc, __uuidof(ID3D12CommandQueue), reinterpret_cast<void**>(&pQueue));
    if (FAILED(hr) || !pQueue) {
        std::printf("ERR_D3D12_QUEUE hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 5;
    }
    D3D12_COMMAND_QUEUE_DESC qGot = pQueue->GetDesc();
    if (qGot.Type != D3D12_COMMAND_LIST_TYPE_DIRECT) {
        std::printf("ERR_D3D12_QDESC type=%u\n", static_cast<unsigned>(qGot.Type));
        return 6;
    }

    ID3D12CommandAllocator* pAlloc = nullptr;
    hr = pDev->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator), reinterpret_cast<void**>(&pAlloc));
    if (FAILED(hr) || !pAlloc) {
        std::printf("ERR_D3D12_ALLOC hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 7;
    }

    D3D12_DESCRIPTOR_HEAP_DESC dhDesc{};
    dhDesc.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    dhDesc.NumDescriptors = 4;
    ID3D12DescriptorHeap* pRtvHeap = nullptr;
    hr = pDev->CreateDescriptorHeap(&dhDesc, __uuidof(ID3D12DescriptorHeap), reinterpret_cast<void**>(&pRtvHeap));
    if (FAILED(hr) || !pRtvHeap) {
        std::printf("ERR_D3D12_HEAP hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 8;
    }
    D3D12_CPU_DESCRIPTOR_HANDLE rtvCpu = pRtvHeap->GetCPUDescriptorHandleForHeapStart();
    D3D12_GPU_DESCRIPTOR_HANDLE rtvGpu = pRtvHeap->GetGPUDescriptorHandleForHeapStart();
    if (rtvCpu.ptr == 0 || rtvGpu.ptr == 0) {
        std::printf("ERR_D3D12_DH_HANDLES\n");
        return 9;
    }

    // Committed Texture2D Render Target (64x64 BGRA8)
    D3D12_HEAP_PROPERTIES defHeap{};
    defHeap.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC rtDesc{};
    rtDesc.Dimension        = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    rtDesc.Width            = 64;
    rtDesc.Height           = 64;
    rtDesc.DepthOrArraySize = 1;
    rtDesc.MipLevels        = 1;
    rtDesc.Format           = DXGI_FORMAT_B8G8R8A8_UNORM;
    rtDesc.SampleDesc.Count = 1;
    rtDesc.Flags            = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;

    ID3D12Resource* pRtTex = nullptr;
    hr = pDev->CreateCommittedResource(&defHeap, D3D12_HEAP_FLAG_NONE, &rtDesc,
                                       D3D12_RESOURCE_STATE_RENDER_TARGET, nullptr,
                                       __uuidof(ID3D12Resource), reinterpret_cast<void**>(&pRtTex));
    if (FAILED(hr) || !pRtTex || pRtTex->GetGPUVirtualAddress() == 0) {
        std::printf("ERR_D3D12_RT hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 10;
    }
    pDev->CreateRenderTargetView(pRtTex, nullptr, rtvCpu);

    // Committed Upload Buffer + Map/Unmap + GPU VA check
    D3D12_HEAP_PROPERTIES upHeap{};
    upHeap.Type = D3D12_HEAP_TYPE_UPLOAD;
    D3D12_RESOURCE_DESC bufDesc{};
    bufDesc.Dimension        = D3D12_RESOURCE_DIMENSION_BUFFER;
    bufDesc.Width            = 256;
    bufDesc.Height           = 1;
    bufDesc.DepthOrArraySize = 1;
    bufDesc.MipLevels        = 1;
    bufDesc.Format           = DXGI_FORMAT_UNKNOWN;
    bufDesc.SampleDesc.Count = 1;
    bufDesc.Layout           = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

    ID3D12Resource* pUpBuf = nullptr;
    hr = pDev->CreateCommittedResource(&upHeap, D3D12_HEAP_FLAG_NONE, &bufDesc,
                                       D3D12_RESOURCE_STATE_GENERIC_READ, nullptr,
                                       __uuidof(ID3D12Resource), reinterpret_cast<void**>(&pUpBuf));
    if (FAILED(hr) || !pUpBuf || pUpBuf->GetGPUVirtualAddress() == 0) {
        std::printf("ERR_D3D12_UPBUF hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 11;
    }
    void* pMapped = nullptr;
    D3D12_RANGE zeroRange{ 0, 0 };
    hr = pUpBuf->Map(0, &zeroRange, &pMapped);
    if (FAILED(hr) || !pMapped) {
        std::printf("ERR_D3D12_MAP hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 12;
    }
    static_cast<uint32_t*>(pMapped)[0] = 0xD3D12081u;
    pUpBuf->Unmap(0, nullptr);

    ID3D12GraphicsCommandList* pCmdList = nullptr;
    hr = pDev->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, pAlloc, nullptr,
                                 __uuidof(ID3D12GraphicsCommandList), reinterpret_cast<void**>(&pCmdList));
    if (FAILED(hr) || !pCmdList) {
        std::printf("ERR_D3D12_CL hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 13;
    }

    D3D12_RESOURCE_BARRIER bar{};
    bar.Type                   = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    bar.Transition.pResource   = pRtTex;
    bar.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
    bar.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    bar.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;

    const float clearRgba[4] = { 0.1f, 0.3f, 0.7f, 1.0f };
    pCmdList->ResourceBarrier(1, &bar);
    pCmdList->OMSetRenderTargets(1, &rtvCpu, FALSE, nullptr);
    pCmdList->ClearRenderTargetView(rtvCpu, clearRgba, 0, nullptr);
    pCmdList->DrawInstanced(3, 1, 0, 0);
    hr = pCmdList->Close();
    if (FAILED(hr)) {
        std::printf("ERR_D3D12_CL_CLOSE hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 14;
    }

    ID3D12CommandList* execLists[1] = { pCmdList };
    pQueue->ExecuteCommandLists(1, execLists);

    ID3D12Fence* pFence = nullptr;
    hr = pDev->CreateFence(0, D3D12_FENCE_FLAG_NONE, __uuidof(ID3D12Fence), reinterpret_cast<void**>(&pFence));
    if (FAILED(hr) || !pFence) {
        std::printf("ERR_D3D12_FENCE hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 15;
    }
    HANDLE hFenceEv = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!hFenceEv) {
        std::printf("ERR_D3D12_EVENT\n");
        return 16;
    }
    hr = pFence->SetEventOnCompletion(42ULL, hFenceEv);
    if (FAILED(hr)) {
        std::printf("ERR_D3D12_SETEVENT hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 17;
    }
    hr = pQueue->Signal(pFence, 42ULL);
    DWORD waitRes = WaitForSingleObject(hFenceEv, 5000);
    UINT64 fenceVal = pFence->GetCompletedValue();
    CloseHandle(hFenceEv);
    if (FAILED(hr) || waitRes != WAIT_OBJECT_0 || fenceVal != 42ULL) {
        std::printf("ERR_D3D12_WAIT hr=0x%08lX w=%lu fv=%llu\n",
                    static_cast<unsigned long>(hr), static_cast<unsigned long>(waitRes), static_cast<unsigned long long>(fenceVal));
        return 18;
    }

    pFence->Release();
    pCmdList->Release();
    pUpBuf->Release();
    pRtTex->Release();
    pRtvHeap->Release();
    pAlloc->Release();
    pQueue->Release();
    pRootSig->Release();
    pSigBlob->Release();
    pDev->Release();

    // 2. DirectWrite Typography: System FontCollection, FindFamilyName("Consolas"), TextFormat,
    //    TextLayout Multi-Line Wrapping, GetMetrics & HitTestPoint!
    IDWriteFactory* pDwFac = nullptr;
    hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown**>(&pDwFac));
    if (FAILED(hr) || !pDwFac) {
        std::printf("ERR_DWRITE_FAC hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 19;
    }

    IDWriteFontCollection* pFontColl = nullptr;
    hr = pDwFac->GetSystemFontCollection(&pFontColl, FALSE);
    UINT32 famCount = pFontColl ? pFontColl->GetFontFamilyCount() : 0;
    UINT32 consIdx = 0xFFFFFFFFu;
    BOOL consExists = FALSE;
    if (pFontColl) pFontColl->FindFamilyName(L"Consolas", &consIdx, &consExists);
    if (FAILED(hr) || famCount < 3 || !consExists) {
        std::printf("ERR_DWRITE_COLL hr=0x%08lX cnt=%u ex=%d\n", static_cast<unsigned long>(hr), famCount, consExists);
        return 20;
    }

    IDWriteTextFormat* pFmt = nullptr;
    hr = pDwFac->CreateTextFormat(L"Consolas", nullptr, DWRITE_FONT_WEIGHT_REGULAR,
                                  DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                  20.0f, L"en-us", &pFmt);
    if (FAILED(hr) || !pFmt) {
        std::printf("ERR_DWRITE_FMT hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 21;
    }

    const wchar_t* sample = L"MicaNT Sovereign DirectWrite\nDirect3D 12 Explicit Engine";
    UINT32 sampleLen = 0;
    while (sample[sampleLen]) ++sampleLen;
    IDWriteTextLayout* pLay = nullptr;
    hr = pDwFac->CreateTextLayout(sample, sampleLen, pFmt, 200.0f, 120.0f, &pLay);
    if (FAILED(hr) || !pLay) {
        std::printf("ERR_DWRITE_LAY hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return 22;
    }

    DWRITE_TEXT_METRICS tm{};
    hr = pLay->GetMetrics(&tm);
    BOOL isTrail = FALSE, isInside = FALSE;
    DWRITE_HIT_TEST_METRICS hm{};
    HRESULT hrHit = pLay->HitTestPoint(25.0f, 5.0f, &isTrail, &isInside, &hm);
    if (FAILED(hr) || FAILED(hrHit) || tm.lineCount < 2 || tm.width <= 0.0f || !isInside || hm.textPosition != 2) {
        std::printf("ERR_DWRITE_METRIC hr=0x%08lX lines=%u w=%.1f in=%d pos=%u\n",
                    static_cast<unsigned long>(hr), tm.lineCount, tm.width, isInside, hm.textPosition);
        return 23;
    }

    pLay->Release();
    pFmt->Release();
    pFontColl->Release();
    pDwFac->Release();

    std::printf("UNMOD_D3D12_DWRITE_OK fence=%llu luid=0x%08lX fam=%u lines=%u hitPos=%u\n",
                static_cast<unsigned long long>(fenceVal),
                static_cast<unsigned long>(luid.LowPart),
                famCount, tm.lineCount, hm.textPosition);
    return 0x81;
}
