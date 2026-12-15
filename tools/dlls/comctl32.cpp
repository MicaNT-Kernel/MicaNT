/**
 * @file comctl32.cpp
 * @brief Sovereign Common Controls Subsystem DLL (comctl32.dll) for MicaNT System32 (Milestone 60).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through kernel32.dll + user32.dll + gdi32.dll IAT!
 *
 * Implements authentic Win32 Common Controls APIs:
 *   - InitCommonControls / InitCommonControlsEx (tracks ICC_* bitmask registry)
 *   - CreateStatusWindowW / CreateStatusWindowA (real Win32k child HWND)
 *   - Heap-backed ImageList manager: ImageList_Create, ImageList_Destroy, ImageList_Add,
 *     ImageList_Remove, ImageList_GetImageCount, ImageList_GetIconSize
 *   - Multi-handler HWND Subclassing Chain (hooked via user32 GWLP_WNDPROC):
 *     SetWindowSubclass, GetWindowSubclass, RemoveWindowSubclass, DefSubclassProc
 */

#include <cstdint>
#include <cstddef>

extern "C" {

using WndProcFn      = int64_t (*)(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam);
using SubclassProcFn = int64_t (*)(void* hWnd, uint32_t uMsg, uint64_t wParam, int64_t lParam, uintptr_t uIdSubclass, uintptr_t dwRefData);

__declspec(dllimport) void*   GetProcessHeap() noexcept;
__declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*   HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void*   CreateWindowExW(
    uint32_t dwExStyle, const wchar_t* lpClassName, const wchar_t* lpWindowName,
    uint32_t dwStyle, int X, int Y, int nWidth, int nHeight,
    void* hWndParent, void* hMenu, void* hInstance, void* lpParam
) noexcept;
__declspec(dllimport) int64_t GetWindowLongPtrW(void* hWnd, int32_t nIndex) noexcept;
__declspec(dllimport) int64_t SetWindowLongPtrW(void* hWnd, int32_t nIndex, int64_t dwNewLong) noexcept;
__declspec(dllimport) int64_t CallWindowProcW(WndProcFn lpPrevWndFunc, void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

namespace {

static constexpr uint32_t COMCTL_HEAP_ZERO   = 0x00000008u;
static constexpr uint64_t IMAGELIST_MAGIC    = 0x4D494341494D474CULL; // "MICAIMGL"
static constexpr size_t   MAX_SUBCLASS_HWNDS = 16u;
static constexpr size_t   MAX_SUBCLASS_DEPTH = 8u;

struct InitCommonControlsExStruct {
    uint32_t dwSize;
    uint32_t dwICC;
};

struct MicaImageList {
    uint64_t magic;
    int32_t  cx;
    int32_t  cy;
    uint32_t flags;
    int32_t  count;
    int32_t  capacity;
    int32_t  grow;
    void**   bitmaps;
};

struct SubclassNode {
    bool           inUse;
    SubclassProcFn proc;
    uintptr_t      id;
    uintptr_t      refData;
};

struct SubclassChain {
    bool         inUse;
    void*        hwnd;
    WndProcFn    origProc;
    int32_t      activeIndex; // Currently executing index during dispatch (-1 = idle)
    uint32_t     count;
    SubclassNode nodes[MAX_SUBCLASS_DEPTH];
};

static uint32_t      s_iccMask = 0u;
static SubclassChain s_chains[MAX_SUBCLASS_HWNDS]{};

static SubclassChain* findChain(void* hWnd) noexcept {
    for (size_t i = 0u; i < MAX_SUBCLASS_HWNDS; ++i) {
        if (s_chains[i].inUse && s_chains[i].hwnd == hWnd) return &s_chains[i];
    }
    return nullptr;
}

static int64_t comctlSubclassDispatcher(void* hWnd, uint32_t uMsg, uint64_t wParam, int64_t lParam) noexcept {
    SubclassChain* chain = findChain(hWnd);
    if (!chain) return 0;
    if (chain->count == 0u) {
        return CallWindowProcW(chain->origProc, hWnd, uMsg, wParam, lParam);
    }
    int32_t prevActive = chain->activeIndex;
    int32_t topIdx = static_cast<int32_t>(chain->count) - 1;
    chain->activeIndex = topIdx;
    auto node = chain->nodes[topIdx];
    int64_t res = node.proc(hWnd, uMsg, wParam, lParam, node.id, node.refData);
    chain->activeIndex = prevActive;
    return res;
}

} // namespace

// ============================================================================
// 1. Common Control Registration
// ============================================================================

__declspec(dllexport) void InitCommonControls() noexcept {
    s_iccMask |= 0x00004000u; // ICC_STANDARD_CLASSES
}

__declspec(dllexport) bool InitCommonControlsEx(const void* lpInitCtrls) noexcept {
    if (!lpInitCtrls) return false;
    const auto* icc = static_cast<const InitCommonControlsExStruct*>(lpInitCtrls);
    if (icc->dwSize < sizeof(InitCommonControlsExStruct)) return false;
    s_iccMask |= icc->dwICC;
    return true;
}

__declspec(dllexport) uint32_t GetInitCommonControlsMaskMica() noexcept {
    return s_iccMask;
}

__declspec(dllexport) void* CreateStatusWindowW(
    int32_t style,
    const wchar_t* lpszText,
    void* hwndParent,
    uint32_t wID
) noexcept {
    return CreateWindowExW(
        0u, L"msctls_statusbar32", lpszText ? lpszText : L"",
        static_cast<uint32_t>(style), 0, 0, 640, 24,
        hwndParent, reinterpret_cast<void*>(static_cast<uintptr_t>(wID)), nullptr, nullptr
    );
}

__declspec(dllexport) void* CreateStatusWindowA(
    int32_t style,
    const char* lpszText,
    void* hwndParent,
    uint32_t wID
) noexcept {
    wchar_t wText[128]{};
    if (lpszText) {
        size_t i = 0u;
        while (lpszText[i] && i + 1u < 128u) {
            wText[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpszText[i]));
            ++i;
        }
        wText[i] = 0;
    }
    return CreateStatusWindowW(style, wText, hwndParent, wID);
}

// ============================================================================
// 2. Heap-Backed ImageList Manager
// ============================================================================

__declspec(dllexport) void* ImageList_Create(
    int32_t cx,
    int32_t cy,
    uint32_t flags,
    int32_t cInitial,
    int32_t cGrow
) noexcept {
    if (cx <= 0 || cy <= 0) return nullptr;
    int32_t cap = (cInitial > 0) ? cInitial : 4;
    auto* il = static_cast<MicaImageList*>(HeapAlloc(GetProcessHeap(), COMCTL_HEAP_ZERO, sizeof(MicaImageList)));
    if (!il) return nullptr;
    auto** arr = static_cast<void**>(HeapAlloc(GetProcessHeap(), COMCTL_HEAP_ZERO, static_cast<size_t>(cap) * sizeof(void*)));
    if (!arr) {
        (void)HeapFree(GetProcessHeap(), 0u, il);
        return nullptr;
    }
    il->magic    = IMAGELIST_MAGIC;
    il->cx       = cx;
    il->cy       = cy;
    il->flags    = flags;
    il->count    = 0;
    il->capacity = cap;
    il->grow     = (cGrow > 0) ? cGrow : 4;
    il->bitmaps  = arr;
    return il;
}

__declspec(dllexport) int32_t ImageList_Destroy(void* himl) noexcept {
    auto* il = static_cast<MicaImageList*>(himl);
    if (!il || il->magic != IMAGELIST_MAGIC) return 0;
    il->magic = 0ULL;
    if (il->bitmaps) (void)HeapFree(GetProcessHeap(), 0u, il->bitmaps);
    (void)HeapFree(GetProcessHeap(), 0u, il);
    return 1;
}

__declspec(dllexport) int32_t ImageList_Add(void* himl, void* hbmImage, void* /*hbmMask*/) noexcept {
    auto* il = static_cast<MicaImageList*>(himl);
    if (!il || il->magic != IMAGELIST_MAGIC) return -1;
    if (il->count >= il->capacity) {
        int32_t newCap = il->capacity + il->grow;
        auto** grown = static_cast<void**>(HeapReAlloc(
            GetProcessHeap(), COMCTL_HEAP_ZERO, il->bitmaps, static_cast<size_t>(newCap) * sizeof(void*)
        ));
        if (!grown) return -1;
        il->bitmaps  = grown;
        il->capacity = newCap;
    }
    int32_t idx = il->count++;
    il->bitmaps[idx] = hbmImage;
    return idx;
}

__declspec(dllexport) int32_t ImageList_Remove(void* himl, int32_t i) noexcept {
    auto* il = static_cast<MicaImageList*>(himl);
    if (!il || il->magic != IMAGELIST_MAGIC) return 0;
    if (i == -1) {
        il->count = 0;
        return 1;
    }
    if (i < 0 || i >= il->count) return 0;
    for (int32_t k = i; k + 1 < il->count; ++k) il->bitmaps[k] = il->bitmaps[k + 1];
    --il->count;
    return 1;
}

__declspec(dllexport) int32_t ImageList_GetImageCount(void* himl) noexcept {
    auto* il = static_cast<MicaImageList*>(himl);
    if (!il || il->magic != IMAGELIST_MAGIC) return 0;
    return il->count;
}

__declspec(dllexport) int32_t ImageList_GetIconSize(void* himl, int32_t* cx, int32_t* cy) noexcept {
    auto* il = static_cast<MicaImageList*>(himl);
    if (!il || il->magic != IMAGELIST_MAGIC || !cx || !cy) return 0;
    *cx = il->cx;
    *cy = il->cy;
    return 1;
}

// ============================================================================
// 3. Multi-Handler HWND Subclassing Chain (SetWindowSubclass / DefSubclassProc)
// ============================================================================

__declspec(dllexport) int32_t SetWindowSubclass(
    void* hWnd,
    SubclassProcFn pfnSubclass,
    uintptr_t uIdSubclass,
    uintptr_t dwRefData
) noexcept {
    if (!hWnd || !pfnSubclass) return 0;
    SubclassChain* chain = findChain(hWnd);
    if (!chain) {
        for (size_t i = 0u; i < MAX_SUBCLASS_HWNDS; ++i) {
            if (!s_chains[i].inUse) {
                chain = &s_chains[i];
                chain->inUse       = true;
                chain->hwnd        = hWnd;
                chain->origProc    = reinterpret_cast<WndProcFn>(GetWindowLongPtrW(hWnd, -4 /*GWLP_WNDPROC*/));
                chain->activeIndex = -1;
                chain->count       = 0u;
                (void)SetWindowLongPtrW(hWnd, -4, reinterpret_cast<int64_t>(&comctlSubclassDispatcher));
                break;
            }
        }
    }
    if (!chain) return 0;

    // Update existing (pfnSubclass, uIdSubclass) pair if already registered
    for (uint32_t i = 0u; i < chain->count; ++i) {
        if (chain->nodes[i].proc == pfnSubclass && chain->nodes[i].id == uIdSubclass) {
            chain->nodes[i].refData = dwRefData;
            return 1;
        }
    }
    if (chain->count >= MAX_SUBCLASS_DEPTH) return 0;
    chain->nodes[chain->count++] = SubclassNode{true, pfnSubclass, uIdSubclass, dwRefData};
    return 1;
}

__declspec(dllexport) int32_t GetWindowSubclass(
    void* hWnd,
    SubclassProcFn pfnSubclass,
    uintptr_t uIdSubclass,
    uintptr_t* pdwRefData
) noexcept {
    SubclassChain* chain = findChain(hWnd);
    if (!chain || !pfnSubclass) return 0;
    for (uint32_t i = 0u; i < chain->count; ++i) {
        if (chain->nodes[i].proc == pfnSubclass && chain->nodes[i].id == uIdSubclass) {
            if (pdwRefData) *pdwRefData = chain->nodes[i].refData;
            return 1;
        }
    }
    return 0;
}

__declspec(dllexport) int32_t RemoveWindowSubclass(
    void* hWnd,
    SubclassProcFn pfnSubclass,
    uintptr_t uIdSubclass
) noexcept {
    SubclassChain* chain = findChain(hWnd);
    if (!chain || !pfnSubclass) return 0;
    for (uint32_t i = 0u; i < chain->count; ++i) {
        if (chain->nodes[i].proc == pfnSubclass && chain->nodes[i].id == uIdSubclass) {
            for (uint32_t k = i; k + 1u < chain->count; ++k) chain->nodes[k] = chain->nodes[k + 1u];
            --chain->count;
            if (chain->count == 0u) {
                (void)SetWindowLongPtrW(hWnd, -4, reinterpret_cast<int64_t>(chain->origProc));
                chain->inUse    = false;
                chain->hwnd     = nullptr;
                chain->origProc = nullptr;
            }
            return 1;
        }
    }
    return 0;
}

__declspec(dllexport) int64_t DefSubclassProc(
    void* hWnd,
    uint32_t uMsg,
    uint64_t wParam,
    int64_t lParam
) noexcept {
    SubclassChain* chain = findChain(hWnd);
    if (!chain) return 0;
    int32_t nextIdx = chain->activeIndex - 1;
    if (nextIdx >= 0 && static_cast<uint32_t>(nextIdx) < chain->count) {
        int32_t saved = chain->activeIndex;
        chain->activeIndex = nextIdx;
        auto node = chain->nodes[nextIdx];
        int64_t res = node.proc(hWnd, uMsg, wParam, lParam, node.id, node.refData);
        chain->activeIndex = saved;
        return res;
    }
    return CallWindowProcW(chain->origProc, hWnd, uMsg, wParam, lParam);
}

__declspec(dllexport) void* CreatePropertySheetPageW(const void*) noexcept { return nullptr; }
__declspec(dllexport) int64_t PropertySheetW(const void*) noexcept { return 0; }

} // extern "C"
