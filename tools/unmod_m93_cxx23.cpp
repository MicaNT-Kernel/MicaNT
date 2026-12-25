// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <d3dcompiler.h> (d3dcompiler_47.dll 83rd), <xmllite.h> (xmllite.dll 84th),
//   <fltuser.h> (fltlib.dll 85th), <fwpmu.h> (fwpuclnt.dll 86th)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <d3dcompiler.h>
#include <xmllite.h>
#include <fltuser.h>
#include <fwpmu.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace {

class SimpleMemStream final : public IStream {
    LONG ref_{1};
    char buf_[2048]{};
    ULONG len_{0};
    ULONG pos_{0};
public:
    void Rewind() { pos_ = 0; }
    ULONG Size() const { return len_; }
    const char* Data() const { return buf_; }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void** ppv) override {
        if (!ppv) return E_POINTER;
        AddRef(); *ppv = this; return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(InterlockedIncrement(&ref_)); }
    ULONG STDMETHODCALLTYPE Release() override { return static_cast<ULONG>(InterlockedDecrement(&ref_)); }
    HRESULT STDMETHODCALLTYPE Read(void* pv, ULONG cb, ULONG* pcbRead) override {
        ULONG avail = (pos_ < len_) ? (len_ - pos_) : 0u;
        ULONG take = (cb < avail) ? cb : avail;
        if (take > 0u) { std::memcpy(pv, buf_ + pos_, take); pos_ += take; }
        if (pcbRead) *pcbRead = take;
        return (take == cb) ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Write(const void* pv, ULONG cb, ULONG* pcbWritten) override {
        ULONG cap = sizeof(buf_) - 1u - pos_;
        ULONG put = (cb < cap) ? cb : cap;
        if (put > 0u) { std::memcpy(buf_ + pos_, pv, put); pos_ += put; if (pos_ > len_) len_ = pos_; }
        buf_[len_] = '\0';
        if (pcbWritten) *pcbWritten = put;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Seek(LARGE_INTEGER, DWORD, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE SetSize(ULARGE_INTEGER) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Commit(DWORD) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE Revert() override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Stat(STATSTG*, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Clone(IStream**) override { return E_NOTIMPL; }
};

} // namespace

int main() {
    // 1. d3dcompiler_47.dll (83rd): D3DCompile + D3DDisassemble + D3DStripShader + ID3DBlob
    const char* hlsl = "float4 main(float3 p : POSITION) : SV_POSITION { return float4(p, 1.0); }";
    ID3DBlob* code = nullptr;
    ID3DBlob* err  = nullptr;
    bool d3dcOk = false;
    if (SUCCEEDED(D3DCompile(hlsl, std::strlen(hlsl), "tri.hlsl", nullptr, nullptr, "main", "vs_5_0", 0, 0, &code, &err)) && code) {
        const auto* dxbc = static_cast<const char*>(code->GetBufferPointer());
        SIZE_T sz = code->GetBufferSize();
        ID3DBlob* dis = nullptr;
        ID3DBlob* strp = nullptr;
        bool hasDxbc = (sz >= 44 && dxbc && std::memcmp(dxbc, "DXBC", 4) == 0);
        if (SUCCEEDED(D3DDisassemble(dxbc, sz, 0, nullptr, &dis)) && dis &&
            SUCCEEDED(D3DStripShader(dxbc, sz, 0, &strp)) && strp) {
            const char* asmTxt = static_cast<const char*>(dis->GetBufferPointer());
            d3dcOk = (hasDxbc && asmTxt && std::strstr(asmTxt, "vs_5_0") != nullptr &&
                      strp->GetBufferSize() == sz);
        }
        if (strp) strp->Release();
        if (dis)  dis->Release();
        code->Release();
    }
    if (err) err->Release();

    // 2. xmllite.dll (84th): IXmlWriter -> SimpleMemStream -> IXmlReader full XML round-trip!
    SimpleMemStream mem;
    IXmlWriter* wr = nullptr;
    IXmlReader* rd = nullptr;
    bool xmlOk = false;
    if (SUCCEEDED(CreateXmlWriter(__uuidof(IXmlWriter), reinterpret_cast<void**>(&wr), nullptr)) && wr) {
        wr->SetOutput(&mem);
        wr->WriteStartDocument(XmlStandalone_Omit);
        wr->WriteStartElement(nullptr, L"MicaNT", nullptr);
        wr->WriteAttributeString(nullptr, L"milestone", nullptr, L"93");
        wr->WriteString(L"SovereignXml");
        wr->WriteEndElement();
        wr->WriteEndDocument();
        wr->Flush();
        wr->Release();

        mem.Rewind();
        if (SUCCEEDED(CreateXmlReader(__uuidof(IXmlReader), reinterpret_cast<void**>(&rd), nullptr)) && rd) {
            rd->SetInput(&mem);
            XmlNodeType nt = XmlNodeType_None;
            bool sawElem = false, sawAttr = false, sawText = false;
            while (rd->Read(&nt) == S_OK) {
                if (nt == XmlNodeType_Element) {
                    const wchar_t* nm = nullptr;
                    rd->GetLocalName(&nm, nullptr);
                    if (nm && std::wcscmp(nm, L"MicaNT") == 0) sawElem = true;
                    if (rd->MoveToFirstAttribute() == S_OK) {
                        const wchar_t* an = nullptr; const wchar_t* av = nullptr;
                        rd->GetLocalName(&an, nullptr);
                        rd->GetValue(&av, nullptr);
                        if (an && av && std::wcscmp(an, L"milestone") == 0 && std::wcscmp(av, L"93") == 0) sawAttr = true;
                    }
                } else if (nt == XmlNodeType_Text) {
                    const wchar_t* val = nullptr;
                    rd->GetValue(&val, nullptr);
                    if (val && std::wcscmp(val, L"SovereignXml") == 0) sawText = true;
                }
            }
            rd->Release();
            xmlOk = (sawElem && sawAttr && sawText);
        }
    }

    // 3. fltlib.dll (85th): FilterFindFirst + FilterConnectCommunicationPort + FilterSendMessage + FilterFindClose
    BYTE fltBuf[128]{};
    DWORD fltRet = 0;
    HANDLE hFind = nullptr;
    bool fltOk = false;
    if (SUCCEEDED(FilterFindFirst(FilterFullInformation, fltBuf, sizeof(fltBuf), &fltRet, &hFind)) && hFind) {
        auto* ffi = reinterpret_cast<FILTER_FULL_INFORMATION*>(fltBuf);
        HANDLE hPort = nullptr;
        DWORD inMsg = 0x12345678u, outMsg = 0u, msgRet = 0u;
        bool portOk = false;
        if (SUCCEEDED(FilterConnectCommunicationPort(L"\\MicaFltPort", 0, nullptr, 0, nullptr, &hPort)) && hPort) {
            if (SUCCEEDED(FilterSendMessage(hPort, &inMsg, sizeof(inMsg), &outMsg, sizeof(outMsg), &msgRet)) &&
                msgRet == 4u && outMsg == (inMsg ^ 0x93F17000u)) {
                portOk = true;
            }
            CloseHandle(hPort);
        }
        FilterFindClose(hFind);
        fltOk = (ffi->NumberOfInstances >= 2 && ffi->FilterNameLength == 14 && portOk);
    }

    // 4. fwpuclnt.dll (86th): FwpmEngineOpen0 + TxBegin + FilterAdd + TxCommit + FilterDelete + EngineClose
    HANDLE hEng = nullptr;
    FWPM_SESSION0 sess{};
    sess.flags = 1u; // FWPM_SESSION_FLAG_DYNAMIC
    bool wfpOk = false;
    if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &sess, &hEng) == ERROR_SUCCESS && hEng) {
        DWORD t1 = FwpmTransactionBegin0(hEng, 0);
        FWPM_FILTER0 filt{};
        filt.action.type = FWP_ACTION_BLOCK;
        UINT64 fid = 0;
        DWORD t2 = FwpmFilterAdd0(hEng, &filt, nullptr, &fid);
        DWORD t3 = FwpmTransactionCommit0(hEng);
        DWORD t4 = FwpmFilterDeleteById0(hEng, fid);
        DWORD t5 = FwpmEngineClose0(hEng);
        wfpOk = (t1 == 0 && t2 == 0 && fid != 0 && t3 == 0 && t4 == 0 && t5 == 0);
    }

    std::printf("[unmod_m93_cxx23] d3dc=%d xml=%d flt=%d wfp=%d\n",
                d3dcOk ? 1 : 0, xmlOk ? 1 : 0, fltOk ? 1 : 0, wfpOk ? 1 : 0);
    std::fflush(stdout);
    return (d3dcOk && xmlOk && fltOk && wfpOk) ? 0x93 : 1;
}
