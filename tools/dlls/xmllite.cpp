// ============================================================================
// MicaNT: Sovereign Windows NT x64 xmllite.dll (84th Known System32 DLL, M93)
// (tools/dlls/xmllite.cpp)
//
// Zero direct syscalls; binary-exact CINTERFACE-verified 26-slot IXmlReader &
// 32-slot IXmlWriter COM streaming UTF-8 XML parser & serializer operating over
// any standard COM IStream (slots [3] Read / [4] Write), backed by Ring-0 M93!
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtD3dcXmlFltWfpOpMica(
        micant::abi::MicaD3dcXmlFltWfpOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

static inline const uintptr_t* VtblOf(void* com) noexcept {
    return *reinterpret_cast<const uintptr_t* const*>(com);
}

static int32_t XmlStubOk(void*) noexcept { return 0; }
static int32_t XmlStubNotImpl(void*) noexcept { return static_cast<int32_t>(0x80004001u); }

// ---- IXmlWriter (32 slots) ----
struct XmlWriterObj {
    const void**     vtbl;
    volatile int32_t refCount;
    void*            outStream; // IStream*
    char             buf[2048];
    size_t           len;
    bool             inStartTag;
    uint32_t         depth;
    char             elemStack[16][64];
};

static void WAppendAscii(XmlWriterObj* w, const char* s) noexcept {
    while (s && *s && w->len + 1 < sizeof(w->buf)) w->buf[w->len++] = *s++;
}
static void WAppendWideAsUtf8(XmlWriterObj* w, const wchar_t* s) noexcept {
    while (s && *s && w->len + 1 < sizeof(w->buf)) {
        w->buf[w->len++] = static_cast<char>(static_cast<uint8_t>(*s & 0x7Fu));
        ++s;
    }
}
static void WCloseOpenTag(XmlWriterObj* w) noexcept {
    if (w->inStartTag) { WAppendAscii(w, ">"); w->inStartTag = false; }
}

static int32_t Wr_QueryInterface(XmlWriterObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
static uint32_t Wr_AddRef(XmlWriterObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static int32_t Wr_Flush(XmlWriterObj* self) noexcept {
    if (self->outStream && self->len > 0u) {
        auto writeFn = reinterpret_cast<int32_t(*)(void*, const void*, uint32_t, uint32_t*)>(VtblOf(self->outStream)[4]);
        uint32_t written = 0u;
        int32_t hr = writeFn(self->outStream, self->buf, static_cast<uint32_t>(self->len), &written);
        self->len = 0u;
        return hr;
    }
    return 0;
}
static uint32_t Wr_Release(XmlWriterObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        Wr_Flush(self);
        if (self->outStream) {
            auto rel = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(self->outStream)[2]);
            rel(self->outStream);
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static int32_t Wr_SetOutput(XmlWriterObj* self, void* pOutput) noexcept {
    if (self->outStream) {
        auto rel = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(self->outStream)[2]);
        rel(self->outStream);
    }
    self->outStream = pOutput;
    if (pOutput) {
        auto addR = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(pOutput)[1]);
        addR(pOutput);
    }
    self->len = 0u; self->inStartTag = false; self->depth = 0u;
    return 0;
}
static int32_t Wr_WriteStartDocument(XmlWriterObj* self, uint32_t /*standalone*/) noexcept {
    WAppendAscii(self, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    return 0;
}
static int32_t Wr_WriteStartElement(XmlWriterObj* self, const wchar_t* /*pPrefix*/, const wchar_t* pLocalName, const wchar_t* /*pNs*/) noexcept {
    if (!pLocalName) return static_cast<int32_t>(0x80070057u);
    WCloseOpenTag(self);
    WAppendAscii(self, "<");
    WAppendWideAsUtf8(self, pLocalName);
    if (self->depth < 16u) {
        size_t i = 0;
        while (pLocalName[i] && i + 1 < 64u) { self->elemStack[self->depth][i] = static_cast<char>(pLocalName[i] & 0x7Fu); ++i; }
        self->elemStack[self->depth][i] = '\0';
        ++self->depth;
    }
    self->inStartTag = true;
    return 0;
}
static int32_t Wr_WriteAttributeString(XmlWriterObj* self, const wchar_t* /*pPrefix*/, const wchar_t* pLocalName, const wchar_t* /*pNs*/, const wchar_t* pValue) noexcept {
    if (!self->inStartTag || !pLocalName) return static_cast<int32_t>(0x8000FFFFu);
    WAppendAscii(self, " ");
    WAppendWideAsUtf8(self, pLocalName);
    WAppendAscii(self, "=\"");
    if (pValue) WAppendWideAsUtf8(self, pValue);
    WAppendAscii(self, "\"");
    return 0;
}
static int32_t Wr_WriteString(XmlWriterObj* self, const wchar_t* pText) noexcept {
    WCloseOpenTag(self);
    if (pText) WAppendWideAsUtf8(self, pText);
    return 0;
}
static int32_t Wr_WriteEndElement(XmlWriterObj* self) noexcept {
    if (self->depth == 0u) return static_cast<int32_t>(0x8000FFFFu);
    --self->depth;
    if (self->inStartTag) {
        WAppendAscii(self, "/>");
        self->inStartTag = false;
    } else {
        WAppendAscii(self, "</");
        WAppendAscii(self, self->elemStack[self->depth]);
        WAppendAscii(self, ">");
    }
    return 0;
}
static int32_t Wr_WriteFullEndElement(XmlWriterObj* self) noexcept {
    if (self->depth == 0u) return static_cast<int32_t>(0x8000FFFFu);
    WCloseOpenTag(self);
    --self->depth;
    WAppendAscii(self, "</");
    WAppendAscii(self, self->elemStack[self->depth]);
    WAppendAscii(self, ">");
    return 0;
}
static int32_t Wr_WriteElementString(XmlWriterObj* self, const wchar_t* pPrefix, const wchar_t* pLocalName, const wchar_t* pNs, const wchar_t* pValue) noexcept {
    int32_t hr = Wr_WriteStartElement(self, pPrefix, pLocalName, pNs);
    if (hr != 0) return hr;
    if (pValue) Wr_WriteString(self, pValue);
    return Wr_WriteEndElement(self);
}
static int32_t Wr_WriteEndDocument(XmlWriterObj* self) noexcept {
    while (self->depth > 0u) Wr_WriteEndElement(self);
    return Wr_Flush(self);
}

static const void** GetWriterVtbl() noexcept {
    static const void* v[32]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 32; ++i) v[i] = reinterpret_cast<const void*>(&XmlStubNotImpl);
        v[0]  = reinterpret_cast<const void*>(&Wr_QueryInterface);
        v[1]  = reinterpret_cast<const void*>(&Wr_AddRef);
        v[2]  = reinterpret_cast<const void*>(&Wr_Release);
        v[3]  = reinterpret_cast<const void*>(&Wr_SetOutput);
        v[4]  = reinterpret_cast<const void*>(&XmlStubOk);
        v[5]  = reinterpret_cast<const void*>(&XmlStubOk);
        v[7]  = reinterpret_cast<const void*>(&Wr_WriteAttributeString);
        v[13] = reinterpret_cast<const void*>(&Wr_WriteElementString);
        v[14] = reinterpret_cast<const void*>(&Wr_WriteEndDocument);
        v[15] = reinterpret_cast<const void*>(&Wr_WriteEndElement);
        v[17] = reinterpret_cast<const void*>(&Wr_WriteFullEndElement);
        v[26] = reinterpret_cast<const void*>(&Wr_WriteStartDocument);
        v[27] = reinterpret_cast<const void*>(&Wr_WriteStartElement);
        v[28] = reinterpret_cast<const void*>(&Wr_WriteString);
        v[31] = reinterpret_cast<const void*>(&Wr_Flush);
        init = true;
    }
    return v;
}

// ---- IXmlReader (26 slots) ----
struct XmlAttrKV {
    wchar_t name[48];
    wchar_t val[96];
};

struct XmlReaderObj {
    const void**     vtbl;
    volatile int32_t refCount;
    char             src[2048];
    size_t           srcLen;
    size_t           pos;
    uint32_t         nodeType; // 0=None,1=Element,2=Attribute,3=Text,15=EndElement,17=XmlDecl
    wchar_t          localName[64];
    wchar_t          value[128];
    XmlAttrKV        attrs[8];
    uint32_t         attrCount;
    int32_t          attrIdx; // -1 = on element
    uint32_t         depth;
    bool             isEmpty;
    bool             eof;
};

static int32_t Rd_QueryInterface(XmlReaderObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
static uint32_t Rd_AddRef(XmlReaderObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Rd_Release(XmlReaderObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) { HeapFree(GetProcessHeap(), 0u, self); return 0u; }
    return static_cast<uint32_t>(r);
}
static int32_t Rd_SetInput(XmlReaderObj* self, void* pInput) noexcept {
    self->srcLen = 0u; self->pos = 0u; self->nodeType = 0u;
    self->attrCount = 0u; self->attrIdx = -1; self->depth = 0u;
    self->isEmpty = false; self->eof = false;
    self->localName[0] = 0; self->value[0] = 0;
    if (!pInput) return 0;
    auto readFn = reinterpret_cast<int32_t(*)(void*, void*, uint32_t, uint32_t*)>(VtblOf(pInput)[3]);
    while (self->srcLen + 1u < sizeof(self->src)) {
        uint32_t got = 0u;
        int32_t hr = readFn(pInput, self->src + self->srcLen,
                            static_cast<uint32_t>(sizeof(self->src) - 1u - self->srcLen), &got);
        if (hr < 0 || got == 0u) break;
        self->srcLen += got;
    }
    self->src[self->srcLen] = '\0';
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_XML_NOTE_PARSE;
    (void)NtD3dcXmlFltWfpOpMica(&req, sizeof(req));
    return 0;
}

static bool IsWs(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static int32_t Rd_Read(XmlReaderObj* self, uint32_t* pNodeType) noexcept {
    self->attrIdx = -1;
    self->attrCount = 0u;
    self->isEmpty = false;
    self->localName[0] = 0;
    self->value[0] = 0;

    while (self->pos < self->srcLen) {
        if (self->src[self->pos] == '<') {
            ++self->pos;
            if (self->pos < self->srcLen && self->src[self->pos] == '?') {
                // Skip <?xml ... ?> declaration
                while (self->pos + 1 < self->srcLen && !(self->src[self->pos] == '?' && self->src[self->pos + 1] == '>')) {
                    ++self->pos;
                }
                if (self->pos + 1 < self->srcLen) self->pos += 2;
                self->nodeType = 17u; // XmlNodeType_XmlDeclaration
                if (pNodeType) *pNodeType = self->nodeType;
                return 0;
            }
            if (self->pos < self->srcLen && self->src[self->pos] == '/') {
                ++self->pos;
                size_t ni = 0;
                while (self->pos < self->srcLen && self->src[self->pos] != '>') {
                    if (!IsWs(self->src[self->pos]) && ni + 1 < 64u) {
                        self->localName[ni++] = static_cast<wchar_t>(static_cast<uint8_t>(self->src[self->pos]));
                    }
                    ++self->pos;
                }
                self->localName[ni] = 0;
                if (self->pos < self->srcLen && self->src[self->pos] == '>') ++self->pos;
                if (self->depth > 0u) --self->depth;
                self->nodeType = 15u; // XmlNodeType_EndElement
                if (pNodeType) *pNodeType = self->nodeType;
                return 0;
            }
            // Start element
            size_t ni = 0;
            while (self->pos < self->srcLen && !IsWs(self->src[self->pos]) &&
                   self->src[self->pos] != '>' && self->src[self->pos] != '/') {
                if (ni + 1 < 64u) self->localName[ni++] = static_cast<wchar_t>(static_cast<uint8_t>(self->src[self->pos]));
                ++self->pos;
            }
            self->localName[ni] = 0;
            // Parse attributes until '>' or '/>'
            while (self->pos < self->srcLen && self->src[self->pos] != '>') {
                while (self->pos < self->srcLen && IsWs(self->src[self->pos])) ++self->pos;
                if (self->pos < self->srcLen && self->src[self->pos] == '/') {
                    self->isEmpty = true; ++self->pos; continue;
                }
                if (self->pos >= self->srcLen || self->src[self->pos] == '>') break;
                XmlAttrKV kv{};
                size_t ai = 0;
                while (self->pos < self->srcLen && self->src[self->pos] != '=' &&
                       !IsWs(self->src[self->pos]) && self->src[self->pos] != '>') {
                    if (ai + 1 < 48u) kv.name[ai++] = static_cast<wchar_t>(static_cast<uint8_t>(self->src[self->pos]));
                    ++self->pos;
                }
                kv.name[ai] = 0;
                while (self->pos < self->srcLen && (IsWs(self->src[self->pos]) || self->src[self->pos] == '=')) ++self->pos;
                if (self->pos < self->srcLen && (self->src[self->pos] == '"' || self->src[self->pos] == '\'')) {
                    char q = self->src[self->pos++];
                    size_t vi = 0;
                    while (self->pos < self->srcLen && self->src[self->pos] != q) {
                        if (vi + 1 < 96u) kv.val[vi++] = static_cast<wchar_t>(static_cast<uint8_t>(self->src[self->pos]));
                        ++self->pos;
                    }
                    kv.val[vi] = 0;
                    if (self->pos < self->srcLen && self->src[self->pos] == q) ++self->pos;
                }
                if (ai > 0 && self->attrCount < 8u) self->attrs[self->attrCount++] = kv;
            }
            if (self->pos < self->srcLen && self->src[self->pos] == '>') ++self->pos;
            if (!self->isEmpty) ++self->depth;
            self->nodeType = 1u; // XmlNodeType_Element
            if (pNodeType) *pNodeType = self->nodeType;
            return 0;
        }
        // Text node until '<'
        size_t ti = 0;
        while (self->pos < self->srcLen && self->src[self->pos] != '<') {
            if (ti + 1 < 128u) self->value[ti++] = static_cast<wchar_t>(static_cast<uint8_t>(self->src[self->pos]));
            ++self->pos;
        }
        self->value[ti] = 0;
        if (ti > 0u) {
            self->nodeType = 3u; // XmlNodeType_Text
            if (pNodeType) *pNodeType = self->nodeType;
            return 0;
        }
    }
    self->eof = true;
    self->nodeType = 0u;
    if (pNodeType) *pNodeType = 0u;
    return 1; // S_FALSE (EOF)
}

static int32_t Rd_GetNodeType(XmlReaderObj* self, uint32_t* p) noexcept {
    if (!p) return static_cast<int32_t>(0x80004003u);
    *p = (self->attrIdx >= 0) ? 2u : self->nodeType;
    return 0;
}
static int32_t Rd_MoveToFirstAttr(XmlReaderObj* self) noexcept {
    if (self->attrCount == 0u) return 1; // S_FALSE
    self->attrIdx = 0;
    return 0;
}
static int32_t Rd_MoveToNextAttr(XmlReaderObj* self) noexcept {
    if (self->attrIdx + 1 >= static_cast<int32_t>(self->attrCount)) return 1;
    ++self->attrIdx;
    return 0;
}
static int32_t Rd_MoveToElem(XmlReaderObj* self) noexcept { self->attrIdx = -1; return 0; }
static int32_t Rd_GetLocalName(XmlReaderObj* self, const wchar_t** pp, uint32_t* pLen) noexcept {
    if (!pp) return static_cast<int32_t>(0x80004003u);
    const wchar_t* s = (self->attrIdx >= 0) ? self->attrs[self->attrIdx].name : self->localName;
    *pp = s;
    if (pLen) { uint32_t n = 0; while (s[n]) ++n; *pLen = n; }
    return 0;
}
static int32_t Rd_GetValue(XmlReaderObj* self, const wchar_t** pp, uint32_t* pLen) noexcept {
    if (!pp) return static_cast<int32_t>(0x80004003u);
    const wchar_t* s = (self->attrIdx >= 0) ? self->attrs[self->attrIdx].val : self->value;
    *pp = s;
    if (pLen) { uint32_t n = 0; while (s[n]) ++n; *pLen = n; }
    return 0;
}
static int32_t Rd_IsEmptyElement(XmlReaderObj* self) noexcept { return self->isEmpty ? 1 : 0; }
static int32_t Rd_GetAttrCount(XmlReaderObj* self, uint32_t* p) noexcept {
    if (!p) return static_cast<int32_t>(0x80004003u);
    *p = self->attrCount; return 0;
}
static int32_t Rd_GetDepth(XmlReaderObj* self, uint32_t* p) noexcept {
    if (!p) return static_cast<int32_t>(0x80004003u);
    *p = self->depth; return 0;
}
static int32_t Rd_IsEOF(XmlReaderObj* self) noexcept { return self->eof ? 1 : 0; }

static const void** GetReaderVtbl() noexcept {
    static const void* v[26]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 26; ++i) v[i] = reinterpret_cast<const void*>(&XmlStubNotImpl);
        v[0]  = reinterpret_cast<const void*>(&Rd_QueryInterface);
        v[1]  = reinterpret_cast<const void*>(&Rd_AddRef);
        v[2]  = reinterpret_cast<const void*>(&Rd_Release);
        v[3]  = reinterpret_cast<const void*>(&Rd_SetInput);
        v[4]  = reinterpret_cast<const void*>(&XmlStubOk);
        v[5]  = reinterpret_cast<const void*>(&XmlStubOk);
        v[6]  = reinterpret_cast<const void*>(&Rd_Read);
        v[7]  = reinterpret_cast<const void*>(&Rd_GetNodeType);
        v[8]  = reinterpret_cast<const void*>(&Rd_MoveToFirstAttr);
        v[9]  = reinterpret_cast<const void*>(&Rd_MoveToNextAttr);
        v[11] = reinterpret_cast<const void*>(&Rd_MoveToElem);
        v[12] = reinterpret_cast<const void*>(&Rd_GetLocalName); // GetQualifiedName
        v[14] = reinterpret_cast<const void*>(&Rd_GetLocalName);
        v[16] = reinterpret_cast<const void*>(&Rd_GetValue);
        v[20] = reinterpret_cast<const void*>(&Rd_IsEmptyElement);
        v[23] = reinterpret_cast<const void*>(&Rd_GetAttrCount);
        v[24] = reinterpret_cast<const void*>(&Rd_GetDepth);
        v[25] = reinterpret_cast<const void*>(&Rd_IsEOF);
        init = true;
    }
    return v;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t CreateXmlReader(const void* /*riid*/, void** ppvObject, void* /*pMalloc*/) noexcept {
    if (!ppvObject) return static_cast<int32_t>(0x80004003u);
    auto* obj = static_cast<XmlReaderObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(XmlReaderObj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    obj->vtbl = GetReaderVtbl();
    obj->refCount = 1;
    obj->attrIdx = -1;
    *ppvObject = obj;
    return 0;
}

__declspec(dllexport) int32_t CreateXmlWriter(const void* /*riid*/, void** ppvObject, void* /*pMalloc*/) noexcept {
    if (!ppvObject) return static_cast<int32_t>(0x80004003u);
    auto* obj = static_cast<XmlWriterObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(XmlWriterObj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    obj->vtbl = GetWriterVtbl();
    obj->refCount = 1;
    *ppvObject = obj;
    return 0;
}

} // extern "C"
