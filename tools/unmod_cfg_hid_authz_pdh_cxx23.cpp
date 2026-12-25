/**
 * @file unmod_cfg_hid_authz_pdh_cxx23.cpp
 * @brief Unmodified Retail C++23 4-DLL Hardware & Security Utility:
 *        cfgmgr32.dll (47th) + hid.dll (48th) + authz.dll (49th) + pdh.dll (50th — Landmark 50 Known DLLs!).
 *
 * ZERO MicaNT headers. Compiled with stock LLVM-MinGW C++23 linking ONLY retail Windows import libs
 * (-lcfgmgr32 -lhid -lauthz -lpdh). Executes live PnP DevNode traversal, USB HID capabilities,
 * binary NT DACL AuthzAccessCheck (allow + deny!), and live hardware PDH performance counter queries
 * on bare-metal MicaNT x86-64.
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>
#include <cfgmgr32.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <authz.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <cstdio>
#include <cstdint>
#include <cstring>

static_assert(sizeof(SECURITY_DESCRIPTOR) == 40, "Win64 SECURITY_DESCRIPTOR must be 40 bytes");

namespace {

static uint32_t appendAce(
    uint8_t* aclBuf, uint32_t aclCap, uint32_t& off,
    uint8_t aceType, uint32_t mask, const uint8_t* sid, uint32_t sidLen
) {
    uint32_t aceSize = 8u + sidLen;
    if (off + aceSize > aclCap) return 0u;
    ACE_HEADER ah{};
    ah.AceType  = aceType;
    ah.AceFlags = 0u;
    ah.AceSize  = static_cast<WORD>(aceSize);
    std::memcpy(aclBuf + off, &ah, sizeof(ah));
    std::memcpy(aclBuf + off + 4u, &mask, sizeof(mask));
    std::memcpy(aclBuf + off + 8u, sid, sidLen);
    off += aceSize;
    return 1u;
}

} // namespace

int main() {
    // 1. Sovereign cfgmgr32.dll (47th Known DLL): PnP DevNode Tree Traversal & Properties
    WORD cmVer = CM_Get_Version();
    DEVINST root = 0, acpi = 0, pci = 0;
    if (cmVer != 0x0400 ||
        CM_Locate_DevNodeW(&root, nullptr, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS ||
        CM_Get_Child(&acpi, root, 0) != CR_SUCCESS ||
        CM_Get_Child(&pci, acpi, 0) != CR_SUCCESS) {
        std::printf("[unmod84] FAIL cfgmgr32 tree\n");
        return 1;
    }
    ULONG devSt = 0, devProb = 99;
    wchar_t pciId[128]{};
    wchar_t pciDesc[128]{};
    ULONG descBytes = sizeof(pciDesc);
    if (CM_Get_DevNode_Status(&devSt, &devProb, pci, 0) != CR_SUCCESS || devProb != 0 ||
        CM_Get_Device_IDW(pci, pciId, 128, 0) != CR_SUCCESS ||
        CM_Get_DevNode_Registry_PropertyW(pci, CM_DRP_DEVICEDESC, nullptr, pciDesc, &descBytes, 0) != CR_SUCCESS) {
        std::printf("[unmod84] FAIL cfgmgr32 props\n");
        return 2;
    }

    // 2. Sovereign hid.dll (48th Known DLL): GUID, Attributes, Product String & Preparsed Caps
    GUID hidGuid{};
    HidD_GetHidGuid(&hidGuid);
    if (hidGuid.Data1 != 0x4D1E55B2UL || hidGuid.Data2 != 0xF16Fu) {
        std::printf("[unmod84] FAIL HidD_GetHidGuid\n");
        return 3;
    }
    HANDLE hKbd = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(1));
    HIDD_ATTRIBUTES attrs{};
    attrs.Size = sizeof(attrs);
    wchar_t prod[64]{};
    PHIDP_PREPARSED_DATA ppd = nullptr;
    HIDP_CAPS caps{};
    if (!HidD_GetAttributes(hKbd, &attrs) || attrs.VendorID != 0x0627u || attrs.ProductID != 0x0001u ||
        !HidD_GetProductString(hKbd, prod, sizeof(prod)) ||
        !HidD_GetPreparsedData(hKbd, &ppd) || !ppd ||
        HidP_GetCaps(ppd, &caps) != HIDP_STATUS_SUCCESS ||
        caps.UsagePage != 0x01u || caps.Usage != 0x06u || caps.InputReportByteLength != 9u) {
        if (ppd) HidD_FreePreparsedData(ppd);
        std::printf("[unmod84] FAIL hid.dll attrs/caps\n");
        return 4;
    }
    HidD_FreePreparsedData(ppd);

    // 3. Sovereign authz.dll (49th Known DLL): Real Binary NT DACL Allow + Deny Evaluation
    AUTHZ_RESOURCE_MANAGER_HANDLE hRm = nullptr;
    if (!AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, nullptr, nullptr, nullptr, L"RetailM84RM", &hRm) || !hRm) {
        std::printf("[unmod84] FAIL AuthzInitializeResourceManager\n");
        return 5;
    }
    static constexpr uint8_t kSidAdmins[16]   = { 1, 2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0 }; // S-1-5-32-544
    static constexpr uint8_t kSidGuest[12]    = { 1, 1, 0,0,0,0,0,5, 0xE7,0x03,0,0 };           // S-1-5-999
    static constexpr uint8_t kSidEveryone[12] = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };                 // S-1-1-0

    AUTHZ_CLIENT_CONTEXT_HANDLE hAdminCtx = nullptr, hGuestCtx = nullptr;
    LUID zeroLuid{};
    if (!AuthzInitializeContextFromSid(0, const_cast<uint8_t*>(kSidAdmins), hRm, nullptr, zeroLuid, nullptr, &hAdminCtx) ||
        !AuthzInitializeContextFromSid(0, const_cast<uint8_t*>(kSidGuest),  hRm, nullptr, zeroLuid, nullptr, &hGuestCtx)) {
        if (hAdminCtx) AuthzFreeContext(hAdminCtx);
        if (hGuestCtx) AuthzFreeContext(hGuestCtx);
        AuthzFreeResourceManager(hRm);
        std::printf("[unmod84] FAIL AuthzInitializeContextFromSid\n");
        return 6;
    }

    // Build canonical NT DACL directly via <windows.h> structs:
    //   ACE 0: DENY  Guest    0x00000002 (FILE_WRITE_DATA)
    //   ACE 1: ALLOW Admins   0x001F01FF (FILE_ALL_ACCESS)
    //   ACE 2: ALLOW Everyone 0x00000001 (FILE_READ_DATA)
    alignas(8) uint8_t aclBuf[128]{};
    uint32_t off = sizeof(ACL);
    uint16_t aces = 0u;
    aces += static_cast<uint16_t>(appendAce(aclBuf, sizeof(aclBuf), off, ACCESS_DENIED_ACE_TYPE,  0x00000002u, kSidGuest,    sizeof(kSidGuest)));
    aces += static_cast<uint16_t>(appendAce(aclBuf, sizeof(aclBuf), off, ACCESS_ALLOWED_ACE_TYPE, 0x001F01FFu, kSidAdmins,   sizeof(kSidAdmins)));
    aces += static_cast<uint16_t>(appendAce(aclBuf, sizeof(aclBuf), off, ACCESS_ALLOWED_ACE_TYPE, 0x00000001u, kSidEveryone, sizeof(kSidEveryone)));
    auto* aclHdr = reinterpret_cast<ACL*>(aclBuf);
    aclHdr->AclRevision = ACL_REVISION;
    aclHdr->AclSize     = static_cast<WORD>(sizeof(aclBuf));
    aclHdr->AceCount    = aces;

    SECURITY_DESCRIPTOR sd{};
    sd.Revision = SECURITY_DESCRIPTOR_REVISION;
    sd.Control  = SE_DACL_PRESENT;
    sd.Dacl     = aclHdr;

    auto doCheck = [&](AUTHZ_CLIENT_CONTEXT_HANDLE ctx, DWORD desired, DWORD& granted, DWORD& err) -> bool {
        AUTHZ_ACCESS_REQUEST req{};
        req.DesiredAccess = desired;
        AUTHZ_ACCESS_REPLY rep{};
        rep.ResultListLength  = 1;
        rep.GrantedAccessMask = &granted;
        rep.Error             = &err;
        return AuthzAccessCheck(0, ctx, &req, nullptr, &sd, nullptr, 0, &rep, nullptr) != 0;
    };

    DWORD g1 = 0, e1 = 99, g2 = 0, e2 = 99, g3 = 99, e3 = 0;
    bool c1 = doCheck(hAdminCtx, 0x001F01FFu, g1, e1);
    bool c2 = doCheck(hGuestCtx, 0x00000001u, g2, e2);
    bool c3 = doCheck(hGuestCtx, 0x00000002u, g3, e3);
    AuthzFreeContext(hGuestCtx);
    AuthzFreeContext(hAdminCtx);
    AuthzFreeResourceManager(hRm);
    if (!c1 || e1 != ERROR_SUCCESS || g1 != 0x001F01FFu ||
        !c2 || e2 != ERROR_SUCCESS || g2 != 0x00000001u ||
        !c3 || e3 != ERROR_ACCESS_DENIED || g3 != 0u) {
        std::printf("[unmod84] FAIL AuthzAccessCheck e1=%lu e2=%lu e3=%lu\n",
                    static_cast<unsigned long>(e1), static_cast<unsigned long>(e2), static_cast<unsigned long>(e3));
        return 7;
    }

    // 4. Sovereign pdh.dll (LANDMARK 50th Known DLL!): Live Hardware Performance Counters
    if (PdhValidatePathW(L"\\Memory\\Available MBytes") != ERROR_SUCCESS) {
        std::printf("[unmod84] FAIL PdhValidatePathW\n");
        return 8;
    }
    PDH_HQUERY hQuery = nullptr;
    PDH_HCOUNTER hMem = nullptr, hCpu = nullptr;
    if (PdhOpenQueryW(nullptr, 0, &hQuery) != ERROR_SUCCESS || !hQuery ||
        PdhAddEnglishCounterW(hQuery, L"\\Memory\\Available MBytes", 0, &hMem) != ERROR_SUCCESS ||
        PdhAddEnglishCounterW(hQuery, L"\\Processor(_Total)\\% Processor Time", 0, &hCpu) != ERROR_SUCCESS ||
        PdhCollectQueryData(hQuery) != ERROR_SUCCESS) {
        if (hQuery) PdhCloseQuery(hQuery);
        std::printf("[unmod84] FAIL pdh query/collect\n");
        return 9;
    }
    PDH_FMT_COUNTERVALUE memVal{}, cpuVal{};
    PDH_STATUS sm = PdhGetFormattedCounterValue(hMem, PDH_FMT_LARGE, nullptr, &memVal);
    PDH_STATUS sc = PdhGetFormattedCounterValue(hCpu, PDH_FMT_DOUBLE, nullptr, &cpuVal);
    PdhCloseQuery(hQuery);
    if (sm != ERROR_SUCCESS || sc != ERROR_SUCCESS || memVal.largeValue < 2000 || cpuVal.doubleValue <= 0.0) {
        std::printf("[unmod84] FAIL pdh values mb=%lld cpu=%.2f\n",
                    static_cast<long long>(memVal.largeValue), cpuVal.doubleValue);
        return 10;
    }

    std::printf("[unmod_cfg_hid_authz_pdh_cxx23] ALL_OK cmVer=0x%X hidVid=0x%X authzOk=1 availMB=%lld cpu=%.1f\n",
                static_cast<unsigned>(cmVer), static_cast<unsigned>(attrs.VendorID),
                static_cast<long long>(memVal.largeValue), cpuVal.doubleValue);
    return 0x84;
}
