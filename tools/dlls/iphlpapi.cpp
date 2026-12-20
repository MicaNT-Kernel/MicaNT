/**
 * @file iphlpapi.cpp
 * @brief Sovereign IP Helper API DLL (C:\Windows\System32\iphlpapi.dll) for MicaNT.
 *
 * Milestone 68 — Clean-Room Windows NT x64 Multi-Core Network Ecosystem.
 * Freestanding ISO C++23. ZERO direct `syscall` instructions!
 * Dynamically imports NtNetQueryStackTablesMica & NtNetLoopbackIcmpMica strictly
 * from ntdll.dll via real PE32+ IAT chaining:
 *   App -> iphlpapi.dll (IAT) -> ntdll.dll (IAT) -> Ring-0 NDIS 6 / AFD / e1000e!
 *
 * Exports authentic Win64 IP Helper APIs:
 *   GetAdaptersAddresses, GetAdaptersInfo, GetIpForwardTable, GetIpNetTable,
 *   GetTcpTable, GetTcpTable2, GetBestInterface, GetNetworkParams,
 *   IcmpCreateFile, IcmpSendEcho, IcmpCloseHandle.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_stack.hpp"
#include "micant/shared/abi/net_ext.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtNetQueryStackTablesMica(uint32_t selector, void* outBuf, uint32_t* inMaxOutCount) noexcept;
__declspec(dllimport) uint64_t NtNetLoopbackIcmpMica(uint32_t destIpNet, micant::abi::MicaNetPingReply* outReply) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

// ============================================================================
// Binary-Exact Win64 IP Helper API Structures (verified against Win64 SDK)
// ============================================================================

static constexpr uint32_t ERROR_SUCCESS_VAL             = 0u;
static constexpr uint32_t ERROR_INVALID_PARAMETER_VAL   = 87u;
static constexpr uint32_t ERROR_BUFFER_OVERFLOW_VAL     = 111u;
static constexpr uint32_t ERROR_INSUFFICIENT_BUFFER_VAL = 122u;
static constexpr uint32_t ERROR_NO_DATA_VAL             = 232u;

static constexpr uint32_t IF_TYPE_ETHERNET_CSMACD       = 6u;
static constexpr uint32_t IF_TYPE_SOFTWARE_LOOPBACK     = 24u;
static constexpr uint32_t IF_OPER_STATUS_UP             = 1u;
static constexpr uint32_t IF_OPER_STATUS_DOWN           = 2u;

struct SockAddrIn4 {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};
static_assert(sizeof(SockAddrIn4) == 16);

struct SocketAddressWin {
    void*   lpSockaddr;
    int32_t iSockaddrLength;
    int32_t pad0;
};
static_assert(sizeof(SocketAddressWin) == 16);

struct IpAdapterUnicastAddressLH {
    uint32_t                   Length;
    uint32_t                   Flags;
    IpAdapterUnicastAddressLH* Next;
    SocketAddressWin           Address;
    uint32_t                   PrefixOrigin;
    uint32_t                   SuffixOrigin;
    uint32_t                   DadState;
    uint32_t                   ValidLifetime;
    uint32_t                   PreferredLifetime;
    uint32_t                   LeaseLifetime;
    uint8_t                    OnLinkPrefixLength;
    uint8_t                    pad[7];
};
static_assert(sizeof(IpAdapterUnicastAddressLH) == 64);

struct IpAdapterDnsServerAddressXP {
    uint32_t                     Length;
    uint32_t                     Reserved;
    IpAdapterDnsServerAddressXP* Next;
    SocketAddressWin             Address;
};
static_assert(sizeof(IpAdapterDnsServerAddressXP) == 32);

struct IpAdapterAddressesLH {
    uint32_t                     Length;                 // 0
    uint32_t                     IfIndex;                // 4
    IpAdapterAddressesLH*        Next;                   // 8
    char*                        AdapterName;            // 16
    IpAdapterUnicastAddressLH*   FirstUnicastAddress;    // 24
    void*                        FirstAnycastAddress;    // 32
    void*                        FirstMulticastAddress;  // 40
    IpAdapterDnsServerAddressXP* FirstDnsServerAddress;  // 48
    wchar_t*                     DnsSuffix;              // 56
    wchar_t*                     Description;            // 64
    wchar_t*                     FriendlyName;           // 72
    uint8_t                      PhysicalAddress[8];     // 80
    uint32_t                     PhysicalAddressLength;  // 88
    uint32_t                     Flags;                  // 92
    uint32_t                     Mtu;                    // 96
    uint32_t                     IfType;                 // 100
    uint32_t                     OperStatus;             // 104
    uint32_t                     Ipv6IfIndex;            // 108
    uint32_t                     ZoneIndices[16];        // 112..175
    void*                        FirstPrefix;            // 176
    uint64_t                     TransmitLinkSpeed;      // 184
    uint64_t                     ReceiveLinkSpeed;       // 192
    uint8_t                      ReservedTail[248];      // 200..447
};
static_assert(sizeof(IpAdapterAddressesLH) == 448);
static_assert(offsetof(IpAdapterAddressesLH, Next) == 8);
static_assert(offsetof(IpAdapterAddressesLH, FirstUnicastAddress) == 24);
static_assert(offsetof(IpAdapterAddressesLH, FirstDnsServerAddress) == 48);
static_assert(offsetof(IpAdapterAddressesLH, Description) == 64);
static_assert(offsetof(IpAdapterAddressesLH, FriendlyName) == 72);
static_assert(offsetof(IpAdapterAddressesLH, PhysicalAddress) == 80);
static_assert(offsetof(IpAdapterAddressesLH, Mtu) == 96);
static_assert(offsetof(IpAdapterAddressesLH, IfType) == 100);
static_assert(offsetof(IpAdapterAddressesLH, OperStatus) == 104);
static_assert(offsetof(IpAdapterAddressesLH, TransmitLinkSpeed) == 184);

struct IpAddrStringWin {
    IpAddrStringWin* Next;
    char             IpAddress[16];
    char             IpMask[16];
    uint32_t         Context;
    uint32_t         pad0;
};
static_assert(sizeof(IpAddrStringWin) == 48);

struct IpAdapterInfoWin {
    IpAdapterInfoWin* Next;               // 0
    uint32_t          ComboIndex;         // 8
    char              AdapterName[260];   // 12
    char              Description[132];   // 272
    uint32_t          AddressLength;      // 404
    uint8_t           Address[8];         // 408
    uint32_t          Index;              // 416
    uint32_t          Type;               // 420
    uint32_t          DhcpEnabled;        // 424
    uint32_t          pad0;               // 428
    IpAddrStringWin*  CurrentIpAddress;   // 432
    IpAddrStringWin   IpAddressList;      // 440
    IpAddrStringWin   GatewayList;        // 488
    IpAddrStringWin   DhcpServer;         // 536
    int32_t           HaveWins;           // 584
    uint32_t          pad1;               // 588
    IpAddrStringWin   PrimaryWinsServer;  // 592
    IpAddrStringWin   SecondaryWinsServer;// 640
    int64_t           LeaseObtained;      // 688
    int64_t           LeaseExpires;       // 696
};
static_assert(sizeof(IpAdapterInfoWin) == 704);
static_assert(offsetof(IpAdapterInfoWin, IpAddressList) == 440);
static_assert(offsetof(IpAdapterInfoWin, GatewayList) == 488);
static_assert(offsetof(IpAdapterInfoWin, DhcpServer) == 536);

struct MibIpForwardRowWin {
    uint32_t dwForwardDest;
    uint32_t dwForwardMask;
    uint32_t dwForwardPolicy;
    uint32_t dwForwardNextHop;
    uint32_t dwForwardIfIndex;
    uint32_t dwForwardType;
    uint32_t dwForwardProto;
    uint32_t dwForwardAge;
    uint32_t dwForwardNextHopAS;
    uint32_t dwForwardMetric1;
    uint32_t dwForwardMetric2;
    uint32_t dwForwardMetric3;
    uint32_t dwForwardMetric4;
    uint32_t dwForwardMetric5;
};
static_assert(sizeof(MibIpForwardRowWin) == 56);

struct MibIpForwardTableWin {
    uint32_t           dwNumEntries;
    MibIpForwardRowWin table[1];
};
static_assert(sizeof(MibIpForwardTableWin) == 60);

struct MibIpNetRowWin {
    uint32_t dwIndex;
    uint32_t dwPhysAddrLen;
    uint8_t  bPhysAddr[8];
    uint32_t dwAddr;
    uint32_t dwType;
};
static_assert(sizeof(MibIpNetRowWin) == 24);

struct MibIpNetTableWin {
    uint32_t       dwNumEntries;
    MibIpNetRowWin table[1];
};
static_assert(sizeof(MibIpNetTableWin) == 28);

struct MibTcpRowWin {
    uint32_t dwState;
    uint32_t dwLocalAddr;
    uint32_t dwLocalPort;
    uint32_t dwRemoteAddr;
    uint32_t dwRemotePort;
};
static_assert(sizeof(MibTcpRowWin) == 20);

struct MibTcpTableWin {
    uint32_t     dwNumEntries;
    MibTcpRowWin table[1];
};
static_assert(sizeof(MibTcpTableWin) == 24);

struct MibTcpRow2Win {
    uint32_t dwState;
    uint32_t dwLocalAddr;
    uint32_t dwLocalPort;
    uint32_t dwRemoteAddr;
    uint32_t dwRemotePort;
    uint32_t dwOwningPid;
    uint32_t dwOffloadState;
};
static_assert(sizeof(MibTcpRow2Win) == 28);

struct MibTcpTable2Win {
    uint32_t      dwNumEntries;
    MibTcpRow2Win table[1];
};
static_assert(sizeof(MibTcpTable2Win) == 32);

struct FixedInfoWin {
    char             HostName[132];       // 0
    char             DomainName[132];     // 132
    IpAddrStringWin* CurrentDnsServer;    // 264
    IpAddrStringWin  DnsServerList;       // 272
    uint32_t         NodeType;            // 320
    char             ScopeId[260];        // 324
    uint32_t         EnableRouting;       // 584
    uint32_t         EnableProxy;         // 588
    uint32_t         EnableDns;           // 592
    uint32_t         pad0;                // 596
};
static_assert(sizeof(FixedInfoWin) == 600);
static_assert(offsetof(FixedInfoWin, DnsServerList) == 272);
static_assert(offsetof(FixedInfoWin, EnableRouting) == 584);

struct IpOptionInfoWin {
    uint8_t  Ttl;
    uint8_t  Tos;
    uint8_t  Flags;
    uint8_t  OptionsSize;
    uint8_t  pad0[4];
    uint8_t* OptionsData;
};
static_assert(sizeof(IpOptionInfoWin) == 16);

struct IcmpEchoReplyWin {
    uint32_t        Address;        // 0
    uint32_t        Status;         // 4
    uint32_t        RoundTripTime;  // 8
    uint16_t        DataSize;       // 12
    uint16_t        Reserved;       // 14
    void*           Data;           // 16
    IpOptionInfoWin Options;        // 24..39
};
static_assert(sizeof(IcmpEchoReplyWin) == 40);

static inline void SetTebLastError(uint32_t err) noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) *reinterpret_cast<uint32_t*>(teb + 0x68) = err;
#else
    (void)err;
#endif
}

static void formatIpv4(uint32_t ipNet, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    uint32_t oct[4] = {
        ipNet & 0xFFu,
        (ipNet >> 8) & 0xFFu,
        (ipNet >> 16) & 0xFFu,
        (ipNet >> 24) & 0xFFu
    };
    size_t pos = 0u;
    for (int k = 0; k < 4; ++k) {
        if (k > 0 && pos + 1u < cap) dst[pos++] = '.';
        char tmp[4]{};
        int n = 0;
        uint32_t v = oct[k];
        if (v == 0u) tmp[n++] = '0';
        else while (v > 0u && n < 3) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
        for (int j = n - 1; j >= 0 && pos + 1u < cap; --j) dst[pos++] = tmp[j];
    }
    dst[pos] = '\0';
}

static void copyAscii(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static size_t asciiToWide(wchar_t* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return 0u;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i])); ++i; }
    }
    dst[i] = L'\0';
    return i;
}

static uint16_t hostToNet16(uint16_t v) noexcept {
    return static_cast<uint16_t>((v << 8) | (v >> 8));
}

static uint8_t maskToPrefixLen(uint32_t maskNet) noexcept {
    uint8_t bits = 0u;
    for (uint32_t i = 0u; i < 32u; ++i) {
        if ((maskNet >> i) & 1u) ++bits;
    }
    return bits;
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

// ============================================================================
// 1. GetAdaptersAddresses (Authentic IPv4 + IPv6 Adapter Linked List)
// ============================================================================
__declspec(dllexport) uint32_t GetAdaptersAddresses(
    uint32_t Family,
    uint32_t /*Flags*/,
    void* /*Reserved*/,
    IpAdapterAddressesLH* AdapterAddresses,
    uint32_t* SizePointer
) noexcept {
    if (!SizePointer) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaNdisAdapterInfo raw[8]{};
    uint32_t count = 8u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_ADAPTERS, raw, &count) != 0ULL || count == 0u) {
        *SizePointer = 0u;
        return ERROR_NO_DATA_VAL;
    }

    // Per-adapter block layout packed contiguously in caller's buffer (8-byte aligned):
    //   IpAdapterAddressesLH (448 B)
    //   + IpAdapterUnicastAddressLH v4 (64 B) + SockAddrIn4 (16 B)
    //   + IpAdapterUnicastAddressLH v6 (64 B) + MicaSockAddrIn6 (32 B padded)
    //   + IpAdapterDnsServerAddressXP (32 B)  + SockAddrIn4 (16 B)
    //   + AdapterName[32] + DnsSuffix[32 B] + FriendlyName[64 B] + Description[128 B]
    //   = 896 B per adapter (clean, self-contained, zero dangling pointers!)
    static constexpr uint32_t kStridePerAdapter = 896u;
    uint32_t needed = count * kStridePerAdapter;
    if (!AdapterAddresses || *SizePointer < needed) {
        *SizePointer = needed;
        return ERROR_BUFFER_OVERFLOW_VAL;
    }

    auto* base = reinterpret_cast<uint8_t*>(AdapterAddresses);
    memset(base, 0, needed);

    const bool wantV4 = (Family == 0u || Family == micant::abi::MICA_AF_INET);
    const bool wantV6 = (Family == 0u || Family == micant::abi::MICA_AF_INET6);

    for (uint32_t i = 0u; i < count; ++i) {
        uint8_t* blk = base + i * kStridePerAdapter;
        auto* aa     = reinterpret_cast<IpAdapterAddressesLH*>(blk);
        auto* uni4   = reinterpret_cast<IpAdapterUnicastAddressLH*>(blk + 448u);
        auto* sa4    = reinterpret_cast<SockAddrIn4*>(blk + 512u);
        auto* uni6   = reinterpret_cast<IpAdapterUnicastAddressLH*>(blk + 528u);
        auto* sa6    = reinterpret_cast<micant::abi::MicaSockAddrIn6*>(blk + 592u);
        auto* dns    = reinterpret_cast<IpAdapterDnsServerAddressXP*>(blk + 624u);
        auto* saDns  = reinterpret_cast<SockAddrIn4*>(blk + 656u);
        char*    aName  = reinterpret_cast<char*>(blk + 672u);
        wchar_t* wDns   = reinterpret_cast<wchar_t*>(blk + 704u);
        wchar_t* wFrnd  = reinterpret_cast<wchar_t*>(blk + 736u);
        wchar_t* wDesc  = reinterpret_cast<wchar_t*>(blk + 800u);

        const bool isLoop = (raw[i].mediaType == 1u);
        aa->Length                = sizeof(IpAdapterAddressesLH);
        aa->IfIndex               = raw[i].ifIndex;
        aa->Next                  = (i + 1u < count) ? reinterpret_cast<IpAdapterAddressesLH*>(base + (i + 1u) * kStridePerAdapter) : nullptr;
        aa->AdapterName           = aName;
        aa->DnsSuffix             = wDns;
        aa->FriendlyName          = wFrnd;
        aa->Description           = wDesc;
        aa->Mtu                   = raw[i].mtu;
        aa->IfType                = isLoop ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
        aa->OperStatus            = raw[i].linkUp ? IF_OPER_STATUS_UP : IF_OPER_STATUS_DOWN;
        aa->Ipv6IfIndex           = raw[i].ifIndex;
        aa->Flags                 = (wantV4 ? 0x0080u : 0u) | (wantV6 ? 0x0100u : 0u);
        aa->TransmitLinkSpeed     = static_cast<uint64_t>(raw[i].linkSpeedMbps) * 1000000ULL;
        aa->ReceiveLinkSpeed      = aa->TransmitLinkSpeed;

        if (isLoop) {
            aa->PhysicalAddressLength = 0u;
            copyAscii(aName, 32u, "{LOOPBACK-MICANT-0001}");
            asciiToWide(wFrnd, 32u, "Loopback Pseudo-Interface 1");
            asciiToWide(wDesc, 48u, "MicaNT Software Loopback Interface 1");
            asciiToWide(wDns, 16u, "");
        } else {
            aa->PhysicalAddressLength = 6u;
            for (int k = 0; k < 6; ++k) aa->PhysicalAddress[k] = raw[i].mac[k];
            copyAscii(aName, 32u, raw[i].name[0] ? raw[i].name : "{MICANT-E1000E-0002}");
            asciiToWide(wFrnd, 32u, "Ethernet");
            asciiToWide(wDesc, 48u, "Intel(R) 82574L Gigabit Network Connection");
            asciiToWide(wDns, 16u, "micant.local");
        }

        // Unicast addresses (IPv4 + IPv6 ::1 / link-local fe80::)
        IpAdapterUnicastAddressLH* head = nullptr;
        IpAdapterUnicastAddressLH* tail = nullptr;

        if (wantV4 && raw[i].ipv4Net != 0u) {
            sa4->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
            sa4->sin_port   = 0u;
            sa4->sin_addr   = raw[i].ipv4Net;
            uni4->Length             = sizeof(IpAdapterUnicastAddressLH);
            uni4->Address.lpSockaddr = sa4;
            uni4->Address.iSockaddrLength = sizeof(SockAddrIn4);
            uni4->PrefixOrigin       = isLoop ? 1u : 3u; // Manual / Dhcp
            uni4->SuffixOrigin       = isLoop ? 1u : 3u;
            uni4->DadState           = 4u; // IpDadStatePreferred
            uni4->ValidLifetime      = 0xFFFFFFFFu;
            uni4->PreferredLifetime  = 0xFFFFFFFFu;
            uni4->LeaseLifetime      = 86400u;
            uni4->OnLinkPrefixLength = raw[i].netmaskNet ? maskToPrefixLen(raw[i].netmaskNet) : (isLoop ? 8u : 24u);
            head = tail = uni4;
        }

        if (wantV6) {
            sa6->sin6_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET6);
            sa6->sin6_port   = 0u;
            if (isLoop) {
                sa6->sin6_addr[15] = 1u; // ::1
                uni6->OnLinkPrefixLength = 128u;
            } else {
                // RFC 4291 Modified EUI-64 link-local fe80:: from live MAC
                sa6->sin6_addr[0]  = 0xFEu;
                sa6->sin6_addr[1]  = 0x80u;
                sa6->sin6_addr[8]  = static_cast<uint8_t>(raw[i].mac[0] ^ 0x02u);
                sa6->sin6_addr[9]  = raw[i].mac[1];
                sa6->sin6_addr[10] = raw[i].mac[2];
                sa6->sin6_addr[11] = 0xFFu;
                sa6->sin6_addr[12] = 0xFEu;
                sa6->sin6_addr[13] = raw[i].mac[3];
                sa6->sin6_addr[14] = raw[i].mac[4];
                sa6->sin6_addr[15] = raw[i].mac[5];
                sa6->sin6_scope_id = raw[i].ifIndex;
                uni6->OnLinkPrefixLength = 64u;
            }
            uni6->Length                  = sizeof(IpAdapterUnicastAddressLH);
            uni6->Address.lpSockaddr      = sa6;
            uni6->Address.iSockaddrLength = sizeof(micant::abi::MicaSockAddrIn6);
            uni6->PrefixOrigin            = 2u; // WellKnown
            uni6->SuffixOrigin            = 2u;
            uni6->DadState                = 4u; // Preferred
            uni6->ValidLifetime           = 0xFFFFFFFFu;
            uni6->PreferredLifetime       = 0xFFFFFFFFu;
            if (!head) head = uni6;
            else tail->Next = uni6;
            tail = uni6;
        }
        aa->FirstUnicastAddress = head;

        if (raw[i].dnsNet != 0u) {
            saDns->sin_family            = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
            saDns->sin_addr              = raw[i].dnsNet;
            dns->Length                  = sizeof(IpAdapterDnsServerAddressXP);
            dns->Next                    = nullptr;
            dns->Address.lpSockaddr      = saDns;
            dns->Address.iSockaddrLength = sizeof(SockAddrIn4);
            aa->FirstDnsServerAddress    = dns;
        }
    }

    *SizePointer = needed;
    return ERROR_SUCCESS_VAL;
}

// ============================================================================
// 2. GetAdaptersInfo (Classic Win32 IPv4 Adapter List)
// ============================================================================
__declspec(dllexport) uint32_t GetAdaptersInfo(
    IpAdapterInfoWin* AdapterInfo,
    uint32_t* SizePointer
) noexcept {
    if (!SizePointer) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaNdisAdapterInfo raw[8]{};
    uint32_t count = 8u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_ADAPTERS, raw, &count) != 0ULL || count == 0u) {
        *SizePointer = 0u;
        return ERROR_NO_DATA_VAL;
    }

    // Filter to non-loopback adapters (authentic Windows GetAdaptersInfo omits loopback)
    uint32_t idxs[8]{};
    uint32_t nOut = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (raw[i].mediaType != 1u) idxs[nOut++] = i;
    }
    if (nOut == 0u) {
        for (uint32_t i = 0u; i < count; ++i) idxs[nOut++] = i;
    }

    uint32_t needed = nOut * static_cast<uint32_t>(sizeof(IpAdapterInfoWin));
    if (!AdapterInfo || *SizePointer < needed) {
        *SizePointer = needed;
        return ERROR_BUFFER_OVERFLOW_VAL;
    }

    memset(AdapterInfo, 0, needed);
    for (uint32_t k = 0u; k < nOut; ++k) {
        const auto& a = raw[idxs[k]];
        auto& dst = AdapterInfo[k];
        dst.Next          = (k + 1u < nOut) ? &AdapterInfo[k + 1u] : nullptr;
        dst.ComboIndex    = a.ifIndex;
        copyAscii(dst.AdapterName, sizeof(dst.AdapterName), a.name[0] ? a.name : "{MICANT-E1000E-0002}");
        copyAscii(dst.Description, sizeof(dst.Description),
            (a.mediaType == 1u) ? "MicaNT Software Loopback Interface 1" : "Intel(R) 82574L Gigabit Network Connection");
        dst.AddressLength = (a.mediaType == 1u) ? 0u : 6u;
        for (int b = 0; b < 6; ++b) dst.Address[b] = a.mac[b];
        dst.Index         = a.ifIndex;
        dst.Type          = (a.mediaType == 1u) ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
        dst.DhcpEnabled   = (a.mediaType == 1u) ? 0u : 1u;
        dst.CurrentIpAddress = &dst.IpAddressList;
        formatIpv4(a.ipv4Net, dst.IpAddressList.IpAddress, sizeof(dst.IpAddressList.IpAddress));
        formatIpv4(a.netmaskNet, dst.IpAddressList.IpMask, sizeof(dst.IpAddressList.IpMask));
        formatIpv4(a.gatewayNet, dst.GatewayList.IpAddress, sizeof(dst.GatewayList.IpAddress));
        formatIpv4(a.gatewayNet, dst.DhcpServer.IpAddress, sizeof(dst.DhcpServer.IpAddress));
    }
    *SizePointer = needed;
    return ERROR_SUCCESS_VAL;
}

// ============================================================================
// 3. GetIpForwardTable (Live Ring-0 IPv4 Routing Table)
// ============================================================================
__declspec(dllexport) uint32_t GetIpForwardTable(
    MibIpForwardTableWin* pIpForwardTable,
    uint32_t* pdwSize,
    int32_t /*bOrder*/
) noexcept {
    if (!pdwSize) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaIpRouteEntry routes[32]{};
    uint32_t count = 32u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_ROUTES, routes, &count) != 0ULL) {
        return ERROR_NO_DATA_VAL;
    }

    uint32_t needed = static_cast<uint32_t>(sizeof(uint32_t) + count * sizeof(MibIpForwardRowWin));
    if (needed < sizeof(MibIpForwardTableWin)) needed = sizeof(MibIpForwardTableWin);
    if (!pIpForwardTable || *pdwSize < needed) {
        *pdwSize = needed;
        return ERROR_INSUFFICIENT_BUFFER_VAL;
    }

    pIpForwardTable->dwNumEntries = count;
    for (uint32_t i = 0u; i < count; ++i) {
        auto& r = pIpForwardTable->table[i];
        memset(&r, 0, sizeof(r));
        r.dwForwardDest    = routes[i].destNet;
        r.dwForwardMask    = routes[i].maskNet;
        r.dwForwardNextHop = routes[i].nextHopNet;
        r.dwForwardIfIndex = routes[i].ifIndex;
        r.dwForwardType    = (routes[i].flags & 2u) ? 4u /*indirect*/ : 3u /*direct*/;
        r.dwForwardProto   = 3u; // MIB_IPPROTO_NETMGMT
        r.dwForwardMetric1 = routes[i].metric ? routes[i].metric : 1u;
    }
    *pdwSize = needed;
    return ERROR_SUCCESS_VAL;
}

// ============================================================================
// 4. GetIpNetTable (Live Ring-0 ARP Neighbor Cache)
// ============================================================================
__declspec(dllexport) uint32_t GetIpNetTable(
    MibIpNetTableWin* pIpNetTable,
    uint32_t* pdwSize,
    int32_t /*bOrder*/
) noexcept {
    if (!pdwSize) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaArpEntry arp[32]{};
    uint32_t count = 32u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_ARP, arp, &count) != 0ULL) {
        return ERROR_NO_DATA_VAL;
    }

    uint32_t validCount = 0u;
    for (uint32_t i = 0u; i < count; ++i) if (arp[i].valid) ++validCount;

    uint32_t needed = static_cast<uint32_t>(sizeof(uint32_t) + validCount * sizeof(MibIpNetRowWin));
    if (needed < sizeof(MibIpNetTableWin)) needed = sizeof(MibIpNetTableWin);
    if (!pIpNetTable || *pdwSize < needed) {
        *pdwSize = needed;
        return ERROR_INSUFFICIENT_BUFFER_VAL;
    }

    pIpNetTable->dwNumEntries = validCount;
    uint32_t outIdx = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (!arp[i].valid) continue;
        auto& row = pIpNetTable->table[outIdx++];
        memset(&row, 0, sizeof(row));
        row.dwIndex       = arp[i].ifIndex;
        row.dwPhysAddrLen = 6u;
        for (int b = 0; b < 6; ++b) row.bPhysAddr[b] = arp[i].mac[b];
        row.dwAddr        = arp[i].ipv4Net;
        row.dwType        = arp[i].isStatic ? 4u /*static*/ : 3u /*dynamic*/;
    }
    *pdwSize = needed;
    return ERROR_SUCCESS_VAL;
}

// ============================================================================
// 5. GetTcpTable & GetTcpTable2 (Live Ring-0 AFD Active TCP Socket Table)
// ============================================================================
static uint32_t mapAfdStateToMibTcp(uint32_t afdState) noexcept {
    // BareMetalNdisAfdEngine SocketState: 0=Free,1=Open,2=Bound,3=Listening,4=Connected,5=Closed
    switch (afdState) {
        case 3u:  return 2u;  // MIB_TCP_STATE_LISTEN
        case 4u:  return 5u;  // MIB_TCP_STATE_ESTAB
        case 5u:  return 1u;  // MIB_TCP_STATE_CLOSED
        default:  return 2u;
    }
}

__declspec(dllexport) uint32_t GetTcpTable(
    MibTcpTableWin* pTcpTable,
    uint32_t* pdwSize,
    int32_t /*bOrder*/
) noexcept {
    if (!pdwSize) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaAfdSocketEntry socks[32]{};
    uint32_t count = 32u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_SOCKETS, socks, &count) != 0ULL) {
        return ERROR_NO_DATA_VAL;
    }

    uint32_t tcpCount = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (socks[i].sockType == micant::abi::MICA_SOCK_STREAM) ++tcpCount;
    }

    uint32_t needed = static_cast<uint32_t>(sizeof(uint32_t) + tcpCount * sizeof(MibTcpRowWin));
    if (needed < sizeof(MibTcpTableWin)) needed = sizeof(MibTcpTableWin);
    if (!pTcpTable || *pdwSize < needed) {
        *pdwSize = needed;
        return ERROR_INSUFFICIENT_BUFFER_VAL;
    }

    pTcpTable->dwNumEntries = tcpCount;
    uint32_t outIdx = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (socks[i].sockType != micant::abi::MICA_SOCK_STREAM) continue;
        auto& row = pTcpTable->table[outIdx++];
        row.dwState      = mapAfdStateToMibTcp(socks[i].state);
        row.dwLocalAddr  = socks[i].localIpNet;
        row.dwLocalPort  = hostToNet16(socks[i].localPortHost);
        row.dwRemoteAddr = socks[i].remoteIpNet;
        row.dwRemotePort = hostToNet16(socks[i].remotePortHost);
    }
    *pdwSize = needed;
    return ERROR_SUCCESS_VAL;
}

__declspec(dllexport) uint32_t GetTcpTable2(
    MibTcpTable2Win* pTcpTable,
    uint32_t* pdwSize,
    int32_t /*bOrder*/
) noexcept {
    if (!pdwSize) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaAfdSocketEntry socks[32]{};
    uint32_t count = 32u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_SOCKETS, socks, &count) != 0ULL) {
        return ERROR_NO_DATA_VAL;
    }

    uint32_t tcpCount = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (socks[i].sockType == micant::abi::MICA_SOCK_STREAM) ++tcpCount;
    }

    uint32_t needed = static_cast<uint32_t>(sizeof(uint32_t) + tcpCount * sizeof(MibTcpRow2Win));
    if (needed < sizeof(MibTcpTable2Win)) needed = sizeof(MibTcpTable2Win);
    if (!pTcpTable || *pdwSize < needed) {
        *pdwSize = needed;
        return ERROR_INSUFFICIENT_BUFFER_VAL;
    }

    pTcpTable->dwNumEntries = tcpCount;
    uint32_t outIdx = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (socks[i].sockType != micant::abi::MICA_SOCK_STREAM) continue;
        auto& row = pTcpTable->table[outIdx++];
        row.dwState        = mapAfdStateToMibTcp(socks[i].state);
        row.dwLocalAddr    = socks[i].localIpNet;
        row.dwLocalPort    = hostToNet16(socks[i].localPortHost);
        row.dwRemoteAddr   = socks[i].remoteIpNet;
        row.dwRemotePort   = hostToNet16(socks[i].remotePortHost);
        row.dwOwningPid    = socks[i].ownerPid;
        row.dwOffloadState = 0u;
    }
    *pdwSize = needed;
    return ERROR_SUCCESS_VAL;
}

// ============================================================================
// 6. GetBestInterface & GetNetworkParams
// ============================================================================
__declspec(dllexport) uint32_t GetBestInterface(uint32_t dwDestAddr, uint32_t* pdwBestIfIndex) noexcept {
    if (!pdwBestIfIndex) return ERROR_INVALID_PARAMETER_VAL;

    micant::abi::MicaNdisAdapterInfo raw[8]{};
    uint32_t count = 8u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_ADAPTERS, raw, &count) != 0ULL || count == 0u) {
        return ERROR_NO_DATA_VAL;
    }

    const bool isLoopDest = ((dwDestAddr & 0xFFu) == 127u) || (dwDestAddr == 0u);
    for (uint32_t i = 0u; i < count; ++i) {
        if (isLoopDest && raw[i].mediaType == 1u) {
            *pdwBestIfIndex = raw[i].ifIndex;
            return ERROR_SUCCESS_VAL;
        }
        if (!isLoopDest && raw[i].mediaType != 1u) {
            *pdwBestIfIndex = raw[i].ifIndex;
            return ERROR_SUCCESS_VAL;
        }
    }
    *pdwBestIfIndex = raw[0].ifIndex;
    return ERROR_SUCCESS_VAL;
}

__declspec(dllexport) uint32_t GetNetworkParams(FixedInfoWin* pFixedInfo, uint32_t* pOutBufLen) noexcept {
    if (!pOutBufLen) return ERROR_INVALID_PARAMETER_VAL;
    if (!pFixedInfo || *pOutBufLen < sizeof(FixedInfoWin)) {
        *pOutBufLen = sizeof(FixedInfoWin);
        return ERROR_BUFFER_OVERFLOW_VAL;
    }

    memset(pFixedInfo, 0, sizeof(FixedInfoWin));
    copyAscii(pFixedInfo->HostName, sizeof(pFixedInfo->HostName), "MicaNT");
    copyAscii(pFixedInfo->DomainName, sizeof(pFixedInfo->DomainName), "micant.local");
    pFixedInfo->NodeType         = 8u; // HYBRID_NODETYPE
    pFixedInfo->EnableDns        = 1u;
    pFixedInfo->CurrentDnsServer = &pFixedInfo->DnsServerList;

    uint32_t dnsNet = 0x0302000Au; // 10.0.2.3 fallback
    micant::abi::MicaNdisAdapterInfo raw[8]{};
    uint32_t count = 8u;
    if (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_ADAPTERS, raw, &count) == 0ULL) {
        for (uint32_t i = 0u; i < count; ++i) {
            if (raw[i].dnsNet != 0u) { dnsNet = raw[i].dnsNet; break; }
        }
    }
    formatIpv4(dnsNet, pFixedInfo->DnsServerList.IpAddress, sizeof(pFixedInfo->DnsServerList.IpAddress));
    *pOutBufLen = sizeof(FixedInfoWin);
    return ERROR_SUCCESS_VAL;
}

// ============================================================================
// 7. ICMP Echo API (IcmpCreateFile / IcmpSendEcho / IcmpCloseHandle)
// ============================================================================
static constexpr uintptr_t MICA_ICMP_HANDLE_SENTINEL = 0x49434D50ULL; // 'ICMP'

__declspec(dllexport) void* IcmpCreateFile() noexcept {
    SetTebLastError(0u);
    return reinterpret_cast<void*>(MICA_ICMP_HANDLE_SENTINEL);
}

__declspec(dllexport) int32_t IcmpCloseHandle(void* IcmpHandle) noexcept {
    if (reinterpret_cast<uintptr_t>(IcmpHandle) != MICA_ICMP_HANDLE_SENTINEL) {
        SetTebLastError(6u); // ERROR_INVALID_HANDLE
        return 0;
    }
    SetTebLastError(0u);
    return 1;
}

__declspec(dllexport) uint32_t IcmpSendEcho(
    void* IcmpHandle,
    uint32_t DestinationAddress,
    void* RequestData,
    uint16_t RequestSize,
    void* /*RequestOptions*/,
    void* ReplyBuffer,
    uint32_t ReplySize,
    uint32_t /*Timeout*/
) noexcept {
    if (reinterpret_cast<uintptr_t>(IcmpHandle) != MICA_ICMP_HANDLE_SENTINEL || !ReplyBuffer ||
        ReplySize < sizeof(IcmpEchoReplyWin) + RequestSize) {
        SetTebLastError(ERROR_INVALID_PARAMETER_VAL);
        return 0u;
    }

    micant::abi::MicaNetPingReply ping{};
    if (NtNetLoopbackIcmpMica(DestinationAddress, &ping) != 0ULL) {
        SetTebLastError(11010u); // IP_REQ_TIMED_OUT
        return 0u;
    }

    auto* rep = static_cast<IcmpEchoReplyWin*>(ReplyBuffer);
    memset(rep, 0, sizeof(IcmpEchoReplyWin));
    rep->Address       = ping.replyIpNet ? ping.replyIpNet : DestinationAddress;
    rep->Status        = 0u; // IP_SUCCESS
    rep->RoundTripTime = ping.rttUs / 1000u;
    rep->DataSize      = RequestSize;
    rep->Options.Ttl   = static_cast<uint8_t>(ping.ttl ? ping.ttl : 128u);
    auto* dataDst      = reinterpret_cast<uint8_t*>(rep) + sizeof(IcmpEchoReplyWin);
    if (RequestData && RequestSize > 0u) {
        memcpy(dataDst, RequestData, RequestSize);
        rep->Data = dataDst;
    } else {
        rep->Data = nullptr;
    }
    SetTebLastError(0u);
    return 1u;
}

} // extern "C"
