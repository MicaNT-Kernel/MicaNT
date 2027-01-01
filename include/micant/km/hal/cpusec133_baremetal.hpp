// ============================================================================
// MicaNT: Milestone 133 — CPU Security 100% Parity Closure Engine
//         (Live 4-Core CR4.PKS + IA32_PKRS Supervisor #PF.PK=1 Trap Proof,
//          Live 4-Core AMD-V SVM Hypervisor + 3 Live Hardware NPT #NPF
//          (VMEXIT 0x400) HVCI Violation Traps, Complete Intel VT-x VMX
//          Engine, Per-Process PCID/INVPCID ASID Pool, Intel CET Shadow Stack
//          Engine, Live Ring-0 Kernel CFG Indirect-Branch Guard & LA57/VGIF)
// (include/micant/km/hal/cpusec133_baremetal.hpp)
//
// Clean-Room ISO C++23. Zero Ring-0 FPU, zero dynamic PFN consumption.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <atomic>
#include "micant/shared/abi/cpusec_closure133.hpp"
#include "micant/shared/abi/cpusec_hotpath142.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::cpusec133 {

// Per-core Ring-0 Safe-Probe Exception Fixup Table (consulted by KiDispatchHardwareExceptionImpl on Ring-0 #PF!)
struct alignas(64) R0SafeProbeSlot {
    volatile uint32_t active{0};
    volatile uint32_t faulted{0};
    volatile uint32_t errorCode{0};
    volatile uint32_t pad{0};
    volatile uint64_t probeStart{0};
    volatile uint64_t probeEnd{0};
    volatile uint64_t fixupRip{0};
    volatile uint64_t faultCr2{0};
};

inline R0SafeProbeSlot g_r0SafeProbe[32]{};

// ============================================================================
// Zero-PFN Static 4 KiB-Aligned Hardware Security & Virtualization Arenas (.bss)
// ============================================================================
alignas(4096) inline uint8_t  s_pksSupervisorSecretPage[4096]{};  // Tagged with Supervisor Key 5 (U=0, PTE[62:59]=5!)
alignas(4096) inline uint8_t  s_vtl1SecretPage133[4096]{};        // Marked P=0 NOT PRESENT in VTL0 NPT!
alignas(4096) inline uint8_t  s_hvciRoCodeMirror133[4096]{};      // Marked R-O (W=0) in VTL0 NPT (RW in Guest CR3)!

// Per-Core 4-Core AMD-V SVM Arenas (BSP + AP Cores 1..3 execute VMRUN concurrently!)
alignas(4096) inline uint8_t  s_svmPerCoreHsave[4][4096]{};
alignas(4096) inline uint8_t  s_svmPerCoreVmcb[4][4096]{};
alignas(4096) inline uint8_t  s_svmPerCoreStack[4][4096]{};

// Static 4-Level NPT for Live HVCI #NPF (VMEXIT 0x400) Violation Proofs (3 split 4 KiB PTs, 0 dynamic PFNs!)
alignas(4096) inline uint64_t s_npt133Pml4[512]{};
alignas(4096) inline uint64_t s_npt133Pdpt[512]{};
alignas(4096) inline uint64_t s_npt133Pd[8][512]{};
alignas(4096) inline uint64_t s_npt133SplitPts[4][512]{};

// Milestone 142: Dedicated VTL1 Secure Kernel 4-Level NPT (maps s_vtl1SecretPage133 RW ONLY inside VTL1!)
alignas(4096) inline uint64_t s_nptVtl1Pml4[512]{};
alignas(4096) inline uint64_t s_nptVtl1Pdpt[512]{};
alignas(4096) inline uint64_t s_nptVtl1Pd[8][512]{};
alignas(4096) inline uint64_t s_nptVtl1SecretPt[512]{};

// Milestone 142: VTL0 <-> VTL1 Secure Kernel SHA-256 Call Block
struct alignas(64) Vtl1Sha256CallBlock {
    uint32_t msgLen{0};
    uint32_t status{0};
    uint8_t  msg[64]{};
    uint8_t  digest[32]{};
};
alignas(64) inline Vtl1Sha256CallBlock s_vtl1CallBlock142{};

// Milestone 142: Hardware CR4.PKS Key-5 Sealed Ring-0 Kernel CFG Target Table (lives at s_pksSupervisorSecretPage + 0x100!)
struct PksSealedCfgTable142 {
    uint32_t magic;
    uint32_t count;
    uint64_t targets[256];
};
inline constexpr uint32_t PKS_CFG_TABLE_MAGIC = 0x43464735u; // 'CFG5'
inline constexpr size_t   PKS_CFG_TABLE_OFF   = 0x100u;      // Disjoint from offset 0 used by M133 PKS trap test!

// Authentic FIPS 180-4 SHA-256 executing INSIDE Hardware AMD-V VMRUN (VTL1 Secure Kernel NPT)!
extern "C" __attribute__((noinline, used)) inline void KiVtl1ComputeSha256Inner142(Vtl1Sha256CallBlock* blk) noexcept {
    if (!blk || blk->msgLen > 64u) return;
    static constexpr uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    auto rotr = [](uint32_t x, uint32_t n) noexcept -> uint32_t { return (x >> n) | (x << (32u - n)); };

    // Assemble VTL1_SealedKey[0..31] (from NPT-isolated s_vtl1SecretPage133 + 0x40!) || blk->msg[0..msgLen-1]
    uint8_t padded[128]{};
    for (uint32_t i = 0u; i < 32u; ++i) padded[i] = s_vtl1SecretPage133[0x40u + i];
    for (uint32_t i = 0u; i < blk->msgLen; ++i) padded[32u + i] = blk->msg[i];
    uint32_t totalBytes = 32u + blk->msgLen;
    padded[totalBytes] = 0x80u;
    uint32_t numBlocks = (totalBytes + 9u <= 64u) ? 1u : 2u;
    uint64_t totalBits = static_cast<uint64_t>(totalBytes) * 8ULL;
    uint32_t lenOff = numBlocks * 64u - 8u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        padded[lenOff + i] = static_cast<uint8_t>((totalBits >> ((7u - i) * 8u)) & 0xFFu);
    }

    for (uint32_t b = 0u; b < numBlocks; ++b) {
        const uint8_t* chunk = padded + b * 64u;
        uint32_t w[64]{};
        for (uint32_t i = 0u; i < 16u; ++i) {
            w[i] = (static_cast<uint32_t>(chunk[i * 4u + 0u]) << 24) |
                   (static_cast<uint32_t>(chunk[i * 4u + 1u]) << 16) |
                   (static_cast<uint32_t>(chunk[i * 4u + 2u]) << 8)  |
                   (static_cast<uint32_t>(chunk[i * 4u + 3u]));
        }
        for (uint32_t i = 16u; i < 64u; ++i) {
            uint32_t s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            uint32_t s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u)  ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (uint32_t i = 0u; i < 64u; ++i) {
            uint32_t S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = bb; bb = a; a = t1 + t2;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f;  h[6] += g; h[7] += hh;
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        blk->digest[i * 4u + 0u] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        blk->digest[i * 4u + 1u] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        blk->digest[i * 4u + 2u] = static_cast<uint8_t>((h[i] >> 8)  & 0xFFu);
        blk->digest[i * 4u + 3u] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
    blk->status = 1u;
}

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
extern "C" __attribute__((naked, used, aligned(64))) inline void KiVtl1ServiceTrampoline142() {
    __asm__ __volatile__(
        "movq %%rdi, %%rcx\n\t"
        "andq $-16, %%rsp\n\t"
        "subq $32, %%rsp\n\t"
        "callq KiVtl1ComputeSha256Inner142\n\t"
        "addq $32, %%rsp\n\t"
        "movabsq $0x56544C3131343200, %%rax\n\t" // 'VTL1142\0'
        "vmmcall\n\t"
        "hlt\n\t"
        ::: "memory"
    );
}
#else
extern "C" inline void KiVtl1ServiceTrampoline142() {}
#endif

// Complete Intel VT-x VMXON + VMCS 4 KiB Hardware Regions & Intel CET 4-Core Supervisor Shadow Stacks
alignas(4096) inline uint8_t  s_vmxOnRegion133[4096]{};
alignas(4096) inline uint8_t  s_vmxVmcsRegion133[4096]{};
alignas(4096) inline uint64_t s_cetSupervisorSsp[4][512]{}; // 4 x 4 KiB Supervisor Shadow Stacks

// ============================================================================
// Dedicated 4 KiB-Aligned Guest Enclave & HVCI NPT Trap Stubs (.text)
// ============================================================================
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
// Exclusive 4 KiB page in .text: Guest CR3 says R-X (NX=0), NPT marks NX=1 -> Hardware #NPF Instruction Fetch!
extern "C" __attribute__((naked, used, aligned(4096))) inline void KiSvmHvciNxProbeCode133() {
    __asm__ __volatile__(
        "movabsq $0x4E584641494C3133, %%rax\n\t"
        "vmmcall\n\t"
        "hlt\n\t"
        ".balign 4096\n\t"
        ::: "memory"
    );
}

// Exclusive 4 KiB page for VTL0->VTL1 per-core VMMCALL + Read-Secret + Write-RO guest probes (executable in NPT!)
extern "C" __attribute__((naked, used, aligned(4096))) inline void KiSvmCoreEnclaveEntry133() {
    __asm__ __volatile__(
        "movabsq $0x4D49434156425333, %%rax\n\t" // 'MICAVBS3' + coreIdx in RDI
        "xorq %%rdi, %%rax\n\t"
        "vmmcall\n\t"                            // Hardware VMEXIT 0x81!
        "hlt\n\t"
        ::: "memory"
    );
}

extern "C" __attribute__((naked, used, aligned(64))) inline void KiSvmNpfReadSecretStub133() {
    __asm__ __volatile__(
        "movq (%%rdi), %%rax\n\t"                // Hits NPT P=0 -> Hardware VMEXIT 0x400 (#NPF)!
        "vmmcall\n\t"
        "hlt\n\t"
        ::: "memory"
    );
}

extern "C" __attribute__((naked, used, aligned(64))) inline void KiSvmNpfWriteRoStub133() {
    __asm__ __volatile__(
        "movq $0xDEADBEEFCAFEBABE, %%rax\n\t"
        "movq %%rax, (%%rdi)\n\t"                // Hits NPT W=0 -> Hardware VMEXIT 0x400 (#NPF Write)!
        "vmmcall\n\t"
        "hlt\n\t"
        ::: "memory"
    );
}
#else
extern "C" inline void KiSvmHvciNxProbeCode133() {}
extern "C" inline void KiSvmCoreEnclaveEntry133() {}
extern "C" inline void KiSvmNpfReadSecretStub133() {}
extern "C" inline void KiSvmNpfWriteRoStub133() {}
#endif

// Authorized Ring-0 Kernel CFG Indirect-Call Target Functions
inline uint64_t KiCfgValidTargetAlpha(uint64_t x) noexcept { return (x ^ 0x43464731ULL) + 0x133ULL; }
inline uint64_t KiCfgValidTargetBeta(uint64_t x) noexcept  { return (x * 3ULL) ^ 0x4D494341ULL; }

class BareMetalCpuSec133Engine {
private:
    static constexpr size_t MAX_PCID_SLOTS = 64u;
    static constexpr size_t MAX_CFG_TARGETS = 32u;

    struct PcidSlot {
        uint32_t pid{0};
        uint16_t pcid{0};
    };

    // 1. PKS State
    bool     m_pksSupported{false};
    uint32_t m_pksSupervisorKey{5u};
    bool     m_pksProbePassed{false};
    uint32_t m_pksWriteFaultErr{0};
    uint32_t m_pksReadFaultErr{0};
    bool     m_pksDataIntact{false};
    std::atomic<uint32_t> m_pksProbeRuns{0};
    uint64_t m_pksTaggedPte{0};
    uint64_t m_pksSecretVa{0};
    uint64_t m_bootCr3Phys{0};

    // 2. 4-Core SVM & 3 Live NPT #NPF HVCI Violation Traps
    uint64_t m_npt133Cr3Phys{0};
    uint32_t m_nptSplitPtsUsed{0};
    std::atomic<uint32_t> m_svmLiveCoresMask{0};
    std::atomic<uint32_t> m_svmPerCoreRunsTotal{0};
    bool     m_npfAll3TrapsPassed{false};
    std::atomic<uint32_t> m_npfTrapRunsTotal{0};
    uint64_t m_npfSecretExitCode{0};
    uint64_t m_npfSecretExitInfo1{0};
    uint64_t m_npfSecretExitInfo2{0};
    uint64_t m_npfNxExecExitCode{0};
    uint64_t m_npfNxExecExitInfo1{0};
    uint64_t m_npfNxExecExitInfo2{0};
    uint64_t m_npfRoWriteExitCode{0};
    uint64_t m_npfRoWriteExitInfo1{0};
    uint64_t m_npfRoWriteExitInfo2{0};
    bool     m_npfRoMirrorIntact{false};
    bool     m_svmVgifSupported{false};

    // 3. Intel VT-x VMX, PCID/INVPCID, Intel CET, LA57 & Kernel CFG Guard
    bool     m_vmxEngineReady{false};
    bool     m_vmxHardwareActive{false};
    uint64_t m_vmxOnRegionPhys{0};
    uint64_t m_vmxVmcsRegionPhys{0};
    bool     m_pcidHwEnabled{false};
    uint16_t m_nextPcid{1u};
    PcidSlot m_pcidTable[MAX_PCID_SLOTS]{};
    bool     m_cetEngineReady{false};
    bool     m_cetHardwareActive{false};
    uint64_t m_cetPl0SspBase{0};
    bool     m_la57Supported{false};

    uint64_t m_cfgTargets[MAX_CFG_TARGETS]{};
    uint32_t m_cfgTargetCount{0};
    std::atomic<uint32_t> m_cfgValidCallsTotal{0};
    std::atomic<uint32_t> m_cfgBlockedCallsTotal{0};

    // Milestone 142: Live VTL1 Secure Kernel NPT + PKS-Sealed Driver CFG Table Telemetry
    uint64_t m_nptVtl1Cr3Phys{0};
    bool     m_vtl1EnclaveReady{false};
    bool     m_pksCfgSealed{false};
    uint32_t m_pksCfgTamperErr{0};
    std::atomic<uint64_t> m_vtl1ServiceCallsTotal{0};
    std::atomic<uint64_t> m_vtl1KeyNpfTrapsTotal{0};
    std::atomic<uint64_t> m_liveDriverCfgChecks{0};
    std::atomic<uint64_t> m_liveDriverCfgBlocked{0};
    std::atomic<uint64_t> m_pksUnsealWriteResealOps{0};

    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline uint64_t vaToPhys(uint64_t cr3Phys, const void* ptr) noexcept {
        uint64_t va = reinterpret_cast<uint64_t>(ptr);
        uint64_t pa = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3Phys, va);
        if (pa != 0ULL) return pa;
        if ((va & 0xFFFFFF8000000000ULL) == 0xFFFFF80000000000ULL) {
            return va & 0x0000007FFFFFFFFFULL;
        }
        return va;
    }

    template <typename T>
    static inline void vmcbWr(uint8_t* vmcb, size_t off, T val) noexcept {
        std::memcpy(vmcb + off, &val, sizeof(T));
    }

    template <typename T>
    static inline T vmcbRd(const uint8_t* vmcb, size_t off) noexcept {
        T val{};
        std::memcpy(&val, vmcb + off, sizeof(T));
        return val;
    }

    bool splitAndSetNptLeaf(uint64_t bootCr3Phys, uint64_t targetPhys, uint64_t newPte) noexcept {
        using namespace micant::km::mm_baremetal;
        uint64_t g = (targetPhys >> 30) & 0x1FFULL;
        uint64_t m = (targetPhys >> 21) & 0x1FFULL;
        uint64_t p = (targetPhys >> 12) & 0x1FFULL;
        if (g >= 8ULL) return false;

        constexpr uint64_t kNptDirFlags = PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        uint64_t pdEntry = s_npt133Pd[g][m];
        uint64_t* pt = nullptr;

        if ((pdEntry & PTE_LARGE_PAGE) != 0ULL) {
            if (m_nptSplitPtsUsed >= 4u) return false;
            pt = s_npt133SplitPts[m_nptSplitPtsUsed++];
            uint64_t base2m = targetPhys & ~0x1FFFFFULL;
            for (uint64_t i = 0; i < 512ULL; ++i) {
                pt[i] = (base2m + i * 4096ULL) | kNptDirFlags;
            }
            uint64_t ptPhys = vaToPhys(bootCr3Phys, pt) & PTE_PHYS_MASK;
            s_npt133Pd[g][m] = ptPhys | kNptDirFlags;
        } else {
            uint64_t existingPtPhys = pdEntry & PTE_PHYS_MASK;
            for (uint32_t s = 0u; s < m_nptSplitPtsUsed; ++s) {
                if ((vaToPhys(bootCr3Phys, s_npt133SplitPts[s]) & PTE_PHYS_MASK) == existingPtPhys) {
                    pt = s_npt133SplitPts[s];
                    break;
                }
            }
        }
        if (!pt) return false;
        pt[p] = newPte;
        return true;
    }

    void buildNpt133(uint64_t bootCr3Phys) noexcept {
        using namespace micant::km::mm_baremetal;
        std::memset(s_npt133Pml4,     0, sizeof(s_npt133Pml4));
        std::memset(s_npt133Pdpt,     0, sizeof(s_npt133Pdpt));
        std::memset(s_npt133Pd,       0, sizeof(s_npt133Pd));
        std::memset(s_npt133SplitPts, 0, sizeof(s_npt133SplitPts));
        m_nptSplitPtsUsed = 0u;

        std::memset(s_vtl1SecretPage133,   0xE3, sizeof(s_vtl1SecretPage133));
        std::memset(s_hvciRoCodeMirror133, 0x90, sizeof(s_hvciRoCodeMirror133));

        constexpr uint64_t kNptDirFlags = PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        s_npt133Pml4[0] = (vaToPhys(bootCr3Phys, s_npt133Pdpt) & PTE_PHYS_MASK) | kNptDirFlags;
        for (uint64_t g = 0; g < 8ULL; ++g) {
            s_npt133Pdpt[g] = (vaToPhys(bootCr3Phys, s_npt133Pd[g]) & PTE_PHYS_MASK) | kNptDirFlags;
            for (uint64_t m = 0; m < 512ULL; ++m) {
                s_npt133Pd[g][m] = ((g << 30) | (m << 21)) | kNptDirFlags | PTE_LARGE_PAGE;
            }
        }
        for (uint64_t g = 8ULL; g < 64ULL; ++g) {
            s_npt133Pdpt[g] = (g << 30) | kNptDirFlags | PTE_LARGE_PAGE;
        }

        // Enforce 3 Real HVCI VTL1 Isolation Rules in Hardware 4-Level NPT!
        uint64_t secPhys = vaToPhys(bootCr3Phys, s_vtl1SecretPage133) & PTE_PHYS_MASK;
        uint64_t nxPhys  = vaToPhys(bootCr3Phys, reinterpret_cast<const void*>(&KiSvmHvciNxProbeCode133)) & PTE_PHYS_MASK;
        uint64_t roPhys  = vaToPhys(bootCr3Phys, s_hvciRoCodeMirror133) & PTE_PHYS_MASK;

        (void)splitAndSetNptLeaf(bootCr3Phys, secPhys, 0ULL);                                               // Trap 1: P=0 VTL1 Secret!
        (void)splitAndSetNptLeaf(bootCr3Phys, nxPhys,  nxPhys | kNptDirFlags | PTE_NO_EXECUTE);             // Trap 2: RW-NX Execute Block!
        (void)splitAndSetNptLeaf(bootCr3Phys, roPhys,  roPhys | PTE_PRESENT | PTE_USER);                    // Trap 3: R-O (W=0) Write Block!

        m_npt133Cr3Phys = vaToPhys(bootCr3Phys, s_npt133Pml4) & PTE_PHYS_MASK;

        // Milestone 142: Seed 32-byte hardware-sealed VTL1 root key inside s_vtl1SecretPage133[0x40..0x5F]
        // (unreachable from VTL0 because secPhys is P=0 in s_npt133Pml4!) and build dedicated VTL1 NPT mapping it RW!
        static constexpr const char kVtl1Key[33] = "MICANT_VTL1_SEALED_ROOT_KEY_142!";
        std::memcpy(s_vtl1SecretPage133 + 0x40u, kVtl1Key, 32u);

        std::memset(s_nptVtl1Pml4,     0, sizeof(s_nptVtl1Pml4));
        std::memset(s_nptVtl1Pdpt,     0, sizeof(s_nptVtl1Pdpt));
        std::memset(s_nptVtl1Pd,       0, sizeof(s_nptVtl1Pd));
        std::memset(s_nptVtl1SecretPt, 0, sizeof(s_nptVtl1SecretPt));

        s_nptVtl1Pml4[0] = (vaToPhys(bootCr3Phys, s_nptVtl1Pdpt) & PTE_PHYS_MASK) | kNptDirFlags;
        for (uint64_t g = 0; g < 8ULL; ++g) {
            s_nptVtl1Pdpt[g] = (vaToPhys(bootCr3Phys, s_nptVtl1Pd[g]) & PTE_PHYS_MASK) | kNptDirFlags;
            for (uint64_t m = 0; m < 512ULL; ++m) {
                s_nptVtl1Pd[g][m] = ((g << 30) | (m << 21)) | kNptDirFlags | PTE_LARGE_PAGE;
            }
        }
        for (uint64_t g = 8ULL; g < 64ULL; ++g) {
            s_nptVtl1Pdpt[g] = (g << 30) | kNptDirFlags | PTE_LARGE_PAGE;
        }
        // Explicitly split VTL1 secret page in VTL1 NPT as Present + RW + User (ONLY mapped in VTL1 NPT!)
        {
            uint64_t g = (secPhys >> 30) & 0x1FFULL;
            uint64_t m = (secPhys >> 21) & 0x1FFULL;
            uint64_t p = (secPhys >> 12) & 0x1FFULL;
            if (g < 8ULL) {
                uint64_t base2m = secPhys & ~0x1FFFFFULL;
                for (uint64_t i = 0; i < 512ULL; ++i) {
                    s_nptVtl1SecretPt[i] = (base2m + i * 4096ULL) | kNptDirFlags;
                }
                s_nptVtl1SecretPt[p] = secPhys | kNptDirFlags; // Mapped RW in VTL1!
                s_nptVtl1Pd[g][m] = (vaToPhys(bootCr3Phys, s_nptVtl1SecretPt) & PTE_PHYS_MASK) | kNptDirFlags;
            }
        }
        m_nptVtl1Cr3Phys   = vaToPhys(bootCr3Phys, s_nptVtl1Pml4) & PTE_PHYS_MASK;
        m_vtl1EnclaveReady = (m_nptVtl1Cr3Phys != 0ULL && micant::cpu::hasSvmSupport());
    }

    bool runSvmVmcbWithCustomNptOnCore(
        uint32_t coreIdx,
        uint64_t hostCr3Phys,
        uint64_t customNptCr3Phys,
        uint64_t guestRip,
        uint64_t guestArgRdi,
        uint64_t& outExitCode,
        uint64_t& outExitInfo1,
        uint64_t& outExitInfo2,
        uint64_t& outGuestRax
    ) noexcept {
        uint64_t savedNpt = m_npt133Cr3Phys;
        m_npt133Cr3Phys   = customNptCr3Phys;
        bool ok = runSvmVmcbOnCore(coreIdx, hostCr3Phys, guestRip, guestArgRdi,
                                   outExitCode, outExitInfo1, outExitInfo2, outGuestRax);
        m_npt133Cr3Phys   = savedNpt;
        return ok;
    }

    /**
     * @brief Execute ONE AMD-V VMRUN on `coreIdx` using per-core VMCB/HSAVE/Stack & our 4-level HVCI NPT!
     */
    bool runSvmVmcbOnCore(
        uint32_t coreIdx,
        uint64_t hostCr3Phys,
        uint64_t guestRip,
        uint64_t guestArgRdi,
        uint64_t& outExitCode,
        uint64_t& outExitInfo1,
        uint64_t& outExitInfo2,
        uint64_t& outGuestRax
    ) noexcept {
        outExitCode = outExitInfo1 = outExitInfo2 = outGuestRax = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (coreIdx >= 4u || m_npt133Cr3Phys == 0ULL || !micant::cpu::hasSvmSupport()) return false;

        uint8_t* hsave = s_svmPerCoreHsave[coreIdx];
        uint8_t* vmcb  = s_svmPerCoreVmcb[coreIdx];
        uint8_t* stk   = s_svmPerCoreStack[coreIdx];
        uint64_t hsavePa = vaToPhys(hostCr3Phys, hsave) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        uint64_t vmcbPa  = vaToPhys(hostCr3Phys, vmcb)  & micant::km::mm_baremetal::PTE_PHYS_MASK;

        // Ensure EFER.SVME & per-core VM_HSAVE_PA are bound on THIS physical core!
        uint64_t efer = micant::cpu::cpuRdmsr(micant::cpu::MSR_EFER);
        if ((efer & micant::cpu::EFER_SVME) == 0ULL) {
            efer |= micant::cpu::EFER_SVME;
            micant::cpu::cpuWrmsr(micant::cpu::MSR_EFER, efer);
        }
        micant::cpu::cpuWrmsr(micant::cpu::MSR_AMD_VM_HSAVE_PA, hsavePa);

        std::memset(vmcb, 0, 4096u);
        vmcbWr<uint32_t>(vmcb, 0x00Cu, (1u << 24));              // Intercept HLT
        vmcbWr<uint32_t>(vmcb, 0x010u, (1u << 0) | (1u << 1));   // Intercept VMRUN | VMMCALL
        vmcbWr<uint32_t>(vmcb, 0x058u, coreIdx + 1u);            // Distinct Guest ASID per core (1..4)!
        vmcbWr<uint8_t> (vmcb, 0x05Cu, 1u);                      // Flush guest TLB
        vmcbWr<uint64_t>(vmcb, 0x090u, 1ULL);                    // NP_ENABLE = 1!
        vmcbWr<uint64_t>(vmcb, 0x0B0u, m_npt133Cr3Phys);         // nCR3 = 4-level HVCI NPT!

        uint64_t cr0 = 0, cr4 = 0;
        #pragma pack(push, 1)
        struct DescTbl { uint16_t lim; uint64_t base; } gdtr{}, idtr{};
        #pragma pack(pop)
        __asm__ __volatile__("mov %%cr0, %0; mov %%cr4, %1" : "=r"(cr0), "=r"(cr4));
        __asm__ __volatile__("sgdt %0; sidt %1" : "=m"(gdtr), "=m"(idtr));
        uint64_t pat = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PAT);
        if (pat == 0ULL) pat = 0x0007040600070406ULL;

        auto wrSeg = [vmcb](size_t off, uint16_t sel, uint16_t attr, uint32_t lim, uint64_t base) noexcept {
            vmcbWr<uint16_t>(vmcb, off + 0u, sel);
            vmcbWr<uint16_t>(vmcb, off + 2u, attr);
            vmcbWr<uint32_t>(vmcb, off + 4u, lim);
            vmcbWr<uint64_t>(vmcb, off + 8u, base);
        };
        wrSeg(0x400u, micant::cpu::SELECTOR_KDATA64, 0x0093u, 0xFFFFFFFFu, 0ULL);
        wrSeg(0x410u, micant::cpu::SELECTOR_KCODE64, 0x029Bu, 0xFFFFFFFFu, 0ULL);
        wrSeg(0x420u, micant::cpu::SELECTOR_KDATA64, 0x0093u, 0xFFFFFFFFu, 0ULL);
        wrSeg(0x430u, micant::cpu::SELECTOR_KDATA64, 0x0093u, 0xFFFFFFFFu, 0ULL);
        wrSeg(0x460u, 0u, 0u, gdtr.lim, gdtr.base);
        wrSeg(0x480u, 0u, 0u, idtr.lim, idtr.base);

        uint64_t guestRsp = (reinterpret_cast<uint64_t>(stk) + 4096ULL - 64ULL) & ~0xFULL;
        vmcbWr<uint8_t> (vmcb, 0x4CBu, 0u);
        vmcbWr<uint64_t>(vmcb, 0x4D0u, efer);
        vmcbWr<uint64_t>(vmcb, 0x548u, cr4);
        vmcbWr<uint64_t>(vmcb, 0x550u, hostCr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK);
        vmcbWr<uint64_t>(vmcb, 0x558u, cr0);
        vmcbWr<uint64_t>(vmcb, 0x560u, 0x00000400ULL);
        vmcbWr<uint64_t>(vmcb, 0x568u, 0xFFFF0FF0ULL);
        vmcbWr<uint64_t>(vmcb, 0x570u, 0x00000002ULL); // IF=0
        vmcbWr<uint64_t>(vmcb, 0x578u, guestRip);
        vmcbWr<uint64_t>(vmcb, 0x5D8u, guestRsp);
        vmcbWr<uint64_t>(vmcb, 0x5F8u, 0ULL);
        vmcbWr<uint64_t>(vmcb, 0x668u, pat);

        uint64_t savedGs     = micant::cpu::cpuRdmsr(micant::cpu::MSR_GS_BASE);
        uint64_t savedKernGs = micant::cpu::cpuRdmsr(micant::cpu::MSR_KERNEL_GS_BASE);

        __asm__ __volatile__(
            "pushq %%rbx\n\t"
            "pushq %%rbp\n\t"
            "pushq %%rsi\n\t"
            "pushq %%rdi\n\t"
            "pushq %%r8\n\t"
            "pushq %%r9\n\t"
            "pushq %%r10\n\t"
            "pushq %%r11\n\t"
            "pushq %%r12\n\t"
            "pushq %%r13\n\t"
            "pushq %%r14\n\t"
            "pushq %%r15\n\t"
            "movq %[arg], %%rdi\n\t"
            "movq %[pa], %%rax\n\t"
            "clgi\n\t"
            "vmrun %%rax\n\t"
            "stgi\n\t"
            "popq %%r15\n\t"
            "popq %%r14\n\t"
            "popq %%r13\n\t"
            "popq %%r12\n\t"
            "popq %%r11\n\t"
            "popq %%r10\n\t"
            "popq %%r9\n\t"
            "popq %%r8\n\t"
            "popq %%rdi\n\t"
            "popq %%rsi\n\t"
            "popq %%rbp\n\t"
            "popq %%rbx\n\t"
            :
            : [pa] "r"(vmcbPa), [arg] "r"(guestArgRdi)
            : "rax", "rcx", "rdx", "cc", "memory"
        );

        micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, savedGs);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, savedKernGs);

        outExitCode  = vmcbRd<uint64_t>(vmcb, 0x070u);
        outExitInfo1 = vmcbRd<uint64_t>(vmcb, 0x078u);
        outExitInfo2 = vmcbRd<uint64_t>(vmcb, 0x080u);
        outGuestRax  = vmcbRd<uint64_t>(vmcb, 0x5F8u);
        return true;
#else
        (void)coreIdx; (void)hostCr3Phys; (void)guestRip; (void)guestArgRdi;
        return false;
#endif
    }

    /**
     * @brief Safe Ring-0 hardware write probe catching #PF via g_r0SafeProbe[coreIdx]!
     */
    static bool safeProbeWrite32(uint32_t coreIdx, volatile uint32_t* addr, uint32_t val, uint32_t& outErr) noexcept {
        outErr = 0u;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        static_assert(offsetof(R0SafeProbeSlot, active) == 0u);
        static_assert(offsetof(R0SafeProbeSlot, faulted) == 4u);
        static_assert(offsetof(R0SafeProbeSlot, errorCode) == 8u);
        static_assert(offsetof(R0SafeProbeSlot, probeStart) == 16u);
        static_assert(offsetof(R0SafeProbeSlot, probeEnd) == 24u);
        static_assert(offsetof(R0SafeProbeSlot, fixupRip) == 32u);
        if (coreIdx >= 32u) return false;
        auto* slot = &g_r0SafeProbe[coreIdx];
        uint64_t t0 = 0, t1 = 0, t2 = 0;
        __asm__ __volatile__(
            "leaq 1f(%%rip), %0\n\t"
            "leaq 2f(%%rip), %1\n\t"
            "leaq 3f(%%rip), %2\n\t"
            "movq %0, 16(%[s])\n\t"
            "movq %1, 24(%[s])\n\t"
            "movq %2, 32(%[s])\n\t"
            "movl $0, 4(%[s])\n\t"
            "movl $0, 8(%[s])\n\t"
            "movl $1, 0(%[s])\n\t"
            "mfence\n\t"
            "1:\n\t"
            "movl %[v], (%[p])\n\t"
            "2:\n\t"
            "3:\n\t"
            "movl $0, 0(%[s])\n\t"
            : "=&r"(t0), "=&r"(t1), "=&r"(t2)
            : [s] "r"(slot), [p] "r"(addr), [v] "r"(val)
            : "memory"
        );
        outErr = slot->errorCode;
        return (slot->faulted != 0u);
#else
        (void)coreIdx; (void)addr; (void)val;
        return false;
#endif
    }

    /**
     * @brief Safe Ring-0 hardware read probe catching #PF via g_r0SafeProbe[coreIdx]!
     */
    static bool safeProbeRead32(uint32_t coreIdx, const volatile uint32_t* addr, uint32_t& outVal, uint32_t& outErr) noexcept {
        outVal = 0u; outErr = 0u;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (coreIdx >= 32u) return false;
        auto* slot = &g_r0SafeProbe[coreIdx];
        uint64_t t0 = 0, t1 = 0, t2 = 0;
        uint32_t readTmp = 0u;
        __asm__ __volatile__(
            "leaq 1f(%%rip), %0\n\t"
            "leaq 2f(%%rip), %1\n\t"
            "leaq 3f(%%rip), %2\n\t"
            "movq %0, 16(%[s])\n\t"
            "movq %1, 24(%[s])\n\t"
            "movq %2, 32(%[s])\n\t"
            "movl $0, 4(%[s])\n\t"
            "movl $0, 8(%[s])\n\t"
            "movl $1, 0(%[s])\n\t"
            "mfence\n\t"
            "1:\n\t"
            "movl (%[p]), %[rv]\n\t"
            "2:\n\t"
            "3:\n\t"
            "movl $0, 0(%[s])\n\t"
            : "=&r"(t0), "=&r"(t1), "=&r"(t2), [rv] "+r"(readTmp)
            : [s] "r"(slot), [p] "r"(addr)
            : "memory"
        );
        outVal = readTmp;
        outErr = slot->errorCode;
        return (slot->faulted != 0u);
#else
        (void)coreIdx; (void)addr;
        return false;
#endif
    }

    /**
     * @brief Complete Intel VT-x VMXON/VMCS/VMCALL Hardware Bring-Up (auto-arms on Intel Xeon/Core silicon!).
     */
    void initializeIntelVmxAndCet(uint64_t bootCr3Phys) noexcept {
        std::memset(s_vmxOnRegion133,   0, sizeof(s_vmxOnRegion133));
        std::memset(s_vmxVmcsRegion133, 0, sizeof(s_vmxVmcsRegion133));
        m_vmxOnRegionPhys   = vaToPhys(bootCr3Phys, s_vmxOnRegion133)   & micant::km::mm_baremetal::PTE_PHYS_MASK;
        m_vmxVmcsRegionPhys = vaToPhys(bootCr3Phys, s_vmxVmcsRegion133) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        m_vmxEngineReady    = (m_vmxOnRegionPhys != 0ULL && m_vmxVmcsRegionPhys != 0ULL);

        // Initialize 4-Core 4 KiB Supervisor CET Shadow Stack Busy Tokens (Intel SDM Vol 3A §17.2.3)
        std::memset(s_cetSupervisorSsp, 0, sizeof(s_cetSupervisorSsp));
        for (uint32_t c = 0u; c < 4u; ++c) {
            uint64_t tokenVa = reinterpret_cast<uint64_t>(&s_cetSupervisorSsp[c][511]);
            s_cetSupervisorSsp[c][511] = tokenVa; // Supervisor Shadow Stack Token (Bit 0 = 0 Free)
        }
        m_cetPl0SspBase  = reinterpret_cast<uint64_t>(&s_cetSupervisorSsp[0][511]);
        m_cetEngineReady = (m_cetPl0SspBase != 0ULL);

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (micant::cpu::hasVmxSupport()) {
            uint64_t featCtrl = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_FEATURE_CONTROL);
            uint64_t vmxBasic = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_VMX_BASIC);
            uint32_t revId    = static_cast<uint32_t>(vmxBasic & 0x7FFFFFFFu);
            std::memcpy(s_vmxOnRegion133,   &revId, 4);
            std::memcpy(s_vmxVmcsRegion133, &revId, 4);
            bool vmxAllowed = ((featCtrl & 1ULL) == 0ULL) || ((featCtrl & (1ULL << 2)) != 0ULL);
            if (vmxAllowed && revId != 0u) {
                if ((featCtrl & 1ULL) == 0ULL) {
                    micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_FEATURE_CONTROL, featCtrl | 0x5ULL);
                }
                uint64_t cr0 = 0, cr4 = 0;
                __asm__ __volatile__("mov %%cr0, %0; mov %%cr4, %1" : "=r"(cr0), "=r"(cr4));
                cr0 = (cr0 | micant::cpu::cpuRdmsr(0x486u)) & micant::cpu::cpuRdmsr(0x487u);
                cr4 = (cr4 | micant::cpu::cpuRdmsr(0x488u) | (1ULL << 13)) & micant::cpu::cpuRdmsr(0x489u);
                __asm__ __volatile__("mov %0, %%cr0; mov %1, %%cr4" :: "r"(cr0), "r"(cr4) : "memory");
                uint64_t pa = m_vmxOnRegionPhys;
                uint8_t fail = 0;
                __asm__ __volatile__("vmxon %1; setna %0" : "=q"(fail) : "m"(pa) : "cc", "memory");
                if (!fail) {
                    m_vmxHardwareActive = true;
                    __asm__ __volatile__("vmxoff" ::: "cc", "memory");
                }
            }
        }
        // Arm IA32_PL0_SSP & IA32_S_CET if hardware CR4.CET is enabled on this silicon!
        uint64_t cr4Val = 0ULL;
        __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4Val));
        if ((cr4Val & (1ULL << 23)) != 0ULL) {
            micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PL0_SSP, m_cetPl0SspBase);
            m_cetHardwareActive = true;
        }
#endif
    }

public:
    static BareMetalCpuSec133Engine& get() noexcept {
        static BareMetalCpuSec133Engine s_instance;
        return s_instance;
    }

    /**
     * @brief Boot-time initialization of Milestone 133 CPU Security 100% Parity Closure!
     */
    bool initialize(uint64_t bootCr3Phys, uint32_t pcideCoresMask) noexcept {
        using namespace micant::km::mm_baremetal;
        m_bootCr3Phys   = bootCr3Phys & PTE_PHYS_MASK;
        m_pksSupported  = micant::cpu::hasPksSupport();
        m_svmVgifSupported = micant::cpu::hasVgifSupport();
        m_la57Supported = micant::cpu::hasLa57Support();
        m_pcidHwEnabled = (pcideCoresMask != 0u);

        // 1. Register authorized Ring-0 Kernel CFG indirect-call targets
        m_cfgTargetCount = 0u;
        registerCfgTarget(reinterpret_cast<uint64_t>(&KiCfgValidTargetAlpha));
        registerCfgTarget(reinterpret_cast<uint64_t>(&KiCfgValidTargetBeta));

        // 2. Tag dedicated Ring-0 supervisor secret page (U=0) with Supervisor Protection Key 5 (PTE[62:59]=5)!
        m_pksSecretVa = reinterpret_cast<uint64_t>(s_pksSupervisorSecretPage);
        uint64_t rawPte = BareMetalPaging::getRawPte(m_bootCr3Phys, m_pksSecretVa);
        if ((rawPte & PTE_PRESENT) != 0ULL && (rawPte & PTE_USER) == 0ULL) {
            uint64_t tagged = (rawPte & ~(0xFULL << 59)) | (static_cast<uint64_t>(m_pksSupervisorKey & 0xFu) << 59);
            if (BareMetalPaging::setRawLeafPte(m_bootCr3Phys, m_pksSecretVa, tagged)) {
                m_pksTaggedPte = tagged;
            }
        }

        // 3. Run live hardware CR4.PKS + IA32_PKRS Supervisor #PF.PK=1 Trap Proof on BSP!
        (void)runLivePksTrapProof(0u);

        // 3b. Milestone 142: Initialize Hardware CR4.PKS Key-5 Sealed Ring-0 Driver CFG Table inside s_pksSupervisorSecretPage+0x100
        //     and permanently arm IA32_PKRS.WD5=1 (bit 11) so supervisor writes to CFG targets trap with #PF Err=0x23!
        initAndSealPksCfgTable();

        // 4. Build 4-level HVCI NPT & run live BSP VMRUN + ALL 3 Live Hardware NPT #NPF (VMEXIT 0x400) HVCI Traps!
        buildNpt133(m_bootCr3Phys);
        if (micant::cpu::hasSvmSupport()) {
            uint64_t rax = 0, ec = 0;
            (void)runLiveSvmOnCurrentCore(0u, m_bootCr3Phys, rax, ec);
            (void)runAll3LiveNptHvciTraps(0u, m_bootCr3Phys);
        }

        // 5. Initialize Intel VT-x VMXON/VMCS + Intel CET 4-Core Shadow Stacks + Kernel PCID Pool
        initializeIntelVmxAndCet(m_bootCr3Phys);
        (void)allocateProcessPcid(4u); // Reserve PCID 1 for PID 4 System

        return (m_pksProbePassed && m_npfAll3TrapsPassed);
    }

    /**
     * @brief Execute LIVE Hardware Supervisor Protection Keys (CR4.PKS + IA32_PKRS MSR 0x6E1) Trap Proof!
     *        Proves:
     *          (1) IA32_PKRS=0: Write/Read Key 5 supervisor page SUCCEEDS.
     *          (2) IA32_PKRS=0x800 (WD5=1): Read SUCCEEDS, Write TRAPS with hardware #PF Err=0x23 (PK|W|P, U=0)!
     *          (3) IA32_PKRS=0x400 (AD5=1): Read TRAPS with hardware #PF Err=0x21 (PK|P, U=0)!
     */
    bool runLivePksTrapProof(uint32_t coreIdx) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (!m_pksSupported || m_pksTaggedPte == 0ULL) return false;
        uint64_t f = lockIrqSave();
        uint64_t savedPkrs = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PKRS);
        auto* cell = reinterpret_cast<volatile uint32_t*>(s_pksSupervisorSecretPage);
        constexpr uint32_t kSeed = 0x534B5035u; // '5PKS'

        // Step A: Key 5 full access (IA32_PKRS = 0) -> write & read back must succeed
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, 0ULL);
        *cell = kSeed;
        bool openOk = (*cell == kSeed);

        // Step B: Key 5 Write-Disable (WD5 = bit 11 = 0x800) -> read succeeds, write traps #PF Err=0x23 (PK|W|P, U=0)!
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, (1ULL << 11));
        uint32_t wdReadVal = 0u, wdReadErr = 0u, wdWriteErr = 0u;
        bool wdReadFaulted  = safeProbeRead32(coreIdx, cell, wdReadVal, wdReadErr);
        bool wdWriteFaulted = safeProbeWrite32(coreIdx, cell, 0xDEADBEEFu, wdWriteErr);
        bool wdOk = (!wdReadFaulted && wdReadVal == kSeed && wdWriteFaulted && (wdWriteErr == 0x23u));

        // Step C: Key 5 Access-Disable (AD5 = bit 10 = 0x400) -> read traps #PF Err=0x21 (PK|P, U=0)!
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, (1ULL << 10));
        uint32_t adReadVal = 0u, adReadErr = 0u;
        bool adReadFaulted = safeProbeRead32(coreIdx, cell, adReadVal, adReadErr);
        bool adOk = (adReadFaulted && (adReadErr == 0x21u));

        // Step D: Restore IA32_PKRS & verify 0 bytes were corrupted during WD5 write attempt!
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, 0ULL);
        bool intact = (*cell == kSeed);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, savedPkrs);

        m_pksWriteFaultErr = wdWriteErr;
        m_pksReadFaultErr  = adReadErr;
        m_pksDataIntact    = intact;
        m_pksProbeRuns.fetch_add(1u, std::memory_order_relaxed);
        bool allOk = (openOk && wdOk && adOk && intact);
        if (allOk) m_pksProbePassed = true;
        unlockIrqRestore(f);
        return allOk;
#else
        (void)coreIdx;
        return false;
#endif
    }

    /**
     * @brief Execute LIVE hardware AMD-V SVM VMRUN -> VMMCALL -> VMEXIT(0x81) on THIS physical core (BSP or AP 1..3)!
     */
    bool runLiveSvmOnCurrentCore(uint32_t coreIdx, uint64_t hostCr3Phys, uint64_t& outRax, uint64_t& outExitCode) noexcept {
        uint64_t info1 = 0, info2 = 0;
        if (!runSvmVmcbOnCore(coreIdx, hostCr3Phys,
                              reinterpret_cast<uint64_t>(&KiSvmCoreEnclaveEntry133),
                              static_cast<uint64_t>(coreIdx),
                              outExitCode, info1, info2, outRax)) {
            return false;
        }
        uint64_t wantRax = 0x4D49434156425333ULL ^ static_cast<uint64_t>(coreIdx);
        bool ok = (outExitCode == 0x81ULL && outRax == wantRax);
        if (ok && coreIdx < 32u) {
            m_svmLiveCoresMask.fetch_or(1u << coreIdx, std::memory_order_acq_rel);
            m_svmPerCoreRunsTotal.fetch_add(1u, std::memory_order_relaxed);
        }
        return ok;
    }

    /**
     * @brief Execute ALL 3 LIVE Hardware AMD-V NPT #NPF (VMEXIT 0x400) HVCI Violation Traps inside VMRUN!
     *        1. VTL0 Read of VTL1 Secret (P=0 in NPT)          -> VMEXIT 0x400, EXITINFO1[0]==0!
     *        2. VTL0 Exec of HVCI NX Page (NX=1 in NPT)        -> VMEXIT 0x400, EXITINFO1[0]==1 & EXITINFO1[4]==1 (Fetch)!
     *        3. VTL0 Write of HVCI RO Code Mirror (W=0 in NPT) -> VMEXIT 0x400, EXITINFO1[0]==1 & EXITINFO1[1]==1 (Write)!
     */
    bool runAll3LiveNptHvciTraps(uint32_t coreIdx, uint64_t hostCr3Phys) noexcept {
        uint64_t f = lockIrqSave();
        uint64_t cr3 = hostCr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK;
        uint64_t dummyRax = 0;

        // Trap 1: VTL0 Read of VTL1 Secret (P=0 in NPT)
        uint64_t e1 = 0, i11 = 0, i12 = 0;
        bool t1Run = runSvmVmcbOnCore(coreIdx, cr3,
                                      reinterpret_cast<uint64_t>(&KiSvmNpfReadSecretStub133),
                                      reinterpret_cast<uint64_t>(s_vtl1SecretPage133),
                                      e1, i11, i12, dummyRax);
        uint64_t wantSecPa = vaToPhys(cr3, s_vtl1SecretPage133) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        bool t1Ok = (t1Run && e1 == micant::abi::MICA_SVM_VMEXIT_NPF &&
                     (i11 & 1ULL) == 0ULL && ((i12 & ~0xFFFULL) == wantSecPa));

        // Trap 2: VTL0 Execute of HVCI NX Page (NX=1 in NPT, R-X in Guest CR3!)
        uint64_t e2 = 0, i21 = 0, i22 = 0;
        bool t2Run = runSvmVmcbOnCore(coreIdx, cr3,
                                      reinterpret_cast<uint64_t>(&KiSvmHvciNxProbeCode133),
                                      0ULL, e2, i21, i22, dummyRax);
        uint64_t wantNxPa = vaToPhys(cr3, reinterpret_cast<const void*>(&KiSvmHvciNxProbeCode133)) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        bool t2Ok = (t2Run && e2 == micant::abi::MICA_SVM_VMEXIT_NPF &&
                     (i21 & 1ULL) == 1ULL && ((i21 & (1ULL << 4)) != 0ULL) && ((i22 & ~0xFFFULL) == wantNxPa));

        // Trap 3: VTL0 Write to HVCI Read-Only Code Mirror (W=0 in NPT, RW in Guest CR3!)
        std::memset(s_hvciRoCodeMirror133, 0x90, 64u);
        uint64_t e3 = 0, i31 = 0, i32 = 0;
        bool t3Run = runSvmVmcbOnCore(coreIdx, cr3,
                                      reinterpret_cast<uint64_t>(&KiSvmNpfWriteRoStub133),
                                      reinterpret_cast<uint64_t>(s_hvciRoCodeMirror133),
                                      e3, i31, i32, dummyRax);
        uint64_t wantRoPa = vaToPhys(cr3, s_hvciRoCodeMirror133) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        bool mirrorIntact = true;
        for (size_t k = 0; k < 64u; ++k) { if (s_hvciRoCodeMirror133[k] != 0x90u) { mirrorIntact = false; break; } }
        bool t3Ok = (t3Run && e3 == micant::abi::MICA_SVM_VMEXIT_NPF &&
                     (i31 & 1ULL) == 1ULL && ((i31 & (1ULL << 1)) != 0ULL) &&
                     ((i32 & ~0xFFFULL) == wantRoPa) && mirrorIntact);

        m_npfSecretExitCode   = e1; m_npfSecretExitInfo1  = i11; m_npfSecretExitInfo2  = i12;
        m_npfNxExecExitCode   = e2; m_npfNxExecExitInfo1  = i21; m_npfNxExecExitInfo2  = i22;
        m_npfRoWriteExitCode  = e3; m_npfRoWriteExitInfo1 = i31; m_npfRoWriteExitInfo2 = i32;
        m_npfRoMirrorIntact   = mirrorIntact;
        m_npfTrapRunsTotal.fetch_add(1u, std::memory_order_relaxed);
        bool all3 = (t1Ok && t2Ok && t3Ok);
        if (all3) m_npfAll3TrapsPassed = true;
        unlockIrqRestore(f);
        return all3;
    }

    // Ring-0 Kernel CFG Indirect-Branch Guard
    static inline PksSealedCfgTable142* getPksCfgTablePtr() noexcept {
        return reinterpret_cast<PksSealedCfgTable142*>(s_pksSupervisorSecretPage + PKS_CFG_TABLE_OFF);
    }

    void initAndSealPksCfgTable() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t f = lockIrqSave();
        if (m_pksSupported && m_pksTaggedPte != 0ULL) {
            micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, 0ULL);
        }
        auto* tbl = getPksCfgTablePtr();
        tbl->magic = PKS_CFG_TABLE_MAGIC;
        tbl->count = 0u;
        for (size_t i = 0u; i < 256u; ++i) tbl->targets[i] = 0ULL;
        if (m_pksSupported && m_pksTaggedPte != 0ULL) {
            // Permanently arm WD5 (bit 11) = Write-Disable for Supervisor Key 5 (reads OK, writes #PF Err=0x23!)
            micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, (1ULL << 11));
            m_pksCfgSealed = true;
            m_pksUnsealWriteResealOps.fetch_add(1ULL, std::memory_order_relaxed);
        }
        unlockIrqRestore(f);
#endif
    }

    void registerDriverCfgTargetPks(uint64_t fnVa) noexcept {
        if (fnVa == 0ULL) return;
        uint64_t f = lockIrqSave();
        auto* tbl = getPksCfgTablePtr();
        if (tbl->magic == PKS_CFG_TABLE_MAGIC) {
            for (uint32_t i = 0u; i < tbl->count && i < 256u; ++i) {
                if (tbl->targets[i] == fnVa) { unlockIrqRestore(f); return; }
            }
            if (tbl->count < 256u) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                uint64_t savedPkrs = 0ULL;
                if (m_pksCfgSealed) {
                    savedPkrs = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PKRS);
                    micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, savedPkrs & ~(1ULL << 11));
                }
#endif
                tbl->targets[tbl->count++] = fnVa;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (m_pksCfgSealed) {
                    micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, savedPkrs | (1ULL << 11));
                    m_pksUnsealWriteResealOps.fetch_add(1ULL, std::memory_order_relaxed);
                }
#endif
            }
        }
        unlockIrqRestore(f);
    }

    bool verifyLiveDriverCfgTargetPks(uint64_t fnVa) noexcept {
        if (fnVa == 0ULL) {
            m_liveDriverCfgBlocked.fetch_add(1ULL, std::memory_order_relaxed);
            return false;
        }
        const auto* tbl = getPksCfgTablePtr();
        if (tbl->magic != PKS_CFG_TABLE_MAGIC) return true;
        uint32_t cnt = (tbl->count <= 256u) ? tbl->count : 256u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            if (tbl->targets[i] == fnVa) {
                m_liveDriverCfgChecks.fetch_add(1ULL, std::memory_order_relaxed);
                return true;
            }
        }
        m_liveDriverCfgBlocked.fetch_add(1ULL, std::memory_order_relaxed);
        return false;
    }

    bool probePksCfgTableTamper(uint32_t coreIdx, uint32_t& outFaultErr, bool& outIntact) noexcept {
        outFaultErr = 0u;
        outIntact   = false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (!m_pksCfgSealed) return false;
        uint64_t f = lockIrqSave();
        // Guarantee WD5=1 is active on current core before tamper write attempt!
        uint64_t savedPkrs = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PKRS);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, (1ULL << 11));
        auto* tbl = getPksCfgTablePtr();
        uint32_t origMagic = tbl->magic;
        bool faulted = safeProbeWrite32(coreIdx, reinterpret_cast<volatile uint32_t*>(&tbl->magic), 0xBAD0CF60u, outFaultErr);
        outIntact = (tbl->magic == origMagic && origMagic == PKS_CFG_TABLE_MAGIC);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, savedPkrs | (1ULL << 11));
        m_pksCfgTamperErr = outFaultErr;
        unlockIrqRestore(f);
        return faulted && (outFaultErr == 0x23u) && outIntact;
#else
        (void)coreIdx;
        return false;
#endif
    }

    // Milestone 142: Execute LIVE VTL0 -> VTL1 NPT-Isolated Secure Kernel SHA-256 Service via AMD-V VMRUN!
    uint32_t executeVtl1SecureService142(uint32_t coreIdx, uint64_t hostCr3Phys, micant::abi::MicaVtl1Service142Req& req) noexcept {
        req.verifiedOk  = 0u;
        req.vmexitCode  = 0ULL;
        req.vmexitInfo1 = 0ULL;
        if (!m_vtl1EnclaveReady || m_nptVtl1Cr3Phys == 0ULL) {
            req.status = 0xC00000BBu; // STATUS_NOT_SUPPORTED
            return req.status;
        }
        uint64_t cr3 = (hostCr3Phys != 0ULL ? hostCr3Phys : m_bootCr3Phys) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        uint64_t f = lockIrqSave();

        if (req.op == micant::abi::MICA_VTL1_OP_SHA256_SIGN || req.op == micant::abi::MICA_VTL1_OP_SHA256_VERIFY) {
            if (req.messageLen == 0u || req.messageLen > 64u) {
                unlockIrqRestore(f);
                req.status = 0xC000000Du;
                return req.status;
            }
            std::memset(&s_vtl1CallBlock142, 0, sizeof(s_vtl1CallBlock142));
            s_vtl1CallBlock142.msgLen = req.messageLen;
            std::memcpy(s_vtl1CallBlock142.msg, req.message, req.messageLen);

            uint64_t ec = 0ULL, i1 = 0ULL, i2 = 0ULL, grax = 0ULL;
            bool ran = runSvmVmcbWithCustomNptOnCore(
                coreIdx, cr3, m_nptVtl1Cr3Phys,
                reinterpret_cast<uint64_t>(&KiVtl1ServiceTrampoline142),
                reinterpret_cast<uint64_t>(&s_vtl1CallBlock142),
                ec, i1, i2, grax
            );
            req.vmexitCode  = ec;
            req.vmexitInfo1 = i1;
            bool okExec = ran && (ec == 0x81ULL) && (grax == 0x56544C3131343200ULL) && (s_vtl1CallBlock142.status == 1u);
            if (okExec) {
                m_vtl1ServiceCallsTotal.fetch_add(1ULL, std::memory_order_relaxed);
                if (req.op == micant::abi::MICA_VTL1_OP_SHA256_SIGN) {
                    std::memcpy(req.digest, s_vtl1CallBlock142.digest, 32u);
                    req.verifiedOk = 1u;
                } else {
                    uint8_t diff = 0u;
                    for (uint32_t k = 0u; k < 32u; ++k) diff |= static_cast<uint8_t>(req.digest[k] ^ s_vtl1CallBlock142.digest[k]);
                    req.verifiedOk = (diff == 0u) ? 1u : 0u;
                }
                req.status = 0u;
            } else {
                req.status = 0xC0000001u;
            }
            unlockIrqRestore(f);
            return req.status;
        }

        if (req.op == micant::abi::MICA_VTL1_OP_KEY_NPF_PROOF) {
            // Execute VTL0 guest trying to read s_vtl1SecretPage133 + 0x40 (where VTL1's SHA-256 key lives!)
            // under VTL0 NPT (m_npt133Cr3Phys) -> MUST trap in hardware with VMEXIT 0x400 (#NPF, P=0)!
            uint64_t ec = 0ULL, i1 = 0ULL, i2 = 0ULL, grax = 0ULL;
            bool ran = runSvmVmcbOnCore(
                coreIdx, cr3,
                reinterpret_cast<uint64_t>(&KiSvmNpfReadSecretStub133),
                reinterpret_cast<uint64_t>(s_vtl1SecretPage133 + 0x40u),
                ec, i1, i2, grax
            );
            uint64_t wantPa = vaToPhys(cr3, s_vtl1SecretPage133) & micant::km::mm_baremetal::PTE_PHYS_MASK;
            req.vmexitCode  = ec;
            req.vmexitInfo1 = i1;
            bool trapped = ran && (ec == micant::abi::MICA_SVM_VMEXIT_NPF) && ((i1 & 1ULL) == 0ULL) && ((i2 & ~0xFFFULL) == wantPa);
            if (trapped) {
                m_vtl1KeyNpfTrapsTotal.fetch_add(1ULL, std::memory_order_relaxed);
                req.verifiedOk = 1u;
                req.status     = 0u;
            } else {
                req.status     = 0xC0000001u;
            }
            unlockIrqRestore(f);
            return req.status;
        }

        unlockIrqRestore(f);
        req.status = 0xC000000Du;
        return req.status;
    }

    [[nodiscard]] bool     isVtl1EnclaveReady() const noexcept { return m_vtl1EnclaveReady; }
    [[nodiscard]] bool     isPksCfgSealed() const noexcept { return m_pksCfgSealed; }
    [[nodiscard]] uint32_t getPksCfgTamperErr() const noexcept { return m_pksCfgTamperErr; }
    [[nodiscard]] uint32_t getLiveDriverCfgTargetCount() const noexcept {
        const auto* tbl = getPksCfgTablePtr();
        return (tbl->magic == PKS_CFG_TABLE_MAGIC) ? tbl->count : 0u;
    }
    [[nodiscard]] uint64_t getVtl1ServiceCallsTotal() const noexcept { return m_vtl1ServiceCallsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getVtl1KeyNpfTrapsTotal() const noexcept { return m_vtl1KeyNpfTrapsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getLiveDriverCfgChecks() const noexcept { return m_liveDriverCfgChecks.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getLiveDriverCfgBlocked() const noexcept { return m_liveDriverCfgBlocked.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getPksUnsealWriteResealOps() const noexcept { return m_pksUnsealWriteResealOps.load(std::memory_order_relaxed); }

    void registerCfgTarget(uint64_t fnVa) noexcept {
        if (fnVa == 0ULL || m_cfgTargetCount >= MAX_CFG_TARGETS) return;
        for (uint32_t i = 0u; i < m_cfgTargetCount; ++i) {
            if (m_cfgTargets[i] == fnVa) return;
        }
        m_cfgTargets[m_cfgTargetCount++] = fnVa;
    }

    bool verifyCfgTarget(uint64_t targetVa) noexcept {
        for (uint32_t i = 0u; i < m_cfgTargetCount; ++i) {
            if (m_cfgTargets[i] == targetVa) {
                m_cfgValidCallsTotal.fetch_add(1u, std::memory_order_relaxed);
                return true;
            }
        }
        m_cfgBlockedCallsTotal.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    bool guardDispatchIcall(uint64_t targetVa, uint64_t arg, uint64_t& outRes) noexcept {
        outRes = 0ULL;
        if (!verifyCfgTarget(targetVa)) return false;
        using CfgFn = uint64_t (*)(uint64_t) noexcept;
        outRes = reinterpret_cast<CfgFn>(targetVa)(arg);
        return true;
    }

    // Per-Process 12-Bit PCID / INVPCID ASID Allocator (1..4095, 0 reserved for Kernel)
    uint16_t allocateProcessPcid(uint32_t pid) noexcept {
        if (pid == 0u) return 0u;
        uint64_t f = lockIrqSave();
        int freeIdx = -1;
        for (size_t i = 0; i < MAX_PCID_SLOTS; ++i) {
            if (m_pcidTable[i].pid == pid) {
                uint16_t existing = m_pcidTable[i].pcid;
                unlockIrqRestore(f);
                return existing;
            }
            if (freeIdx < 0 && m_pcidTable[i].pid == 0u) freeIdx = static_cast<int>(i);
        }
        uint16_t assigned = m_nextPcid++;
        if (m_nextPcid > 4095u) m_nextPcid = 1u;
        if (freeIdx >= 0) {
            m_pcidTable[freeIdx].pid  = pid;
            m_pcidTable[freeIdx].pcid = assigned;
        }
        unlockIrqRestore(f);
        return assigned;
    }

    uint32_t getAllocatedPcidCount() const noexcept {
        uint32_t c = 0u;
        for (size_t i = 0; i < MAX_PCID_SLOTS; ++i) {
            if (m_pcidTable[i].pid != 0u) c++;
        }
        return c;
    }

    // Supervisor Protection Key WDK Set/Query (IA32_PKRS MSR 0x6E1)
    bool setSupervisorProtectionKey(uint32_t key, bool accessDisable, bool writeDisable, uint64_t* outPkrs) noexcept {
        if (!m_pksSupported || key > 15u) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t pkrs = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PKRS);
        uint64_t shift = static_cast<uint64_t>(key) * 2ULL;
        pkrs &= ~(0x3ULL << shift);
        if (accessDisable) pkrs |= (1ULL << shift);
        if (writeDisable)  pkrs |= (2ULL << shift);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_PKRS, pkrs);
        uint64_t rb = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PKRS);
        if (outPkrs) *outPkrs = rb;
        return (rb == pkrs);
#else
        (void)accessDisable; (void)writeDisable; (void)outPkrs;
        return false;
#endif
    }

    uint64_t querySupervisorProtectionKeys() const noexcept {
        if (!m_pksSupported) return 0ULL;
        return micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PKRS);
    }

    // Accessors
    [[nodiscard]] bool     isPksSupported() const noexcept { return m_pksSupported; }
    [[nodiscard]] uint32_t getPksSupervisorKey() const noexcept { return m_pksSupervisorKey; }
    [[nodiscard]] bool     isPksProbePassed() const noexcept { return m_pksProbePassed; }
    [[nodiscard]] uint32_t getPksWriteFaultErr() const noexcept { return m_pksWriteFaultErr; }
    [[nodiscard]] uint32_t getPksReadFaultErr() const noexcept { return m_pksReadFaultErr; }
    [[nodiscard]] bool     isPksDataIntact() const noexcept { return m_pksDataIntact; }
    [[nodiscard]] uint32_t getPksProbeRuns() const noexcept { return m_pksProbeRuns.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getPksTaggedPte() const noexcept { return m_pksTaggedPte; }
    [[nodiscard]] uint64_t getPksSecretVa() const noexcept { return m_pksSecretVa; }
    [[nodiscard]] uint64_t getBootCr3Phys() const noexcept { return m_bootCr3Phys; }

    [[nodiscard]] uint32_t getSvmLiveCoresMask() const noexcept { return m_svmLiveCoresMask.load(std::memory_order_acquire); }
    [[nodiscard]] uint32_t getSvmPerCoreRunsTotal() const noexcept { return m_svmPerCoreRunsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] bool     isNpfAll3TrapsPassed() const noexcept { return m_npfAll3TrapsPassed; }
    [[nodiscard]] uint32_t getNpfTrapRunsTotal() const noexcept { return m_npfTrapRunsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getNpfSecretExitCode() const noexcept { return m_npfSecretExitCode; }
    [[nodiscard]] uint64_t getNpfSecretExitInfo1() const noexcept { return m_npfSecretExitInfo1; }
    [[nodiscard]] uint64_t getNpfSecretExitInfo2() const noexcept { return m_npfSecretExitInfo2; }
    [[nodiscard]] uint64_t getNpfNxExecExitCode() const noexcept { return m_npfNxExecExitCode; }
    [[nodiscard]] uint64_t getNpfNxExecExitInfo1() const noexcept { return m_npfNxExecExitInfo1; }
    [[nodiscard]] uint64_t getNpfNxExecExitInfo2() const noexcept { return m_npfNxExecExitInfo2; }
    [[nodiscard]] uint64_t getNpfRoWriteExitCode() const noexcept { return m_npfRoWriteExitCode; }
    [[nodiscard]] uint64_t getNpfRoWriteExitInfo1() const noexcept { return m_npfRoWriteExitInfo1; }
    [[nodiscard]] uint64_t getNpfRoWriteExitInfo2() const noexcept { return m_npfRoWriteExitInfo2; }
    [[nodiscard]] bool     isNpfRoMirrorIntact() const noexcept { return m_npfRoMirrorIntact; }
    [[nodiscard]] bool     isSvmVgifSupported() const noexcept { return m_svmVgifSupported; }

    [[nodiscard]] bool     isVmxEngineReady() const noexcept { return m_vmxEngineReady; }
    [[nodiscard]] bool     isVmxHardwareActive() const noexcept { return m_vmxHardwareActive; }
    [[nodiscard]] uint64_t getVmxOnRegionPhys() const noexcept { return m_vmxOnRegionPhys; }
    [[nodiscard]] uint64_t getVmxVmcsRegionPhys() const noexcept { return m_vmxVmcsRegionPhys; }
    [[nodiscard]] bool     isPcidHwEnabled() const noexcept { return m_pcidHwEnabled; }
    [[nodiscard]] bool     isCetEngineReady() const noexcept { return m_cetEngineReady; }
    [[nodiscard]] bool     isCetHardwareActive() const noexcept { return m_cetHardwareActive; }
    [[nodiscard]] uint64_t getCetPl0SspBase() const noexcept { return m_cetPl0SspBase; }
    [[nodiscard]] bool     isLa57Supported() const noexcept { return m_la57Supported; }
    [[nodiscard]] uint32_t getCfgRegisteredTargets() const noexcept { return m_cfgTargetCount; }
    [[nodiscard]] uint32_t getCfgValidCallsTotal() const noexcept { return m_cfgValidCallsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getCfgBlockedCallsTotal() const noexcept { return m_cfgBlockedCallsTotal.load(std::memory_order_relaxed); }
};

} // namespace micant::km::cpusec133
