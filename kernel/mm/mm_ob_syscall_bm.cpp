/**
 * @file mm_ob_syscall_bm.cpp
 * @brief Freestanding Bare-Metal NT Memory Manager, Object/Sync, Scheduler, IPC, PnP/Po & Cm/Ldr Syscalls (TU 4/7).
 *
 * Extracted from kernel/init/ntoskrnl.cpp in Milestone 74 modularization.
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include "micant/km/core/ntoskrnl_internal.hpp"

namespace micant::kernel {

uint64_t KiDispatchMmObSyscall(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept {
    if (ssn == 0x31) { // NtQueryPerformanceCounter (Live Hardware HPET / ACPI PM Timer, SMAP-Locked!)
        if (arg1 == 0) return 0xC000000DULL;
        auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        micant::abi::MicaPerfCounterOut out{};
        out.counter   = acpi.queryPerformanceCounter();
        out.frequency = acpi.queryPerformanceFrequency();
        return micant::km::smap::copyToUser(arg1, &out, sizeof(out)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0x7D) { // NtQueryHalSecurityInfo (Live Hardware 4-Core CPU Security, ACPI 2.0, HPET & Exception Telemetry!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHalSecurityInfo)) return 0xC000000DULL;
        auto& smp  = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        auto& idt  = micant::hal::idt::InterruptEngine64::get();
        micant::abi::MicaHalSecurityInfo info{};
        info.onlineCores             = smp.getOnlineCoreCount();
        info.madtCores               = smp.getMadtCoreCount();
        info.wpCoresMask             = smp.getWpCoresMask();
        info.nxeCoresMask            = smp.getNxeCoresMask();
        info.smepCoresMask           = smp.getSmepCoresMask();
        info.smapCoresMask           = smp.getSmapCoresMask();
        info.umipCoresMask           = smp.getUmipCoresMask();
        info.fsgsbaseCoresMask       = smp.getFsGsBaseCoresMask();
        info.osxmmexcptCoresMask     = smp.getOsXmmExcptCoresMask();
        info.acpiRevision            = acpi.getAcpiRevision();
        info.hasFadt                 = acpi.hasFadt() ? 1u : 0u;
        info.hasMadt                 = acpi.hasMadt() ? 1u : 0u;
        info.hasHpet                 = acpi.isHpetRunning() ? 1u : 0u;
        info.hasMcfg                 = acpi.hasMcfg() ? 1u : 0u;
        info.ioApicCount             = acpi.getIoApicCount();
        info.isoCount                = acpi.getIsoCount();
        info.sciIrq                  = acpi.getSciIrq();
        info.pmTimerPort             = acpi.getPmTimerPort();
        info.pm1aCntPort             = acpi.getPm1aCntPort();
        info.lapicBusHz              = idt.getCalibratedBusHz();
        info.rsdpPhys                = acpi.getRsdpPhys();
        info.ioApicPhys              = acpi.getPrimaryIoApicPhys();
        info.hpetPhys                = acpi.getHpetPhys();
        info.hpetFreqHz              = acpi.getHpetFreqHz();
        info.mcfgEcamPhys            = acpi.getMcfgEcamPhys();
        info.userExceptionsDispatched = __atomic_load_n(&micant::km::exc_baremetal::g_userExceptionsDispatched, __ATOMIC_ACQUIRE);
        info.userExceptionsRecovered  = __atomic_load_n(&micant::km::exc_baremetal::g_userExceptionsRecovered, __ATOMIC_ACQUIRE);
        info.userCrashesIsolated      = __atomic_load_n(&micant::km::exc_baremetal::g_userCrashesIsolated, __ATOMIC_ACQUIRE);
        info.idtExceptionVectorsArmed = __atomic_load_n(&micant::km::exc_baremetal::g_idtExceptionVectorsArmed, __ATOMIC_ACQUIRE);
        micant::cpu::readCpuVendor(info.cpuVendor);
        std::memcpy(info.acpiOemId, acpi.getOemId(), sizeof(info.acpiOemId));
        return micant::km::smap::copyToUser(arg1, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Authentic NT Section Object & Virtual Memory Protection Syscalls (CR4.SMAP Strictly Locked!) ---
    if (ssn == 0x4A) { // NtCreateSection (Named/Anonymous Shared Memory OR NTFS/Ext4 File-Backed Section!)
        micant::abi::MicaCreateSectionReq kReq{};
        if (!micant::km::smap::copyFromUser(&kReq, arg1, sizeof(kReq))) {
            UartSerial::print("  -> NtCreateSection (0x4A): copyFromUser FAILED arg1=0x");
            UartSerial::printHex64(arg1);
            UartSerial::print("\r\n");
            return 0xC0000005ULL;
        }
        kReq.name[sizeof(kReq.name) - 1] = '\0';

        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t ownerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        bool isFileBacked = (kReq.fileHandle != 0 && kReq.fileHandle != ~0ULL);
        const uint8_t* fileData = nullptr;
        size_t fileLen = 0;
        bool useCcCoherent = false;
        uint32_t ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
        uint64_t ccPages[micant::km::cc_baremetal::MAX_VACB_PAGES]{};
        uint32_t ccPageCnt = 0;
        uint64_t ccLogicalSz = 0;

        if (isFileBacked) {
            auto* he = lookupKernelFileHandle(kReq.fileHandle);
            if (!he || he->isDirectory) {
                UartSerial::print("  -> NtCreateSection (0x4A): invalid fileHandle=0x");
                UartSerial::printHex64(kReq.fileHandle);
                UartSerial::print(" maxSz=0x");
                UartSerial::printHex64(kReq.maximumSize);
                UartSerial::print(" prot=0x");
                UartSerial::printHex32(kReq.pageProtection);
                UartSerial::print(" attr=0x");
                UartSerial::printHex32(kReq.allocationAttributes);
                UartSerial::print(" name='");
                UartSerial::print(kReq.name);
                UartSerial::print("'\r\n");
                return 0xC0000008ULL; // STATUS_INVALID_HANDLE
            }
            if (he->fileSize > sizeof(s_ntfsSyscallReadBuf)) {
                return 0xC0000017ULL; // STATUS_NO_MEMORY
            }
            // Milestone 55: Bind file-backed Section Objects DIRECTLY to Unified Cache Manager (Cc) VACB PFNs
            // for true single-page ReadFile/WriteFile <-> MapViewOfFile coherency across NTFS 3.1 & Ext4!
            auto& cc = micant::km::cc_baremetal::BareMetalCacheManager::get();
            uint8_t volId = he->isExt4 ? micant::km::cc_baremetal::CC_VOL_EXT4 : micant::km::cc_baremetal::CC_VOL_NTFS;
            uint64_t cohDiskSz = (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX)
                               ? cc.getCoherentFileSize(he->ccMapIdx, he->fileSize)
                               : he->fileSize;
            if (cc.acquireSectionPages(
                    volId, he->path, he->mftRecordNumber, he->ext4Inode,
                    cohDiskSz, kReq.maximumSize,
                    ccMapIdx, ccPages, ccPageCnt, ccLogicalSz)) {
                useCcCoherent = true;
                fileLen = static_cast<size_t>(ccLogicalSz);
            } else {
                return 0xC0000017ULL; // STATUS_NO_MEMORY
            }
        }

        uint64_t outH = 0;
        uint32_t st = 0;
        if (useCcCoherent) {
            bool reusedExisting = false;
            st = micant::km::section_baremetal::BareMetalSectionManager::get().createCcBackedSection(
                kReq.name, ccMapIdx, ccPages, ccPageCnt, ccLogicalSz,
                kReq.pageProtection, ownerPid, outH, reusedExisting
            );
            if (static_cast<int32_t>(st) < 0 || reusedExisting) {
                micant::km::cc_baremetal::BareMetalCacheManager::get().releaseSectionPages(ccMapIdx, false);
            }
        } else {
            st = micant::km::section_baremetal::BareMetalSectionManager::get().createSection(
                kReq.name, kReq.maximumSize, kReq.pageProtection, ownerPid,
                isFileBacked, fileData, fileLen, outH
            );
        }
        if (static_cast<int32_t>(st) < 0) {
            UartSerial::print("  -> NtCreateSection (0x4A): createSection FAILED st=0x");
            UartSerial::printHex32(st);
            UartSerial::print(" fh=0x");
            UartSerial::printHex64(kReq.fileHandle);
            UartSerial::print(" maxSz=");
            UartSerial::printDec(static_cast<uint32_t>(kReq.maximumSize));
            UartSerial::print(" prot=0x");
            UartSerial::printHex32(kReq.pageProtection);
            UartSerial::print("\r\n");
            return static_cast<uint64_t>(st);
        }
        kReq.outSectionHandle = outH;
        if (!micant::km::smap::copyToUser(arg1, &kReq, sizeof(kReq))) {
            UartSerial::print("  -> NtCreateSection (0x4A): copyToUser FAILED\r\n");
            micant::km::section_baremetal::BareMetalSectionManager::get().closeSectionHandle(outH);
            return 0xC0000005ULL;
        }
        UartSerial::print("  -> NtCreateSection (0x4A): Handle=0x");
        UartSerial::printHex64(outH);
        UartSerial::print(isFileBacked ? " [FileBacked" : " [SharedMem");
        if (kReq.name[0]) {
            UartSerial::print(" '");
            UartSerial::print(kReq.name);
            UartSerial::print("'");
        }
        UartSerial::print("] Size=");
        UartSerial::printDec(static_cast<uint32_t>(isFileBacked ? fileLen : kReq.maximumSize));
        UartSerial::print("B -> 0x");
        UartSerial::printHex32(st);
        UartSerial::print("\r\n");
        LogKernel("[Mm] NtCreateSection (0x4A): NT Section Object Created!");
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x3A) { // NtOpenSection (Open Existing Named NT Section Object Across Isolated CR3s)
        char kName[64]{};
        if (!micant::km::smap::copyUserAsciiString(kName, sizeof(kName), arg1) || kName[0] == '\0') {
            return 0xC0000005ULL;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t ownerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outH = 0;
        uint32_t st = micant::km::section_baremetal::BareMetalSectionManager::get().openSection(
            kName, static_cast<uint32_t>(arg2), ownerPid, outH
        );
        if (static_cast<int32_t>(st) < 0) {
            return static_cast<uint64_t>(st);
        }
        if (arg3 != 0 && !micant::km::smap::copyToUser(arg3, &outH, sizeof(outH))) {
            micant::km::section_baremetal::BareMetalSectionManager::get().closeSectionHandle(outH);
            return 0xC0000005ULL;
        }
        UartSerial::print("  -> NtOpenSection (0x3A): '");
        UartSerial::print(kName);
        UartSerial::print("' -> Handle=0x");
        UartSerial::printHex64(outH);
        UartSerial::print(" (PID=");
        UartSerial::printDec(ownerPid);
        UartSerial::print(") -> STATUS_SUCCESS\r\n");
        return 0;
    }

    if (ssn == 0x28) { // NtMapViewOfSection (Map Shared Section PFNs into Caller's Isolated Hardware CR3!)
        micant::abi::MicaMapViewReq kReq{};
        if (!micant::km::smap::copyFromUser(&kReq, arg1, sizeof(kReq))) {
            return 0xC0000005ULL;
        }
        uint64_t activeCr3 = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(activeCr3));
#endif
        uint64_t activeCr3Phys = activeCr3 & micant::km::mm_baremetal::PTE_PHYS_MASK;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t ownerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;

        uint64_t outVa = 0, outSz = 0;
        uint32_t st = micant::km::section_baremetal::BareMetalSectionManager::get().mapViewOfSection(
            kReq.sectionHandle, ownerPid, activeCr3Phys,
            micant::km::mm_baremetal::BareMetalVadTable::get(),
            kReq.sectionOffset, kReq.viewSize, kReq.win32Protect, outVa, outSz
        );
        if (static_cast<int32_t>(st) < 0) {
            return static_cast<uint64_t>(st);
        }
        kReq.outBaseAddress = outVa;
        kReq.outViewSize    = outSz;
        if (!micant::km::smap::copyToUser(arg1, &kReq, sizeof(kReq))) {
            micant::km::section_baremetal::BareMetalSectionManager::get().unmapViewOfSection(
                ownerPid, activeCr3Phys, micant::km::mm_baremetal::BareMetalVadTable::get(), outVa
            );
            return 0xC0000005ULL;
        }
        uint64_t backingPa = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(activeCr3Phys, outVa);
        UartSerial::print("  -> NtMapViewOfSection (0x28): PID=");
        UartSerial::printDec(ownerPid);
        UartSerial::print(" CR3=0x");
        UartSerial::printHex64(activeCr3Phys);
        UartSerial::print(" VA=0x");
        UartSerial::printHex64(outVa);
        UartSerial::print(" -> SharedPA=0x");
        UartSerial::printHex64(backingPa);
        UartSerial::print(" (");
        UartSerial::printDec(static_cast<uint32_t>(outSz));
        UartSerial::print("B) -> STATUS_SUCCESS\r\n");
        LogKernel("[Mm] NtMapViewOfSection (0x28): Shared Section View Mapped into Isolated CR3!");
        return 0;
    }

    if (ssn == 0x2A) { // NtUnmapViewOfSection (Unmap View & Reclaim PFNs Only When Last Ref Closes)
        uint64_t activeCr3 = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(activeCr3));
#endif
        uint64_t activeCr3Phys = activeCr3 & micant::km::mm_baremetal::PTE_PHYS_MASK;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t ownerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::section_baremetal::BareMetalSectionManager::get().unmapViewOfSection(
            ownerPid, activeCr3Phys, micant::km::mm_baremetal::BareMetalVadTable::get(), arg1
        );
        UartSerial::print("  -> NtUnmapViewOfSection (0x2A): PID=");
        UartSerial::printDec(ownerPid);
        UartSerial::print(" VA=0x");
        UartSerial::printHex64(arg1);
        UartSerial::print(" -> 0x");
        UartSerial::printHex32(st);
        UartSerial::print("\r\n");
        return static_cast<uint64_t>(st);
    }

    if (ssn == 0x50) { // NtProtectVirtualMemory (Hardware x86-64 PTE RW/NX/RO Protection Update!)
        micant::abi::MicaProtectVmReq kReq{};
        if (!micant::km::smap::copyFromUser(&kReq, arg1, sizeof(kReq))) {
            return 0xC0000005ULL;
        }
        {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            const auto* curP = mp.getCurrentProcess();
            if (curP && (curP->mitigationFlags & micant::abi::MICA_MITFLAG_DYNAMIC_CODE_PROHIBIT) != 0u &&
                HalpIsAcgBlockedProtect(kReq.newProtect)) {
                micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().recordAcgViolationBlocked();
                UartSerial::print("  -> [Sec] ACG BLOCKED NtProtectVirtualMemory (0x50) PID=");
                UartSerial::printDec(curP->pid);
                UartSerial::print(" Prot=0x");
                UartSerial::printHex32(kReq.newProtect);
                UartSerial::print(" -> STATUS_DYNAMIC_CODE_BLOCKED (0xC0000604)\r\n");
                return static_cast<uint64_t>(micant::abi::MICA_STATUS_DYNAMIC_CODE_BLOCKED);
            }
        }
        uint32_t oldProt = 0;
        micant::NtStatus st = micant::km::mm_baremetal::BareMetalMemoryManager::get().protectVirtualMemory(
            kReq.baseAddress, static_cast<size_t>(kReq.regionSize), kReq.newProtect, oldProt
        );
        if (!NT_SUCCESS(st)) {
            return static_cast<uint64_t>(static_cast<uint32_t>(st));
        }
        kReq.outOldProtect = oldProt;
        if (!micant::km::smap::copyToUser(arg1, &kReq, sizeof(kReq))) {
            return 0xC0000005ULL;
        }
        UartSerial::print("  -> NtProtectVirtualMemory (0x50): VA=0x");
        UartSerial::printHex64(kReq.baseAddress);
        UartSerial::print(" Old=0x");
        UartSerial::printHex32(oldProt);
        UartSerial::print(" -> New=0x");
        UartSerial::printHex32(kReq.newProtect);
        UartSerial::print(" (HW PTE Updated + INVLPG) -> STATUS_SUCCESS\r\n");
        return 0;
    }

    if (ssn == 0x23 && arg2 == 0 && arg3 != 0) { // NtQueryVirtualMemory (MemoryBasicInformation -> 48B Live VAD + HW PTE)
        const auto& vtbl = micant::km::mm_baremetal::BareMetalVadTable::get();
        const auto* vad = vtbl.findVad(arg1);
        micant::abi::MicaMemoryBasicInfo mbi{};
        uint64_t alignedVa = arg1 & ~micant::km::mm_baremetal::PAGE_MASK_4KB;
        mbi.baseAddress = alignedVa;
        if (!vad) {
            mbi.allocationBase    = 0;
            mbi.allocationProtect = 0;
            mbi.regionSize        = micant::km::mm_baremetal::PAGE_SIZE_4KB;
            mbi.state             = micant::abi::MICA_MEM_FREE;
            mbi.protect           = micant::km::mm_baremetal::PAGE_NOACCESS;
            mbi.type              = 0;
        } else {
            uint64_t activeCr3 = 0;
#if defined(__x86_64__)
            __asm__ __volatile__("mov %%cr3, %0" : "=r"(activeCr3));
#endif
            uint64_t cr3Phys = activeCr3 & micant::km::mm_baremetal::PTE_PHYS_MASK;
            uint64_t rawPte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(cr3Phys, alignedVa);
            bool pageCommitted = (rawPte != 0);
            uint32_t pageState = pageCommitted ? micant::abi::MICA_MEM_COMMIT : micant::abi::MICA_MEM_RESERVE;
            uint32_t pageProt  = pageCommitted
                ? micant::km::mm_baremetal::BareMetalPaging::userPteFlagsToWin32Protect(rawPte, vad->protection)
                : 0u;
            // Compute contiguous sub-region size with matching State & Protect (authentic NT VirtualQuery semantics!)
            uint64_t scanVa = alignedVa + micant::km::mm_baremetal::PAGE_SIZE_4KB;
            while (scanVa < vad->endVa) {
                uint64_t nextPte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(cr3Phys, scanVa);
                bool nextCommitted = (nextPte != 0);
                uint32_t nextState = nextCommitted ? micant::abi::MICA_MEM_COMMIT : micant::abi::MICA_MEM_RESERVE;
                uint32_t nextProt  = nextCommitted
                    ? micant::km::mm_baremetal::BareMetalPaging::userPteFlagsToWin32Protect(nextPte, vad->protection)
                    : 0u;
                if (nextState != pageState || nextProt != pageProt) break;
                scanVa += micant::km::mm_baremetal::PAGE_SIZE_4KB;
            }
            mbi.allocationBase    = vad->startVa;
            mbi.allocationProtect = vad->initialProtect ? vad->initialProtect : vad->protection;
            mbi.regionSize        = scanVa - alignedVa;
            mbi.state             = pageState;
            mbi.protect           = pageProt;
            mbi.type              = vad->isSectionView ? micant::abi::MICA_MEM_MAPPED : micant::abi::MICA_MEM_PRIVATE;
        }
        return micant::km::smap::copyToUser(arg3, &mbi, sizeof(mbi)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 35: Authentic NT Unified Object Manager (Ob) & Kernel Dispatcher Objects (Ke), SMAP-Locked ---
    if (ssn == 0x48) { // NtCreateEvent (Named/Anonymous Manual-Reset or Auto-Reset Event)
        micant::abi::MicaCreateEventReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerSid = curP ? curP->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createEvent(
            callerPid, req.name, req.desiredAccess, req.eventType, req.initialState, req.handleAttributes, outH, callerSid
        );
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(callerPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x40 || ssn == 0x4C || ssn == 0x4F) { // NtOpenEvent / NtOpenMutant / NtOpenSemaphore (Unified Ob Lookup)
        micant::abi::MicaOpenSyncObjReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerSid = curP ? curP->sessionId : 0u;
        uint32_t expectedKind = (ssn == 0x40) ? 1u : ((ssn == 0x4C) ? 2u : 3u);
        if (req.expectedKind != 0) expectedKind = req.expectedKind;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().openNamedObject(
            callerPid, req.name, req.desiredAccess, expectedKind, req.handleAttributes, outH, callerSid
        );
        if (st == 0) {
            req.outHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(callerPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x0E) { // NtSetEvent (Signal Event & Immediately Wake Blocked Waiters!)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        int32_t prevState = 0;
        uint32_t objIdx = ~0u;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().setEvent(callerPid, arg1, prevState, objIdx);
        if (st == 0) {
            if (arg2 != 0 && !micant::km::smap::copyToUser(arg2, &prevState, sizeof(prevState))) return 0xC0000005ULL;
            mp.wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
        }
        return st;
    }
    if (ssn == 0x49) { // NtResetEvent
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        int32_t prevState = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().resetEvent(callerPid, arg1, prevState);
        if (st == 0 && arg2 != 0 && !micant::km::smap::copyToUser(arg2, &prevState, sizeof(prevState))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0x4B) { // NtCreateMutant (Named/Anonymous Mutex w/ TID Ownership & Crash Abandonment)
        micant::abi::MicaCreateMutantReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        uint32_t callerSid = curP ? curP->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createMutant(
            callerPid, req.name, req.desiredAccess, req.initialOwner, req.handleAttributes, outH, callerTid, callerSid
        );
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(callerPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x4D) { // NtReleaseMutant (TID Ownership-Verified Release & Waiter Wakeup)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        int32_t prevCount = 0;
        bool becameSignaled = false;
        uint32_t objIdx = ~0u;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().releaseMutant(
            callerPid, arg1, prevCount, becameSignaled, objIdx, callerTid
        );
        if (st == 0) {
            if (arg2 != 0 && !micant::km::smap::copyToUser(arg2, &prevCount, sizeof(prevCount))) return 0xC0000005ULL;
            if (becameSignaled) {
                mp.wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
            }
        }
        return st;
    }
    if (ssn == 0x4E) { // NtCreateSemaphore
        micant::abi::MicaCreateSemaphoreReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerSid = curP ? curP->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createSemaphore(
            callerPid, req.name, req.desiredAccess, req.initialCount, req.maximumCount, req.handleAttributes, outH, callerSid
        );
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(callerPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x51) { // NtReleaseSemaphore
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        int32_t prevCount = 0;
        uint32_t objIdx = ~0u;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().releaseSemaphore(
            callerPid, arg1, static_cast<int32_t>(arg2), prevCount, objIdx
        );
        if (st == 0) {
            if (arg3 != 0 && !micant::km::smap::copyToUser(arg3, &prevCount, sizeof(prevCount))) return 0xC0000005ULL;
            mp.wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
        }
        return st;
    }
    if (ssn == 0x53) { // NtCreateTimer (Hardware HPET / 100 Hz LAPIC Waitable Timer)
        micant::abi::MicaCreateTimerReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerSid = curP ? curP->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createTimer(
            callerPid, req.name, req.desiredAccess, req.timerType, req.handleAttributes, outH, callerSid
        );
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(callerPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x54) { // NtSetTimer
        micant::abi::MicaSetTimerReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t prevState = 0;
        bool firedNow = false;
        uint32_t objIdx = ~0u;
        uint64_t nowMs = HalpQueryMonotonicMs();
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().setTimer(
            callerPid, req.handle, nowMs, req.dueTimeMs, req.periodMs, prevState, firedNow, objIdx
        );
        if (st == 0) {
            req.outPreviousState = prevState;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
            if (firedNow) {
                mp.wakeWaitersForDispatcherObjects(nowMs);
            }
        }
        return st;
    }
    if (ssn == 0x56) { // NtCancelTimer
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t curState = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().cancelTimer(callerPid, arg1, curState);
        if (st == 0 && arg2 != 0 && !micant::km::smap::copyToUser(arg2, &curState, sizeof(curState))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0x3C) { // NtDuplicateObject (Same-Process & Cross-Process Handle Duplication + Pseudo-Handles + Access Narrowing)
        micant::abi::MicaDuplicateObjectReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curProc = mp.getCurrentProcess();
        uint32_t callerPid = curProc ? curProc->pid : 4u;
        uint32_t srcPid = (req.sourceProcessHandle == ~0ULL || req.sourceProcessHandle == 0 || req.sourceProcessHandle == 0xFFFFFFFFULL)
            ? callerPid : static_cast<uint32_t>(req.sourceProcessHandle & 0x00FFFFFFULL);
        uint32_t dstPid = (req.targetProcessHandle == ~0ULL || req.targetProcessHandle == 0 || req.targetProcessHandle == 0xFFFFFFFFULL)
            ? callerPid : static_cast<uint32_t>(req.targetProcessHandle & 0x00FFFFFFULL);
        uint64_t outH = 0;
        uint32_t st = 0;
        if (req.sourceHandle == ~1ULL || req.sourceHandle == 0xFFFFFFFEULL ||
            req.sourceHandle == ~0ULL || req.sourceHandle == 0xFFFFFFFFULL) {
            bool isThread = (req.sourceHandle == ~1ULL || req.sourceHandle == 0xFFFFFFFEULL);
            uint32_t tid = curProc ? curProc->tid : (srcPid + 100u);
            uint32_t acc = req.desiredAccess ? req.desiredAccess : 0x001FFFFFu;
            st = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().openProcessOrThreadHandle(
                dstPid, isThread, srcPid, tid, acc, outH
            );
        } else if ((req.sourceHandle & 0xFF000000ULL) == micant::abi::MICA_THREAD_HANDLE_TAG ||
                   (req.sourceHandle & 0xFF000000ULL) == micant::abi::MICA_PROC_HANDLE_TAG) {
            st = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().duplicateProcessOrThreadHandle(
                srcPid, req.sourceHandle, dstPid, req.desiredAccess, req.options, outH
            );
        } else if (req.sourceHandle == 0x10ULL || req.sourceHandle == 0x14ULL ||
                   req.sourceHandle == 0x18ULL || req.sourceHandle == 0x1CULL) {
            outH = req.sourceHandle;
            st = 0;
        } else if (req.sourceHandle >= 0x100ULL &&
                   req.sourceHandle < 0x100ULL + static_cast<uint64_t>(MAX_KERNEL_FILE_HANDLES * 4)) {
            st = duplicateKernelFileHandle(req.sourceHandle, dstPid, req.options, outH);
        } else if (micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(req.sourceHandle)) {
            st = micant::km::ipc_baremetal::BareMetalPipeManager::get().duplicateHandle(
                srcPid, req.sourceHandle, dstPid, req.handleAttributes, req.options, outH
            );
        } else {
            st = micant::km::ob_sync::BareMetalDispatcherManager::get().duplicateObject(
                callerPid, srcPid, req.sourceHandle, dstPid, req.desiredAccess, req.handleAttributes, req.options, outH
            );
        }
        if (st == 0) {
            req.outTargetHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(dstPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x10) { // NtQueryObject (Class 0 = MicaObjectBasicInfo, Class 4 = HandleFlags, Class 5 = MicaObTelemetry)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (arg2 == micant::abi::MICA_OBJECT_TELEMETRY_INFO_CLASS) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            micant::abi::MicaObTelemetry tel{};
            disp.queryTelemetry(tel);
            return micant::km::smap::copyToUser(arg3, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_OBJECT_BASIC_INFO_CLASS) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            micant::abi::MicaObjectBasicInfo info{};
            uint32_t st = disp.queryObjectBasicInfo(callerPid, arg1, info);
            if (st != 0) return st;
            return micant::km::smap::copyToUser(arg3, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_OBJECT_NAME_INFO_CLASS) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            micant::abi::MicaObjectNameInfo info{};
            uint32_t st = disp.queryObjectNameInfo(callerPid, arg1, info);
            if (st != 0) return st;
            return micant::km::smap::copyToUser(arg3, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_OBJECT_TYPE_INFO_CLASS) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            micant::abi::MicaObjectTypeInfo info{};
            uint32_t st = disp.queryObjectTypeInfo(callerPid, arg1, info);
            if (st != 0) return st;
            return micant::km::smap::copyToUser(arg3, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_OBJECT_TYPES_INFO_CLASS) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            micant::abi::MicaObjectTypesInfo info{};
            uint32_t st = disp.queryObjectTypesInfo(info);
            if (st != 0) return st;
            return micant::km::smap::copyToUser(arg3, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_OBJECT_HANDLE_FLAG_CLASS) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (auto* fh = lookupKernelFileHandle(arg1)) {
                uint32_t winFlags = fh->handleFlags & (micant::abi::MICA_HANDLE_FLAG_INHERIT | micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE);
                return micant::km::smap::copyToUser(arg3, &winFlags, sizeof(winFlags)) ? 0ULL : 0xC0000005ULL;
            }
            if (arg1 == 0x10ULL || arg1 == 0x14ULL || arg1 == 0x18ULL) {
                uint32_t winFlags = 0u;
                return micant::km::smap::copyToUser(arg3, &winFlags, sizeof(winFlags)) ? 0ULL : 0xC0000005ULL;
            }
            micant::abi::MicaObjectBasicInfo info{};
            uint32_t st = disp.queryObjectBasicInfo(callerPid, arg1, info);
            if (st != 0) return st;
            uint32_t winFlags = 0;
            if (info.handleAttributes & micant::abi::MICA_OBJ_INHERIT)            winFlags |= micant::abi::MICA_HANDLE_FLAG_INHERIT;
            if (info.handleAttributes & micant::abi::MICA_OBJ_PROTECT_FROM_CLOSE) winFlags |= micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE;
            return micant::km::smap::copyToUser(arg3, &winFlags, sizeof(winFlags)) ? 0ULL : 0xC0000005ULL;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0x57) { // NtSetInformationObject (SetHandleInformation: Inherit & ProtectFromClose flags)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        if (auto* fh = lookupKernelFileHandle(arg1)) {
            uint32_t mask  = static_cast<uint32_t>(arg2) & (micant::abi::MICA_HANDLE_FLAG_INHERIT | micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE);
            uint32_t flags = static_cast<uint32_t>(arg3) & mask;
            fh->handleFlags = (fh->handleFlags & ~mask) | flags;
            return 0ULL;
        }
        if (arg1 == 0x10ULL || arg1 == 0x14ULL || arg1 == 0x18ULL) {
            return 0ULL;
        }
        if (micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(arg1)) {
            return micant::km::ipc_baremetal::BareMetalPipeManager::get().setHandleInfo(
                callerPid, arg1, static_cast<uint32_t>(arg2), static_cast<uint32_t>(arg3)
            );
        }
        return micant::km::ob_sync::BareMetalDispatcherManager::get().setHandleInfo(
            callerPid, arg1, static_cast<uint32_t>(arg2), static_cast<uint32_t>(arg3)
        );
    }

    // --- Milestone 36: Thread Suspend/Resume, Priority/Affinity & Hardware CR8 IRQL/DPC Telemetry (SMAP-Locked) ---
    if (ssn == 0x61) { // NtSuspendThread (Worker Thread OR Primary Process Thread Handle!)
        uint32_t prevCnt = 0;
        bool ok = micant::km::smp_baremetal::BareMetalSmpEngine::get().suspendThreadHandle(arg1, prevCnt);
        if (!ok) {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            uint32_t targetPid = 0u;
            if (mp.findPidByPrimaryThreadHandle(arg1, targetPid) && mp.suspendProcessByPid(targetPid, prevCnt)) {
                __atomic_fetch_add(&s_procEnv71Cnt.primaryThreadsSuspended, 1u, __ATOMIC_RELAXED);
                ok = true;
            }
        }
        if (!ok) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        if (arg2 != 0 && !micant::km::smap::copyToUser(arg2, &prevCnt, sizeof(prevCnt))) {
            return 0xC0000005ULL;
        }
        return 0ULL;
    }
    if (ssn == 0x62) { // NtResumeThread (Worker Thread IPI 0x3E OR Primary Process Thread Handle!)
        uint32_t prevCnt = 0;
        uint32_t apic = 0xFFFFFFFFu;
        bool ok = micant::km::smp_baremetal::BareMetalSmpEngine::get().resumeThreadHandle(arg1, prevCnt, apic);
        if (!ok) {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            uint32_t targetPid = 0u;
            if (mp.findPidByPrimaryThreadHandle(arg1, targetPid) && mp.resumeProcessByPid(targetPid, prevCnt)) {
                __atomic_fetch_add(&s_procEnv71Cnt.primaryThreadsResumed, 1u, __ATOMIC_RELAXED);
                if (prevCnt == 1u) {
                    KiDispatchReadyProcessesToIdleAps();
                }
                ok = true;
            }
        }
        if (!ok) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        if (apic != 0xFFFFFFFFu) {
            UartSerial::print("  -> NtResumeThread (0x62): Resumed Suspended Thread Handle=0x");
            UartSerial::printHex64(arg1);
            UartSerial::print(" -> Dispatched via IPI 0x3E onto Physical APIC=");
            UartSerial::printDec(apic);
            UartSerial::print("\r\n");
        }
        if (arg2 != 0 && !micant::km::smap::copyToUser(arg2, &prevCnt, sizeof(prevCnt))) {
            return 0xC0000005ULL;
        }
        return 0ULL;
    }
    if (ssn == 0x63) { // NtSetInformationThread (Class 1=Priority, Class 2=AffinityMask)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        bool isSelf = (arg1 == static_cast<uint64_t>(-2LL));
        if (arg2 == micant::abi::MICA_THREAD_INFO_PRIORITY) {
            int32_t prio = 0;
            if (!micant::km::smap::copyFromUser(&prio, arg3, sizeof(prio))) return 0xC0000005ULL;
            bool ok = isSelf ? mp.setCurrentThreadPriority(prio) : hwSmp.setThreadPriorityHandle(arg1, prio);
            return ok ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if (arg2 == micant::abi::MICA_THREAD_INFO_AFFINITY) {
            uint64_t mask = 0;
            if (!micant::km::smap::copyFromUser(&mask, arg3, sizeof(mask))) return 0xC0000005ULL;
            if (mask == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            uint32_t onlineCores = hwSmp.getOnlineCoreCount();
            uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
            uint64_t prevMask = 0;
            bool ok = false;
            if (isSelf) {
                bool mustMigrate = false;
                ok = mp.setCurrentProcessAffinityForCore(0u, mp.getCurrentIndex(), mask, onlineMask, prevMask, mustMigrate);
                if (ok && mustMigrate) {
                    if (auto* bspKpcr = hwSmp.getKpcrMut(0u)) {
                        __atomic_fetch_add(&bspKpcr->prcb.crossCoreMigrations, 1ULL, __ATOMIC_RELAXED);
                    }
                }
            } else {
                ok = hwSmp.setThreadAffinityHandle(arg1, mask, prevMask);
            }
            if (!ok) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            return micant::km::smap::copyToUser(arg3, &prevMask, sizeof(prevMask)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_THREAD_INFO_IDEAL_PROCESSOR) {
            uint32_t newIdeal = 0u;
            if (!micant::km::smap::copyFromUser(&newIdeal, arg3, sizeof(newIdeal))) return 0xC0000005ULL;
            uint32_t onlineCores = hwSmp.getOnlineCoreCount();
            if (onlineCores == 0u) onlineCores = 1u;
            uint32_t prevIdeal = 0u;
            bool ok = false;
            if (isSelf) {
                uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;
                ok = (curPid != 0u) && mp.setProcessIdealProcessor(curPid, newIdeal, onlineCores, prevIdeal);
                if (ok) KiDispatchReadyProcessesToIdleAps();
            } else if ((arg1 & 0xFF000000ULL) == micant::km::smp_baremetal::SMP_THREAD_HANDLE_TAG) {
                ok = hwSmp.setThreadIdealProcessorHandle(arg1, newIdeal, prevIdeal);
            } else {
                uint32_t targetPid = static_cast<uint32_t>(arg1);
                if (auto* byTid = mp.findProcessByTid(targetPid)) {
                    targetPid = byTid->pid;
                }
                ok = mp.setProcessIdealProcessor(targetPid, newIdeal, onlineCores, prevIdeal);
                if (ok) KiDispatchReadyProcessesToIdleAps();
            }
            if (!ok) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            return micant::km::smap::copyToUser(arg3, &prevIdeal, sizeof(prevIdeal)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == micant::abi::MICA_THREAD_INFO_GROUP_AFFINITY) {
            micant::abi::MicaGroupAffinity reqAff{};
            if (!micant::km::smap::copyFromUser(&reqAff, arg3, sizeof(reqAff))) return 0xC0000005ULL;
            uint32_t onlineCores = hwSmp.getOnlineCoreCount();
            if (onlineCores == 0u) onlineCores = 1u;
            uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
            uint16_t prevGrp = 0u;
            uint64_t prevMask = 0ULL;
            uint32_t kickCore = micant::km::ps_baremetal::INVALID_CORE_SLOT;
            bool needBspMigrate = false;
            bool ok = false;
            if (isSelf) {
                uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;
                ok = (curPid != 0u) && mp.setGroupAffinity(curPid, reqAff.group, reqAff.mask, onlineMask, prevGrp, prevMask, kickCore, needBspMigrate);
            } else if ((arg1 & 0xFF000000ULL) == micant::km::smp_baremetal::SMP_THREAD_HANDLE_TAG) {
                if (reqAff.group == 0u) {
                    ok = hwSmp.setThreadAffinityHandle(arg1, reqAff.mask, prevMask);
                    prevGrp = 0u;
                }
            } else {
                uint32_t targetPid = static_cast<uint32_t>(arg1);
                if (auto* byTid = mp.findProcessByTid(targetPid)) targetPid = byTid->pid;
                ok = mp.setGroupAffinity(targetPid, reqAff.group, reqAff.mask, onlineMask, prevGrp, prevMask, kickCore, needBspMigrate);
            }
            if (!ok) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (kickCore != micant::km::ps_baremetal::INVALID_CORE_SLOT) hwSmp.sendRescheduleIpiToCore(kickCore);
            if (needBspMigrate) mp.noteCrossCoreMigration();
            KiDispatchReadyProcessesToIdleAps();
            micant::abi::MicaGroupAffinity prevOut{};
            prevOut.mask  = prevMask;
            prevOut.group = prevGrp;
            return micant::km::smap::copyToUser(arg3, &prevOut, sizeof(prevOut)) ? 0ULL : 0xC0000005ULL;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0x64) { // NtQuerySchedulerIrqlInfo (Live Hardware CR8 IRQL + KDPC + Priority Scheduler Telemetry)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& irql  = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();
        auto& mp    = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        if (arg2 != 0) {
            irql.runHardwareIrqlDpcSelfTest(0);
        }
        micant::abi::MicaSchedulerIrqlInfo info{};
        irql.fillTelemetry(info, 0);
        info.onlineCores           = hwSmp.getOnlineCoreCount();
        info.totalPrioritySwitches = mp.getTotalPrioritySwitches();
        info.totalPriorityBoosts   = mp.getTotalPriorityBoosts();
        info.totalThreadsCreated   = hwSmp.getTotalApR3ThreadsDispatched();
        info.totalThreadsSuspended = hwSmp.getTotalThreadsSuspended();
        info.totalThreadsResumed   = hwSmp.getTotalThreadsResumed();
        return micant::km::smap::copyToUser(arg1, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 37: Authentic NT IPC (NPFS Named/Anonymous Pipes & ALPC Ports), SMAP-Locked ---
    if (ssn == 0x24 && micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(arg1)) { // NtReadFile on NPFS Pipe
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t maxLen = static_cast<uint32_t>(arg3);
        if (maxLen > 4096u) maxLen = 4096u;
        if (arg2 == 0) return 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
        uint8_t kBuf[4096];
        uint32_t st = 0;
        uint64_t nRead = micant::km::ipc_baremetal::BareMetalPipeManager::get().readPipe(callerPid, arg1, kBuf, maxLen, st);
        if (nRead == micant::abi::MICA_IPC_WOULD_BLOCK) return micant::abi::MICA_IPC_WOULD_BLOCK;
        if (st != 0 && st != micant::abi::MICA_STATUS_MORE_DATA) {
            return 0xFFFFFFFF00000000ULL | static_cast<uint64_t>(st);
        }
        if (nRead > 0 && !micant::km::smap::copyToUser(arg2, kBuf, static_cast<size_t>(nRead))) {
            return 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
        }
        mp.wakeWaitersForIpc();
        if (st == micant::abi::MICA_STATUS_MORE_DATA) {
            return 0xFFFFFFFE00000000ULL | (nRead & 0xFFFFFFFFULL);
        }
        return nRead;
    }
    if (ssn == 0x25 && micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(arg3)) { // NtWriteFile on NPFS Pipe
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t len = static_cast<uint32_t>(arg2);
        if (len > 4096u) len = 4096u;
        if (arg1 == 0 && len > 0) return 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
        uint8_t kBuf[4096];
        if (len > 0 && !micant::km::smap::copyFromUser(kBuf, arg1, len)) {
            return 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
        }
        uint32_t st = 0;
        uint64_t nWritten = micant::km::ipc_baremetal::BareMetalPipeManager::get().writePipe(callerPid, arg3, kBuf, len, st);
        if (nWritten == micant::abi::MICA_IPC_WOULD_BLOCK) return micant::abi::MICA_IPC_WOULD_BLOCK;
        if (st != 0) return 0xFFFFFFFF00000000ULL | static_cast<uint64_t>(st);
        PumpPendingAsyncPipeIrps();
        mp.wakeWaitersForIpc();
        return nWritten;
    }
    if (ssn == 0x65) { // NtCreateNamedPipeFile (Named Pipe Server OR Anonymous CreatePipe Pair)
        micant::abi::MicaCreatePipeReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t h1 = 0, h2 = 0;
        uint32_t st = micant::km::ipc_baremetal::BareMetalPipeManager::get().createPipe(
            callerPid, req.name, req.openMode, req.pipeMode, req.handleAttributes, h1, h2
        );
        if (st == 0) {
            req.outServerOrReadHandle = h1;
            req.outWriteHandle        = h2;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ipc_baremetal::BareMetalPipeManager::get().closeHandle(callerPid, h1);
                if (h2) micant::km::ipc_baremetal::BareMetalPipeManager::get().closeHandle(callerPid, h2);
                return 0xC0000005ULL;
            }
            mp.wakeWaitersForIpc();
        }
        return st;
    }
    if (ssn == 0x66) { // NtFsControlFile (ConnectNamedPipe / DisconnectNamedPipe / PeekNamedPipe / WaitNamedPipeW)
        micant::abi::MicaPipeFsctlReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.pipeName[sizeof(req.pipeName) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t callerCr3 = curP ? curP->cr3Phys : HalpReadCr3Raw();
        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_LISTEN && (req.flags & 1u) != 0u && req.inBufVa != 0ULL) {
            micant::abi::MicaOverlapped ov{};
            if (!micant::km::smap::copyFromUser(&ov, req.inBufVa, sizeof(ov))) return 0xC0000005ULL;
            ov.internal     = micant::abi::MICA_STATUS_PENDING;
            ov.internalHigh = 0ULL;
            if (!micant::km::smap::copyToUser(req.inBufVa, &ov, sizeof(ov))) return 0xC0000005ULL;
            uint32_t cst = micant::km::ipc_baremetal::BareMetalPipeManager::get().startOverlappedConnect(
                callerPid, callerCr3, req.handle, req.inBufVa, ov.hEvent
            );
            return cst;
        }
        uint8_t peekBuf[512]{};
        if (req.outBufLen > sizeof(peekBuf)) req.outBufLen = sizeof(peekBuf);
        uint64_t res = micant::km::ipc_baremetal::BareMetalPipeManager::get().fsControlPipe(
            callerPid, req, (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_PEEK && req.outBufVa != 0) ? peekBuf : nullptr
        );
        if (res == micant::abi::MICA_IPC_WOULD_BLOCK) return micant::abi::MICA_IPC_WOULD_BLOCK;
        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_PEEK && res == 0) {
            if (req.outBufVa != 0 && req.outBytesRead > 0 &&
                !micant::km::smap::copyToUser(req.outBufVa, peekBuf, req.outBytesRead)) {
                return 0xC0000005ULL;
            }
        }
        if (req.fsctlCode == micant::abi::MICA_FSCTL_PIPE_DISCONNECT && res == 0) {
            mp.wakeWaitersForIpc();
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return res;
    }
    if (ssn == 0x67) { // NtAlpcCreatePort (\RPC Control\<name>)
        micant::abi::MicaAlpcCreatePortReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.portName[sizeof(req.portName) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().createPort(callerPid, req.portName, outH);
        if (st == 0) {
            req.outPortHandle = outH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                micant::km::ipc_baremetal::BareMetalAlpcManager::get().closeHandle(callerPid, outH);
                return 0xC0000005ULL;
            }
        }
        return st;
    }
    if (ssn == 0x68) { // NtAlpcConnectPort (Blocking Cross-CR3 Client -> Server Handshake)
        micant::abi::MicaAlpcConnectPortReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.portName[sizeof(req.portName) - 1] = '\0';
        uint8_t kConnBuf[micant::abi::MICA_ALPC_MAX_PAYLOAD]{};
        if (req.internalState == 0 && req.connectDataVa != 0 && req.connectDataLen > 0) {
            uint32_t n = (req.connectDataLen > sizeof(kConnBuf)) ? sizeof(kConnBuf) : req.connectDataLen;
            if (!micant::km::smap::copyFromUser(kConnBuf, req.connectDataVa, n)) return 0xC0000005ULL;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        uint8_t kReplyBuf[micant::abi::MICA_ALPC_MAX_PAYLOAD]{};
        bool wasNew = (req.internalState == 0);
        uint64_t res = micant::km::ipc_baremetal::BareMetalAlpcManager::get().connectPort(
            callerPid, callerTid, req,
            (wasNew && req.connectDataVa != 0 && req.connectDataLen > 0) ? kConnBuf : nullptr,
            kReplyBuf, sizeof(kReplyBuf)
        );
        if (res == micant::abi::MICA_IPC_WOULD_BLOCK) {
            // Persist outClientPortHandle & internalState so retry does not double-connect!
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
            if (wasNew) mp.wakeWaitersForIpc();
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }
        if (res == 0 && req.connectDataVa != 0 && req.outConnectDataLen > 0) {
            uint32_t n = (req.outConnectDataLen > sizeof(kReplyBuf)) ? sizeof(kReplyBuf) : req.outConnectDataLen;
            if (!micant::km::smap::copyToUser(req.connectDataVa, kReplyBuf, n)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return res;
    }
    if (ssn == 0x69) { // NtAlpcAcceptConnectPort
        micant::abi::MicaAlpcAcceptPortReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        uint8_t kRepBuf[micant::abi::MICA_ALPC_MAX_PAYLOAD]{};
        if (req.replyDataVa != 0 && req.replyDataLen > 0) {
            uint32_t n = (req.replyDataLen > sizeof(kRepBuf)) ? sizeof(kRepBuf) : req.replyDataLen;
            if (!micant::km::smap::copyFromUser(kRepBuf, req.replyDataVa, n)) return 0xC0000005ULL;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outSrvH = 0;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().acceptConnectPort(
            callerPid, req, (req.replyDataVa != 0 && req.replyDataLen > 0) ? kRepBuf : nullptr, outSrvH
        );
        if (st == 0) {
            req.outServerCommHandle = outSrvH;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                if (outSrvH) micant::km::ipc_baremetal::BareMetalAlpcManager::get().closeHandle(callerPid, outSrvH);
                return 0xC0000005ULL;
            }
            mp.wakeWaitersForIpc();
        }
        return st;
    }
    if (ssn == 0x6A) { // NtAlpcSendWaitReceivePort (Atomic Cross-CR3 RPC Request/Reply!)
        micant::abi::MicaAlpcSendWaitRecvReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        micant::abi::MicaAlpcMessagePacket sendPkt{};
        micant::abi::MicaAlpcMessagePacket recvPkt{};
        bool hasSend = (req.sendPacketVa != 0);
        bool hasRecv = (req.recvPacketVa != 0);
        bool wasUnsent = ((req.flags & micant::abi::MICA_ALPC_INTERNAL_SENT) == 0);
        if (hasSend && wasUnsent) {
            if (!micant::km::smap::copyFromUser(&sendPkt, req.sendPacketVa, sizeof(sendPkt))) return 0xC0000005ULL;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        uint64_t res = micant::km::ipc_baremetal::BareMetalAlpcManager::get().sendWaitReceive(
            callerPid, callerTid, req,
            hasSend ? &sendPkt : nullptr,
            hasRecv ? &recvPkt : nullptr
        );
        bool justSent = hasSend && wasUnsent && ((req.flags & micant::abi::MICA_ALPC_INTERNAL_SENT) != 0 || res == 0);
        if (justSent) mp.wakeWaitersForIpc();
        if (res == micant::abi::MICA_IPC_WOULD_BLOCK) {
            // Save INTERNAL_SENT flag back so wakeup retry receives without double-sending!
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
            if ((req.flags & micant::abi::MICA_ALPC_MSGFLG_NONBLOCK) != 0u) {
                return micant::abi::MICA_STATUS_TIMEOUT;
            }
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }
        if (res == 0 && hasRecv) {
            if (!micant::km::smap::copyToUser(req.recvPacketVa, &recvPkt, sizeof(recvPkt))) return 0xC0000005ULL;
        }
        req.outStatus = static_cast<uint32_t>(res);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return res;
    }
    if (ssn == 0x6B) { // NtQueryIpcTelemetry (Live NPFS Pipe & ALPC Port Accounting)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaIpcTelemetry tel{};
        micant::km::ipc_baremetal::BareMetalPipeManager::get().fillTelemetry(tel);
        micant::km::ipc_baremetal::BareMetalAlpcManager::get().fillTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 38: Authentic NT Security Reference Monitor (Se) Syscalls (0x6C..0x6F, 0x78, 0x79) ---
    if (ssn == 0x6C) { // NtOpenProcessToken (Per-Process Access Token Open + Integrity/SeDebug Check)
        micant::abi::MicaOpenTokenReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outH = 0;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().openProcessToken(
            callerPid, req.processHandle, req.desiredAccess, outH);
        req.outTokenHandle = outH;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0x6D) { // NtQueryInformationToken (Returns Canonical MicaTokenSnapshot)
        micant::abi::MicaQueryTokenReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        micant::abi::MicaTokenSnapshot snap{};
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().queryTokenSnapshot(
            callerPid, req.tokenHandle, snap);
        if (st != 0) return st;
        req.outReturnLen = static_cast<uint32_t>(sizeof(snap));
        if (req.outBufVa == 0 || req.bufLen < sizeof(snap)) {
            micant::km::smap::copyToUser(arg1, &req, sizeof(req));
            return micant::abi::MICA_STATUS_BUFFER_TOO_SMALL;
        }
        if (!micant::km::smap::copyToUser(req.outBufVa, &snap, sizeof(snap))) return 0xC0000005ULL;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x6E) { // NtAdjustPrivilegesToken (Enable/Disable/Remove Token Privileges)
        micant::abi::MicaAdjustPrivilegesReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().adjustPrivilegesToken(callerPid, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0x6F) { // NtFilterToken / NtDuplicateToken (Restricted Tokens, LUA De-Elevation & Integrity Downgrade)
        micant::abi::MicaFilterTokenReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().filterOrDuplicateToken(callerPid, req);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0x78) { // NtAccessCheck (Live Ring-0 SeAccessCheck on Caller-Supplied Security Descriptor + Token)
        micant::abi::MicaAccessCheckReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.securityDescriptorVa == 0) return micant::abi::MICA_STATUS_INVALID_SECURITY_DESCR;
        micant::abi::MicaSecurityDescriptor sd{};
        if (!micant::km::smap::copyFromUser(&sd, req.securityDescriptorVa, sizeof(sd))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t granted = 0, accStatus = 0;
        uint32_t st = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().accessCheck(
            callerPid, req.tokenHandle, sd, req.desiredAccess, granted, accStatus);
        if (st != 0) return st;
        req.outGrantedAccess = granted;
        req.outAccessStatus  = accStatus;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x79) { // NtQuerySecurityTelemetry (Live SRM Token & AccessCheck Counters)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto tel = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().getTelemetry();
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 39: Authentic NT I/O Completion Ports (IOCP) & Async OVERLAPPED I/O (0x7E, 0x7F, 0xA4..0xA7) ---
    if (ssn == 0x7E) { // NtCreateIoCompletion (Create IOCP OR Associate File/Pipe Handle with IOCP)
        micant::abi::MicaCreateIocpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outH = 0;
        uint32_t st = micant::km::io_baremetal::BareMetalIoCompletionManager::get().createOrAssociate(
            callerPid, req.fileHandle, req.existingIocpHandle, req.completionKey, req.maxConcurrency, outH
        );
        req.outIocpHandle = outH;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0x7F) { // NtSetIoCompletion (PostQueuedCompletionStatus)
        micant::abi::MicaSetIocpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::io_baremetal::BareMetalIoCompletionManager::get().postCompletion(
            callerPid, req.iocpHandle, req.completionKey, req.overlappedVa, req.status, req.bytesTransferred
        );
        if (st == 0) mp.wakeWaitersForIpc();
        return st;
    }
    if (ssn == 0xA4) { // NtRemoveIoCompletion (GetQueuedCompletionStatus w/ HPET Timeout & Multi-CR3/SMP Wake)
        micant::abi::MicaRemoveIocpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& iocp = micant::km::io_baremetal::BareMetalIoCompletionManager::get();

        PumpPendingAsyncPipeIrps();
        micant::abi::MicaIoCompletionPacket pkt{};
        uint32_t st = iocp.tryRemoveCompletion(callerPid, req.iocpHandle, pkt);
        if (st == 0u) {
            req.outCompletionKey    = pkt.completionKey;
            req.outOverlappedVa     = pkt.overlappedVa;
            req.outStatus           = pkt.status;
            req.outBytesTransferred = pkt.bytesTransferred;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
            return 0u;
        }
        if (st != micant::abi::MICA_STATUS_PENDING) return st; // e.g. STATUS_INVALID_HANDLE
        if (req.timeoutMs == 0ULL) return micant::abi::MICA_STATUS_TIMEOUT;

        bool infinite = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs == ~0ULL);
        uint64_t nowMs = HalpQueryMonotonicMs();
        if (!infinite) {
            if (req.internalDeadlineMs == 0ULL) {
                req.internalDeadlineMs = nowMs + req.timeoutMs;
                if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
            }
            if (nowMs >= req.internalDeadlineMs) return micant::abi::MICA_STATUS_TIMEOUT;
        }
        // If another CR3 process is Ready or a physical AP worker thread is active, yield/block cleanly!
        bool hasAp = HalpHasActiveSmpPeers(callerPid);
        bool hasPeerProc = mp.hasOtherReadyProcess();
        if (hasAp || hasPeerProc) {
            s_pendingIpcBlockDeadlineMs = infinite ? ~0ULL : req.internalDeadlineMs;
            return micant::abi::MICA_IPC_WOULD_BLOCK;
        }
        // Single-process finite timeout: wait accurately on live 100 MHz HPET silicon!
        if (!infinite) {
            while (HalpQueryMonotonicMs() < req.internalDeadlineMs) {
                if (iocp.tryRemoveCompletion(callerPid, req.iocpHandle, pkt) == 0u) {
                    req.outCompletionKey    = pkt.completionKey;
                    req.outOverlappedVa     = pkt.overlappedVa;
                    req.outStatus           = pkt.status;
                    req.outBytesTransferred = pkt.bytesTransferred;
                    return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
        return micant::abi::MICA_STATUS_TIMEOUT;
    }
    if (ssn == 0xA5) { // NtAsyncIoFile (Async OVERLAPPED Read/Write for NPFS Pipes + Offset NTFS/Ext4 Files)
        micant::abi::MicaAsyncIoReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.overlappedVa == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaOverlapped ov{};
        if (!micant::km::smap::copyFromUser(&ov, req.overlappedVa, sizeof(ov))) return 0xC0000005ULL;

        auto& mp   = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint64_t callerCr3 = curP ? curP->cr3Phys : HalpReadCr3Raw();
        auto& iocp = micant::km::io_baremetal::BareMetalIoCompletionManager::get();

        // Mark OVERLAPPED.internal = STATUS_PENDING before executing
        ov.internal     = micant::abi::MICA_STATUS_PENDING;
        ov.internalHigh = 0ULL;
        if (!micant::km::smap::copyToUser(req.overlappedVa, &ov, sizeof(ov))) return 0xC0000005ULL;

        uint32_t len = (req.length > 4096u) ? 4096u : req.length;
        uint8_t kBuf[4096];

        // Path A: Async OVERLAPPED I/O on NPFS Named/Anonymous Pipe!
        if (micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(req.fileHandle)) {
            auto& pipes = micant::km::ipc_baremetal::BareMetalPipeManager::get();
            if (req.isWrite) {
                if (len > 0 && !micant::km::smap::copyFromUser(kBuf, req.bufferVa, len)) return 0xC0000005ULL;
                uint32_t st = 0;
                uint64_t nw = pipes.writePipe(callerPid, req.fileHandle, kBuf, len, st);
                if (nw == micant::abi::MICA_IPC_WOULD_BLOCK) return micant::abi::MICA_IPC_WOULD_BLOCK;
                uint32_t xfer = (st == 0) ? static_cast<uint32_t>(nw) : 0u;
                ov.internal     = st;
                ov.internalHigh = xfer;
                micant::km::smap::copyToUser(req.overlappedVa, &ov, sizeof(ov));
                iocp.completeImmediateOverlapped(callerPid, req.fileHandle, req.overlappedVa, ov.hEvent, st, xfer);
                HalpSignalOverlappedEvent(callerPid, ov.hEvent);
                PumpPendingAsyncPipeIrps();
                mp.wakeWaitersForIpc();
                req.outBytesTransferred = xfer;
                req.outStatus           = st;
                micant::km::smap::copyToUser(arg1, &req, sizeof(req));
                return st;
            } else {
                uint32_t st = 0;
                uint64_t nr = pipes.readPipe(callerPid, req.fileHandle, kBuf, len, st);
                if (nr == micant::abi::MICA_IPC_WOULD_BLOCK) {
                    // Genuine non-blocking STATUS_PENDING (ERROR_IO_PENDING 997)! Will complete on peer write/close or CancelIoEx!
                    uint32_t qst = iocp.enqueuePendingIrp(
                        callerPid, callerCr3, req.fileHandle, req.bufferVa, len, req.overlappedVa, ov.hEvent
                    );
                    req.outBytesTransferred = 0u;
                    req.outStatus           = qst;
                    micant::km::smap::copyToUser(arg1, &req, sizeof(req));
                    return qst;
                }
                uint32_t xfer = (st == 0 || st == micant::abi::MICA_STATUS_MORE_DATA) ? static_cast<uint32_t>(nr) : 0u;
                if (xfer > 0 && !micant::km::smap::copyToUser(req.bufferVa, kBuf, xfer)) return 0xC0000005ULL;
                ov.internal     = st;
                ov.internalHigh = xfer;
                micant::km::smap::copyToUser(req.overlappedVa, &ov, sizeof(ov));
                if (st == 0u || st == micant::abi::MICA_STATUS_MORE_DATA) {
                    iocp.completeImmediateOverlapped(callerPid, req.fileHandle, req.overlappedVa, ov.hEvent, st, xfer);
                    HalpSignalOverlappedEvent(callerPid, ov.hEvent);
                }
                mp.wakeWaitersForIpc();
                req.outBytesTransferred = xfer;
                req.outStatus           = st;
                micant::km::smap::copyToUser(arg1, &req, sizeof(req));
                return st;
            }
        }

        // Path B: Offset-Addressed OVERLAPPED Read & Write on Live NVMe NTFS 3.1 or AHCI Linux Ext4!
        //         (Critical for SQLite winRead/winWrite & retail Win32 random-access file I/O!)
        ScopedFsIrqLock fsAsyncGuard;
        auto* he = lookupKernelFileHandle(req.fileHandle);
        if (!he || he->isDirectory) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        uint64_t byteOff = static_cast<uint64_t>(ov.offset) | (static_cast<uint64_t>(ov.offsetHigh) << 32);
        auto& cc = micant::km::cc_baremetal::BareMetalCacheManager::get();
        if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
            he->fileSize = cc.getCoherentFileSize(he->ccMapIdx, he->fileSize);
        }
        uint32_t actual = 0u;
        uint32_t st = 0u;

        if (req.isWrite) {
            // Offset-addressed OVERLAPPED Write (supports arbitrary length up to 64 KiB + gap zero-extension!)
            uint32_t reqTotal = req.length;
            if (reqTotal > 0u) {
                if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX &&
                    byteOff + static_cast<uint64_t>(reqTotal) <= 65536ULL) {
                    // Coherent Unified Cache Manager (Cc) offset write in 4 KiB chunks!
                    while (actual < reqTotal) {
                        uint32_t chunk = reqTotal - actual;
                        if (chunk > 4096u) chunk = 4096u;
                        if (!micant::km::smap::copyFromUser(kBuf, req.bufferVa + actual, chunk)) {
                            return 0xC0000005ULL;
                        }
                        size_t ccWr = 0u;
                        uint64_t newSz = he->fileSize;
                        if (!cc.copyWrite(he->ccMapIdx, byteOff + actual, kBuf, chunk,
                                          he->writeThrough, he->noBuffering, ccWr, newSz)) {
                            st = 0xC0000001u;
                            break;
                        }
                        he->fileSize = newSz;
                        actual += static_cast<uint32_t>(ccWr);
                        if (ccWr < chunk) break;
                    }
                    if (st == 0u && actual > 0u) {
                        he->cursor = byteOff + actual;
                        micant::km::fs_notify::BareMetalFsNotifyEngine::get().publishEvent(
                            micant::abi::MICA_FILE_ACTION_MODIFIED, he->origPath[0] ? he->origPath : he->path
                        );
                    }
                } else if (!he->isExt4 && byteOff + static_cast<uint64_t>(reqTotal) <= sizeof(s_ntfsSyscallWriteBuf)) {
                    // Direct uncached NTFS 3.1 read-modify-write + sparse gap zero-fill!
                    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                        (void)cc.flushMap(he->ccMapIdx, true, false, false, nullptr);
                        cc.detachFileHandle(he->ccMapIdx);
                        he->ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
                    }
                    auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
                    size_t existingLen = 0u;
                    if (he->fileSize > 0ULL) {
                        (void)ntfs.readFile(he->path, s_ntfsSyscallWriteBuf, sizeof(s_ntfsSyscallWriteBuf), existingLen);
                    }
                    if (byteOff > existingLen) {
                        std::memset(s_ntfsSyscallWriteBuf + existingLen, 0, static_cast<size_t>(byteOff - existingLen));
                    }
                    if (!micant::km::smap::copyFromUser(s_ntfsSyscallWriteBuf + byteOff, req.bufferVa, reqTotal)) {
                        return 0xC0000005ULL;
                    }
                    size_t newTotal = static_cast<size_t>(byteOff) + reqTotal;
                    if (existingLen > newTotal) newTotal = existingLen;
                    if (!ntfs.writeFile(he->path, s_ntfsSyscallWriteBuf, newTotal)) {
                        st = 0xC0000001u;
                    } else {
                        actual = reqTotal;
                        he->fileSize = newTotal;
                        he->cursor = byteOff + actual;
                        micant::km::fs_notify::BareMetalFsNotifyEngine::get().publishEvent(
                            micant::abi::MICA_FILE_ACTION_MODIFIED, he->origPath[0] ? he->origPath : he->path
                        );
                    }
                } else {
                    st = micant::abi::MICA_STATUS_INVALID_PARAMETER;
                }
            }
        } else {
            // Offset-addressed OVERLAPPED Read (Cc-coherent when cached, arbitrary chunked size when uncached!)
            if (byteOff < he->fileSize && req.length > 0u) {
                uint64_t rem64 = he->fileSize - byteOff;
                uint32_t toReadTotal = (static_cast<uint64_t>(req.length) < rem64)
                                     ? req.length : static_cast<uint32_t>(rem64);
                while (actual < toReadTotal) {
                    uint32_t chunk = toReadTotal - actual;
                    if (chunk > 4096u) chunk = 4096u;
                    size_t ar = 0u;
                    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX &&
                        byteOff + actual + chunk <= 65536ULL) {
                        if (!cc.copyRead(he->ccMapIdx, byteOff + actual, kBuf, chunk, he->noBuffering, ar)) {
                            st = 0xC0000001u;
                            break;
                        }
                    } else if (he->isExt4) {
                        micant::abi::MicaExt4ReadRangeReq rr{};
                        rr.inodeNum     = he->ext4Inode;
                        rr.byteOffset   = static_cast<uint32_t>(byteOff + actual);
                        rr.length       = chunk;
                        rr.dstKernelPtr = reinterpret_cast<uint64_t>(kBuf);
                        uint64_t rrInfo = 0;
                        if (dispatchExt4VfsIoctlLocked(micant::abi::MICA_IOCTL_EXT4_READ_RANGE, &rr, sizeof(rr), rrInfo) != 0) {
                            st = 0xC0000001u;
                            break;
                        }
                        ar = rr.outBytesRead;
                    } else {
                        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
                        if (!ntfs.readFileRange(he->mftRecordNumber, byteOff + actual, kBuf, chunk, ar)) {
                            st = 0xC0000001u;
                            break;
                        }
                    }
                    if (ar == 0u) break;
                    if (!micant::km::smap::copyToUser(req.bufferVa + actual, kBuf, ar)) {
                        return 0xC0000005ULL;
                    }
                    actual += static_cast<uint32_t>(ar);
                    if (ar < chunk) break;
                }
                if (st == 0u) he->cursor = byteOff + actual;
            }
        }
        ov.internal     = st;
        ov.internalHigh = actual;
        micant::km::smap::copyToUser(req.overlappedVa, &ov, sizeof(ov));
        iocp.completeImmediateOverlapped(callerPid, req.fileHandle, req.overlappedVa, ov.hEvent, st, actual);
        HalpSignalOverlappedEvent(callerPid, ov.hEvent);
        mp.wakeWaitersForIpc();
        req.outBytesTransferred = actual;
        req.outStatus           = st;
        micant::km::smap::copyToUser(arg1, &req, sizeof(req));
        return st;
    }
    if (ssn == 0xA6) { // NtCancelIoFileEx (CancelIoEx -> STATUS_CANCELLED 0xC0000120 + IOCP & Event Wake!)
        micant::abi::MicaCancelIoReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        micant::km::io_baremetal::CompletedIrpNotification cancelled[8]{};
        size_t n = micant::km::io_baremetal::BareMetalIoCompletionManager::get().cancelPendingIrps(
            callerPid, req.fileHandle, req.overlappedVa, cancelled, 8
        );
        for (size_t i = 0; i < n && i < 8; ++i) {
            HalpWriteOverlappedCompletion(
                cancelled[i].ownerCr3, cancelled[i].overlappedVa,
                micant::abi::MICA_STATUS_CANCELLED, 0u, nullptr, 0ULL, 0u
            );
            HalpSignalOverlappedEvent(cancelled[i].ownerPid, cancelled[i].hEvent);
        }
        if (n > 0) mp.wakeWaitersForIpc();
        req.outCancelledCount = static_cast<uint32_t>(n);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return (n > 0) ? 0ULL : static_cast<uint64_t>(micant::abi::MICA_STATUS_NOT_FOUND);
    }
    if (ssn == 0xA7) { // NtQueryIoTelemetry (Live IOCP & Async OVERLAPPED Counters)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto tel = micant::km::io_baremetal::BareMetalIoCompletionManager::get().getTelemetry();
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 41: Authentic NT Job Objects (PsJob) & User-Mode APCs (KeApc) (0xA8..0xAD, 0xB1) ---
    if (ssn == 0xA8) { // NtCreateJobObject / OpenJobObject
        micant::abi::MicaCreateJobReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.name[sizeof(req.name) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint64_t outH = 0;
        uint32_t st = micant::km::job_apc_baremetal::BareMetalJobManager::get().createOrOpenJob(
            callerPid, req.name, req.desiredAccess, (req.openExistingOnly != 0u), outH
        );
        req.outJobHandle = outH;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0xA9) { // NtAssignProcessToJobObject
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t targetPid = (arg2 == 0ULL || arg2 == ~0ULL) ? callerPid : static_cast<uint32_t>(arg2);
        const auto* tp = mp.findProcessByPid(targetPid);
        if (!tp || tp->state == micant::km::ps_baremetal::Cr3ProcState::Terminated ||
            tp->state == micant::km::ps_baremetal::Cr3ProcState::Free) {
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        micant::km::job_apc_baremetal::JobIocpBatch batch{};
        uint32_t st = micant::km::job_apc_baremetal::BareMetalJobManager::get().assignProcessToJob(
            callerPid, arg1, targetPid, batch
        );
        HalpDispatchJobIocpBatch(batch);
        return st;
    }
    if (ssn == 0xAA) { // NtSetInformationJobObject
        micant::abi::MicaJobInfoReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.bufVa == 0 || req.bufLen == 0 || req.bufLen > 256u) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        uint8_t kBuf[256]{};
        if (!micant::km::smap::copyFromUser(kBuf, req.bufVa, req.bufLen)) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        if (req.infoClass == micant::abi::MICA_JobObjectAssociateCompletionPortInformation) {
            if (req.bufLen < sizeof(micant::abi::MicaJobAssociateCompletionPort)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            micant::abi::MicaJobAssociateCompletionPort assoc{};
            std::memcpy(&assoc, kBuf, sizeof(assoc));
            if (assoc.completionPort != 0ULL &&
                !micant::km::io_baremetal::BareMetalIoCompletionManager::isIocpHandle(assoc.completionPort)) {
                return micant::abi::MICA_STATUS_INVALID_HANDLE;
            }
        }
        return micant::km::job_apc_baremetal::BareMetalJobManager::get().setInformation(
            callerPid, req.jobHandle, req.infoClass, kBuf, req.bufLen
        );
    }
    if (ssn == 0xAB) { // NtQueryInformationJobObject
        micant::abi::MicaJobInfoReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.bufVa == 0 || req.bufLen == 0 || req.bufLen > 256u) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        uint8_t kBuf[256]{};
        uint32_t retLen = 0;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t st = micant::km::job_apc_baremetal::BareMetalJobManager::get().queryInformation(
            callerPid, req.jobHandle, req.infoClass, kBuf, req.bufLen, retLen
        );
        if (st == 0u && retLen > 0u) {
            if (!micant::km::smap::copyToUser(req.bufVa, kBuf, retLen)) return 0xC0000005ULL;
        }
        req.outReturnLen = retLen;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return st;
    }
    if (ssn == 0xAC) { // NtTerminateJobObject
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        uint32_t killPids[16]{};
        size_t killCnt = 0;
        uint32_t st = micant::km::job_apc_baremetal::BareMetalJobManager::get().collectMembersForTerminate(
            callerPid, arg1, killPids, killCnt, 16
        );
        if (st != 0u) return st;
        uint32_t killed = 0;
        for (size_t i = 0; i < killCnt; ++i) {
            if (killPids[i] != callerPid &&
                HalpTerminateNonCurrentProcessFull(killPids[i], static_cast<uint32_t>(arg2), false)) {
                ++killed;
            }
        }
        UartSerial::print("  -> [PsJob] NtTerminateJobObject (0xAC): Terminated ");
        UartSerial::printDec(killed);
        UartSerial::print(" member process(es) with ExitCode=");
        UartSerial::printDec(static_cast<uint32_t>(arg2));
        UartSerial::print("\r\n");
        return 0ULL;
    }
    if (ssn == 0xAD) { // NtQueueApcThread (Queue FIFO User-Mode APC onto BSP or Physical AP Thread!)
        micant::abi::MicaQueueApcReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        const auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        uint32_t targetTid = 0, targetPid = 0;
        if (!HalpResolveApcTargetThread(req.threadHandle, callerPid, callerTid, targetTid, targetPid)) {
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        uint32_t st = micant::km::job_apc_baremetal::BareMetalApcManager::get().queueApc(
            targetTid, targetPid, req.apcRoutineVa, req.arg1, req.arg2, req.arg3
        );
        if (st == 0u) {
            mp.wakeWaiterForUserApc(targetTid);
        }
        return st;
    }
    if (ssn == 0xB1) { // NtQueryJobApcTelemetry
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaJobApcTelemetry tel{};
        micant::km::job_apc_baremetal::BareMetalJobManager::get().fillTelemetry(tel);
        micant::km::job_apc_baremetal::BareMetalApcManager::get().fillTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0x1C) { // NtSetInformationProcess (Class 21 = ProcessAffinityMask, Class 0x34 = ProcessMitigationPolicy!)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t targetPid = (arg1 == 0ULL || arg1 == static_cast<uint64_t>(-1LL))
            ? (mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u)
            : static_cast<uint32_t>(arg1);
        if (arg2 == micant::abi::MICA_PROCESS_INFO_QUOTA_LIMITS && arg3 != 0) {
            micant::abi::MicaWorkingSetQuotaReq qreq{};
            if (!micant::km::smap::copyFromUser(&qreq, arg3, sizeof(qreq))) return 0xC0000005ULL;
            auto* targetProc = mp.findProcessByPid(targetPid);
            if (!targetProc || targetProc->cr3Phys == 0) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            uint32_t trimmed = 0u;
            bool isEmptyWs = (qreq.minWorkingSetSize == ~0ULL && qreq.maxWorkingSetSize == ~0ULL);
            bool toModified = (qreq.flags & micant::abi::MICA_WS_TRIM_TO_MODIFIED) != 0u;
            size_t maxTrim = isEmptyWs ? 512u : 64u;
            trimmed = micant::km::mm_baremetal::BareMetalMemoryManager::get().trimProcessWorkingSet(
                targetProc->cr3Phys, targetProc->vadTable, maxTrim, toModified
            );
            if (trimmed > 0u) {
                (void)micant::km::smp_baremetal::BareMetalSmpEngine::get().broadcastTlbShootdownToAps();
            }
            qreq.outPagesTrimmed = trimmed;
            if (!micant::km::smap::copyToUser(arg3, &qreq, sizeof(qreq))) return 0xC0000005ULL;
            UartSerial::print("  -> [Mm/HMB] NtSetInformationProcess (0x1C WorkingSetTrim): PID=");
            UartSerial::printDec(targetPid);
            UartSerial::print(" Trimmed=");
            UartSerial::printDec(trimmed);
            UartSerial::print(" FreePFN=");
            UartSerial::printDec(static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalPfnAllocator::get().getFreePages()));
            UartSerial::print(" HmbActive=");
            UartSerial::printDec(static_cast<uint32_t>(micant::km::hmb_pagefile::HmbPagefileManager::get().getAllocatedSlots()));
            UartSerial::print(" -> STATUS_SUCCESS\r\n");
            return 0ULL;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_MITIGATION_POLICY && arg3 != 0) {
            micant::abi::MicaProcessMitigationPolicyReq req{};
            if (!micant::km::smap::copyFromUser(&req, arg3, sizeof(req))) return 0xC0000005ULL;
            if (!mp.setProcessMitigationPolicy(targetPid, req.policyId, req.flags)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            UartSerial::print("  -> [Sec] NtSetInformationProcess (0x1C MitigationPolicy): PID=");
            UartSerial::printDec(targetPid);
            UartSerial::print(" Policy=");
            UartSerial::printDec(req.policyId);
            UartSerial::print(" Flags=0x");
            UartSerial::printHex32(req.flags);
            UartSerial::print(" -> STATUS_SUCCESS\r\n");
            return 0ULL;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_PRIORITY_CLASS && arg3 != 0) {
            uint32_t win32Class = 0u;
            if (!micant::km::smap::copyFromUser(&win32Class, arg3, sizeof(win32Class))) return 0xC0000005ULL;
            if (!mp.setProcessPriorityClass(targetPid, win32Class)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            UartSerial::print("  -> [Ke] NtSetInformationProcess (0x1C PriorityClass): PID=");
            UartSerial::printDec(targetPid);
            UartSerial::print(" Class=0x");
            UartSerial::printHex32(win32Class);
            UartSerial::print(" -> STATUS_SUCCESS\r\n");
            return 0ULL;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_SESSION_ID) {
            if (arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            uint32_t newSessionId = 0u;
            if (!micant::km::smap::copyFromUser(&newSessionId, arg3, sizeof(newSessionId))) return 0xC0000005ULL;
            if (!mp.setProcessSessionId(targetPid, newSessionId)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            return 0ULL;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_GROUP_AFFINITY && arg3 != 0) {
            micant::abi::MicaGroupAffinity ga{};
            if (!micant::km::smap::copyFromUser(&ga, arg3, sizeof(ga))) return 0xC0000005ULL;
            auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
            uint32_t onlineCores = hwSmp.getOnlineCoreCount();
            uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
            uint16_t prevGrp = 0u;
            uint64_t prevMask = 0ULL;
            uint32_t kickCore = micant::km::ps_baremetal::INVALID_CORE_SLOT;
            bool needBspMigrate = false;
            if (!mp.setGroupAffinity(targetPid, ga.group, ga.mask, onlineMask, prevGrp, prevMask, kickCore, needBspMigrate)) {
                return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            }
            if (kickCore != micant::km::ps_baremetal::INVALID_CORE_SLOT) hwSmp.sendRescheduleIpiToCore(kickCore);
            if (needBspMigrate) mp.noteCrossCoreMigration();
            KiDispatchReadyProcessesToIdleAps();
            return 0ULL;
        }
        if (arg2 != micant::abi::MICA_PROCESS_INFO_AFFINITY_MASK || arg3 == 0) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        uint64_t reqMask = 0;
        if (!micant::km::smap::copyFromUser(&reqMask, arg3, sizeof(reqMask))) return 0xC0000005ULL;
        if (reqMask == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        uint32_t onlineCores = hwSmp.getOnlineCoreCount();
        uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
        uint64_t prevMask = 0;
        uint32_t kickCore = micant::km::ps_baremetal::INVALID_CORE_SLOT;
        bool needBspMigrate = false;
        if (!mp.setProcessAffinityMask(targetPid, reqMask, onlineMask, prevMask, kickCore, needBspMigrate)) {
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if (kickCore != micant::km::ps_baremetal::INVALID_CORE_SLOT) {
            hwSmp.sendRescheduleIpiToCore(kickCore);
        }
        if (needBspMigrate) {
            mp.noteCrossCoreMigration();
            if (auto* bspKpcr = hwSmp.getKpcrMut(0u)) {
                __atomic_fetch_add(&bspKpcr->prcb.crossCoreMigrations, 1ULL, __ATOMIC_RELAXED);
            }
        }
        KiDispatchReadyProcessesToIdleAps();
        UartSerial::print("  -> [KPRCB] NtSetInformationProcess (0x1C Affinity): PID=");
        UartSerial::printDec(targetPid);
        UartSerial::print(" Mask=0x");
        UartSerial::printHex64(reqMask & onlineMask);
        UartSerial::print(" -> STATUS_SUCCESS\r\n");
        return 0ULL;
    }
    if (ssn == 0xB2) { // NtQueryKprcbTelemetry (Per-CPU KPRCB Parallel CR3 Scheduling Telemetry!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaKprcbTelemetry tel{};
        HalpFillKprcbTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB3) { // NtQueryBootHalSecurity (Milestone 43: Boot KASLR, Kernel W^X, I/O APIC, RTC, ACPI S5 & CPU Sec!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaBootHalSecTelemetry tel{};
        HalpFillBootHalSecTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB4) { // NtGenRandom (Hardware-Seeded RFC 8439 ChaCha20 CSPRNG, SMAP-Hardened)
        if (arg1 == 0 || arg2 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        size_t reqLen = static_cast<size_t>(arg2);
        if (reqLen > 4096u) reqLen = 4096u;
        uint8_t kRand[4096]{};
        if (!micant::km::sec_baremetal::BareMetalKernelSec::get().generateRandomBytes(kRand, reqLen)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        return micant::km::smap::copyToUser(arg1, kRand, reqLen) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB5) { // NtQueryHalTelemetry (Milestone 45: 100% Clean-Room Windows NT x64 HAL Telemetry)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaHalFullTelemetry tel{};
        HalpFillHalFullTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB6) { // NtQueryCpuSecurityTelemetry (Milestone 46: 100% Clean-Room Windows NT x64 CPU Security)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        const auto* curP = mp.getCurrentProcess();
        uint64_t callerKCr3 = curP ? curP->cr3Phys : 0ULL;
        if (callerKCr3 == 0ULL) {
#if defined(__x86_64__)
            __asm__ __volatile__("mov %%cr3, %0" : "=r"(callerKCr3));
#endif
        }
        uint32_t callerMit = curP ? curP->mitigationFlags : micant::abi::MICA_MITFLAG_DEP_PERMANENT;
        micant::abi::MicaCpuSecurityTelemetry tel{};
        HalpFillCpuSecurityTelemetry(tel, callerKCr3, callerMit);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB7) { // NtQuerySchedulerSmpTelemetry (Milestone 47: 100% Clean-Room Windows NT x64 Scheduler & SMP!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        micant::abi::MicaSchedulerSmpTelemetry tel{};
        HalpFillSchedulerSmpTelemetry(tel, mp.getCurrentProcess());
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB8) { // NtQueryHmbMmTelemetry (Milestone 48: 100% Clean-Room HMB 2.0 + Windows NT Mm/VMM Telemetry!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaHmbMmTelemetry tel{};
        HalpFillHmbMmTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xB9 || ssn == 0xBA) { // NtLockVirtualMemory (0xB9) / NtUnlockVirtualMemory (0xBA)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaLockVmReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.baseAddress < micant::km::mm_baremetal::USER_SPACE_MIN || req.regionSize == 0) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& vadTbl = micant::km::mm_baremetal::BareMetalVadTable::get();
        const auto* vad = vadTbl.findVad(req.baseAddress);
        if (!vad || (req.baseAddress + req.regionSize) > vad->endVa) {
            return 0xC0000005ULL;
        }
        uint64_t cr3Phys = HalpReadCr3Raw() & micant::km::mm_baremetal::PTE_PHYS_MASK;
        bool doLock = (ssn == 0xB9);
        uint32_t affected = micant::km::mm_baremetal::BareMetalPaging::lockPageRange(
            cr3Phys, req.baseAddress, static_cast<size_t>(req.regionSize), doLock
        );
        req.outPagesAffected = affected;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        UartSerial::print(doLock ? "  -> [Mm/HMB] NtLockVirtualMemory (0xB9): VA=0x"
                                 : "  -> [Mm/HMB] NtUnlockVirtualMemory (0xBA): VA=0x");
        UartSerial::printHex64(req.baseAddress);
        UartSerial::print(" Pages=");
        UartSerial::printDec(affected);
        UartSerial::print(" LockedPFN=");
        UartSerial::printDec(static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalPfnAllocator::get().getLockedPages()));
        UartSerial::print(" -> STATUS_SUCCESS\r\n");
        return 0ULL;
    }
    if (ssn == 0xBB) { // NtFlushVirtualMemory (FlushViewOfFile: clear PTE_DIRTY & record flushed section pages!)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaLockVmReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.baseAddress < micant::km::mm_baremetal::USER_SPACE_MIN || req.regionSize == 0) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& vadTbl = micant::km::mm_baremetal::BareMetalVadTable::get();
        const auto* vad = vadTbl.findVad(req.baseAddress);
        if (!vad || (req.baseAddress + req.regionSize) > vad->endVa) {
            return 0xC0000005ULL;
        }
        uint64_t cr3Phys = HalpReadCr3Raw() & micant::km::mm_baremetal::PTE_PHYS_MASK;
        uint64_t startVa = req.baseAddress & ~micant::km::mm_baremetal::PAGE_MASK_4KB;
        uint64_t endVa   = (req.baseAddress + req.regionSize + micant::km::mm_baremetal::PAGE_MASK_4KB)
                         & ~micant::km::mm_baremetal::PAGE_MASK_4KB;
        uint32_t flushed = 0u;
        bool anyPteDirty = false;
        for (uint64_t va = startVa; va < endVa; va += micant::km::mm_baremetal::PAGE_SIZE_4KB) {
            uint64_t raw = micant::km::mm_baremetal::BareMetalPaging::getRawPte(cr3Phys, va);
            if ((raw & micant::km::mm_baremetal::PTE_PRESENT) != 0) {
                if ((raw & micant::km::mm_baremetal::PTE_DIRTY) != 0) {
                    anyPteDirty = true;
                    micant::km::mm_baremetal::BareMetalPaging::setRawLeafPte(
                        cr3Phys, va, raw & ~micant::km::mm_baremetal::PTE_DIRTY
                    );
                }
                flushed++;
            }
        }
        // Milestone 55: Coherent Cc <-> Mm write-back on FlushViewOfFile for file-backed sections!
        {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
            uint32_t ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
            uint32_t startPg = 0, mappedPgs = 0;
            bool viewWritable = false;
            if (micant::km::section_baremetal::BareMetalSectionManager::get().lookupViewCcRange(
                    callerPid, req.baseAddress, ccMapIdx, startPg, mappedPgs, viewWritable) && viewWritable) {
                (void)anyPteDirty;
                micant::km::cc_baremetal::BareMetalCacheManager::get().markSectionPagesDirty(
                    ccMapIdx, startPg, mappedPgs, true
                );
            }
        }
        if (flushed > 0u) {
            micant::km::mm_baremetal::BareMetalMemoryManager::get().recordFlushedSectionPages(flushed);
        }
        req.outPagesAffected = flushed;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return 0ULL;
    }

    // --- Milestone 49: 100% Clean-Room NT Object Manager (Ob) & Modern Synchronization Syscalls (0xBC..0xC3) ---
    if (ssn == 0xBC) { // NtQueryObFullTelemetry
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaObFullTelemetry tel{};
        micant::km::ob_sync::BareMetalDispatcherManager::get().queryFullTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xBD) { // NtDirectoryObjectOp (Create / Open / Query NT Object Directories)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaDirectoryObjReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.path[sizeof(req.path) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (req.op == micant::abi::MICA_DIR_OP_CREATE) {
            uint64_t outH = 0;
            uint32_t st = disp.createDirectoryObject(callerPid, req.path, req.desiredAccess, req.handleAttributes, outH);
            if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
                req.handle = outH;
                if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                    disp.closeHandle(callerPid, outH);
                    return 0xC0000005ULL;
                }
            }
            return st;
        }
        if (req.op == micant::abi::MICA_DIR_OP_OPEN) {
            uint64_t outH = 0;
            uint32_t st = disp.openDirectoryObject(callerPid, req.path, req.desiredAccess, req.handleAttributes, outH);
            if (st == 0) {
                req.handle = outH;
                if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                    disp.closeHandle(callerPid, outH);
                    return 0xC0000005ULL;
                }
            }
            return st;
        }
        if (req.op == micant::abi::MICA_DIR_OP_QUERY) {
            if (arg2 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            micant::abi::MicaDirectoryQueryResp resp{};
            uint32_t st = disp.queryDirectoryObject(callerPid, req.handle, resp);
            if (st != 0) return st;
            return micant::km::smap::copyToUser(arg2, &resp, sizeof(resp)) ? 0ULL : 0xC0000005ULL;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0xBE) { // NtSymbolicLinkOp (Create / Open / Query / Chained Resolve with Cycle Guard)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaSymlinkObjReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.path[sizeof(req.path) - 1]     = '\0';
        req.target[sizeof(req.target) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (req.op == micant::abi::MICA_SYMLINK_OP_CREATE) {
            uint64_t outH = 0;
            uint32_t st = disp.createSymbolicLinkObject(
                callerPid, req.path, req.target, req.desiredAccess, req.handleAttributes, outH);
            if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
                req.handle = outH;
                if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                    disp.closeHandle(callerPid, outH);
                    return 0xC0000005ULL;
                }
            }
            return st;
        }
        if (req.op == micant::abi::MICA_SYMLINK_OP_OPEN) {
            uint64_t outH = 0;
            uint32_t st = disp.openSymbolicLinkObject(callerPid, req.path, req.desiredAccess, req.handleAttributes, outH);
            if (st == 0) {
                req.handle = outH;
                if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) {
                    disp.closeHandle(callerPid, outH);
                    return 0xC0000005ULL;
                }
            }
            return st;
        }
        if (req.op == micant::abi::MICA_SYMLINK_OP_QUERY) {
            uint32_t st = disp.querySymbolicLinkObject(callerPid, req.handle, req.target, sizeof(req.target));
            if (st != 0) return st;
            return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        }
        if (req.op == micant::abi::MICA_SYMLINK_OP_RESOLVE) {
            uint32_t hops = 0u;
            uint32_t st = disp.resolveSymbolicLinkChain(req.path, req.target, sizeof(req.target), hops);
            req.outHopCount = hops;
            if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
            return st;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0xBF) { // NtMakeObjectPermanentOp / NtCompareObjects (arg1=op, arg2=h1, arg3=h2)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (arg1 == micant::abi::MICA_PERM_OP_MAKE_PERMANENT) {
            return disp.setObjectPermanent(callerPid, arg2, true);
        }
        if (arg1 == micant::abi::MICA_PERM_OP_MAKE_TEMPORARY) {
            return disp.setObjectPermanent(callerPid, arg2, false);
        }
        if (arg1 == micant::abi::MICA_PERM_OP_COMPARE_HANDLES) {
            return disp.compareObjectHandles(callerPid, arg2, arg3);
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0xC0) { // NtPulseEvent (Signal, Wake Current Waiters on BSP + APs, Reset Nonsignaled!)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        int32_t prevState = 0;
        uint32_t objIdx = ~0u;
        bool manualReset = false;
        uint32_t st = disp.pulseEventBegin(callerPid, arg1, prevState, objIdx, manualReset);
        if (st == 0) {
            mp.wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
            uint64_t tStart = HalpQueryMonotonicMs();
            while (true) {
                int32_t curSig = 0;
                uint32_t apWaiters = 0;
                disp.getPulseWaitState(objIdx, curSig, apWaiters);
                if (apWaiters == 0u) break;
                if (!manualReset && curSig == 0) break;
                if (HalpQueryMonotonicMs() - tStart >= 5ULL) break;
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
            disp.pulseEventFinishReset(objIdx);
            if (arg2 != 0 && !micant::km::smap::copyToUser(arg2, &prevState, sizeof(prevState))) return 0xC0000005ULL;
        }
        return st;
    }
    if (ssn == 0xC2) { // NtWaitOnAddress (Kernel-Assisted SMP Futex / KeyedEvent Wait on BSP)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaWaitAddressReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.addressVa < micant::km::mm_baremetal::USER_SPACE_MIN ||
            (req.valueSize != 1u && req.valueSize != 2u && req.valueSize != 4u && req.valueSize != 8u)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curP = mp.getCurrentProcess();
        uint32_t callerPid = curP ? curP->pid : 4u;
        uint32_t callerTid = curP ? curP->tid : 4u;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();

        // Register waiter BEFORE reading user memory (zero lost-wakeup window!)
        int slot = disp.registerAddressWaiter(callerPid, callerTid, req.addressVa);
        if (slot < 0) return micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES;

        uint64_t curVal = 0ULL;
        if (!micant::km::smap::copyFromUser(&curVal, req.addressVa, req.valueSize)) {
            disp.unregisterAddressWaiter(slot);
            return 0xC0000005ULL;
        }
        uint64_t mask = (req.valueSize == 8u) ? ~0ULL : ((1ULL << (req.valueSize * 8u)) - 1ULL);
        if ((curVal & mask) != (req.compareValue & mask)) {
            disp.unregisterAddressWaiter(slot);
            return micant::abi::MICA_STATUS_SUCCESS; // Value already changed -> return immediately!
        }
        if (req.timeoutMs == 0ULL) {
            disp.unregisterAddressWaiter(slot);
            disp.noteTimeout();
            return micant::abi::MICA_STATUS_TIMEOUT;
        }

        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t deadlineMs = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs == ~0ULL)
            ? ~0ULL : (startMs + req.timeoutMs);
        disp.noteWaitBlock();
        uint32_t res = micant::abi::MICA_STATUS_SUCCESS;
        while (!disp.isAddressWaiterWoken(slot)) {
            KiDispatchReadyProcessesToIdleAps();
            uint64_t nowMs = HalpQueryMonotonicMs();
            mp.wakeWaitersForDispatcherObjects(nowMs);
            if (deadlineMs != ~0ULL && nowMs >= deadlineMs) {
                disp.noteTimeout();
                res = micant::abi::MICA_STATUS_TIMEOUT;
                break;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        if (res == micant::abi::MICA_STATUS_SUCCESS) disp.noteWaitWakeup();
        disp.unregisterAddressWaiter(slot);
        return res;
    }
    if (ssn == 0xC3) { // NtWakeByAddress (arg1=addressVa, arg2=MICA_WAKE_ADDR_SINGLE or ALL)
        if (arg1 < micant::km::mm_baremetal::USER_SPACE_MIN) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        bool wakeAll = (arg2 == micant::abi::MICA_WAKE_ADDR_ALL);
        (void)micant::km::ob_sync::BareMetalDispatcherManager::get().wakeByAddress(callerPid, arg1, wakeAll);
        return micant::abi::MICA_STATUS_SUCCESS;
    }

    // --- Milestone 50: Per-Object Security Descriptors (0xC4/0xC5) & Ob Scale Telemetry (0xC6) ---
    if (ssn == 0xC4) { // NtSetSecurityObject (arg1=handle, arg2=const MicaSecurityDescriptor*)
        if (arg2 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaSecurityDescriptor sd{};
        if (!micant::km::smap::copyFromUser(&sd, arg2, sizeof(sd))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        return micant::km::ob_sync::BareMetalDispatcherManager::get().setObjectSecurity(callerPid, arg1, sd);
    }
    if (ssn == 0xC5) { // NtQuerySecurityObject (arg1=handle, arg2=MicaSecurityDescriptor*)
        if (arg2 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        micant::abi::MicaSecurityDescriptor sd{};
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().queryObjectSecurity(callerPid, arg1, sd);
        if (st != 0) return st;
        return micant::km::smap::copyToUser(arg2, &sd, sizeof(sd)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xC6) { // NtQueryObScaleTelemetry (arg1=MicaObScaleTelemetry*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerSid = mp.getCurrentProcess() ? mp.getCurrentProcess()->sessionId : 0u;
        micant::abi::MicaObScaleTelemetry tel{};
        micant::km::ob_sync::BareMetalDispatcherManager::get().queryScaleTelemetry(callerSid, tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 51: Dynamic NUMA/1GiB VM (0xC7), Windows CPU Sets (0xC8/0xC9), Scale Telemetry (0xCA), Modified Writer (0xCB) ---
    if (ssn == 0xC7) { // NtAllocateVirtualMemoryEx (arg1=MicaAllocVmExReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAllocVmExReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto* curProc = mp.getCurrentProcess();
        if (!curProc || curProc->cr3Phys == 0) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        uint64_t baseVa = req.baseAddress;
        uint64_t firstPhys = 0;
        uint32_t actualNode = 0;
        uint32_t pageShift = 12;
        micant::NtStatus st = curProc->vadTable.allocateVirtualMemoryEx(
            curProc->cr3Phys, baseVa, static_cast<size_t>(req.regionSize),
            req.allocType, req.protect, req.preferredNode,
            firstPhys, actualNode, pageShift
        );
        if (!NT_SUCCESS(st)) return static_cast<uint64_t>(static_cast<uint32_t>(st));
        req.outBaseAddress   = baseVa;
        req.outPhysAddr      = firstPhys;
        req.outNodeId        = actualNode;
        req.outPageSizeShift = pageShift;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        UartSerial::print("  -> [Mm/M51] NtAllocateVirtualMemoryEx (0xC7): VA=0x");
        UartSerial::printHex64(baseVa);
        UartSerial::print(" PA=0x");
        UartSerial::printHex64(firstPhys);
        UartSerial::print(" Node=");
        UartSerial::printDec(actualNode);
        UartSerial::print(" Shift=");
        UartSerial::printDec(pageShift);
        UartSerial::print(" -> STATUS_SUCCESS\r\n");
        return 0ULL;
    }
    if (ssn == 0xC8) { // NtQuerySystemCpuSets (arg1=MicaCpuSetInfo*, arg2=maxCount, arg3=uint32_t* outCount)
        if (arg1 == 0 || arg2 == 0 || arg3 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& smp  = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        uint32_t online = smp.getOnlineCoreCount();
        if (online == 0u) online = 1u;
        if (online > 16u) online = 16u;
        uint32_t count = (static_cast<uint32_t>(arg2) < online) ? static_cast<uint32_t>(arg2) : online;
        micant::abi::MicaCpuSetInfo sets[16]{};
        for (uint32_t c = 0; c < count; ++c) {
            uint32_t apicId = c;
            if (const auto* kp = smp.getKpcr(c)) apicId = kp->hardwareApicId;
            sets[c].id                    = 0x100u + c;
            sets[c].group                 = static_cast<uint16_t>(c / 64u);
            sets[c].logicalProcessorIndex = static_cast<uint8_t>(c % 64u);
            sets[c].coreIndex             = static_cast<uint8_t>(c);
            sets[c].lastLevelCacheIndex   = static_cast<uint8_t>(acpi.getNumaNodeForApic(apicId));
            sets[c].numaNodeIndex         = static_cast<uint8_t>(acpi.getNumaNodeForApic(apicId));
            sets[c].efficiencyClass       = 0u;
            sets[c].schedulingClass       = 0u;
            sets[c].allFlags              = 0u;
        }
        if (!micant::km::smap::copyToUser(arg1, sets, count * sizeof(micant::abi::MicaCpuSetInfo))) return 0xC0000005ULL;
        if (!micant::km::smap::copyToUser(arg3, &count, sizeof(count))) return 0xC0000005ULL;
        return 0ULL;
    }
    if (ssn == 0xC9) { // NtSetCpuSetInformation (arg1=const MicaSetCpuSetsReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaSetCpuSetsReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.count > 8u) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp    = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        uint32_t onlineCores = hwSmp.getOnlineCoreCount();
        if (onlineCores == 0u) onlineCores = 1u;
        uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
        uint64_t csMask = 0ULL;
        for (uint32_t i = 0; i < req.count; ++i) {
            if (req.cpuSetIds[i] < 0x100u) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            uint32_t coreIdx = req.cpuSetIds[i] - 0x100u;
            if (coreIdx >= onlineCores) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            csMask |= (1ULL << coreIdx);
        }
        bool isSelf = (req.targetHandle == 0ULL || req.targetHandle == static_cast<uint64_t>(-1LL) ||
                       req.targetHandle == static_cast<uint64_t>(-2LL));
        uint32_t targetPid = isSelf ? (mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u)
                                    : static_cast<uint32_t>(req.targetHandle);
        if (!isSelf) {
            if (auto* byTid = mp.findProcessByTid(targetPid)) targetPid = byTid->pid;
        }
        uint32_t kickCore = micant::km::ps_baremetal::INVALID_CORE_SLOT;
        bool needBspMigrate = false;
        if (!mp.setCpuSetMask(targetPid, req.isThread != 0u, csMask, onlineMask, kickCore, needBspMigrate)) {
            return micant::abi::MICA_STATUS_INVALID_HANDLE;
        }
        if (kickCore != micant::km::ps_baremetal::INVALID_CORE_SLOT) hwSmp.sendRescheduleIpiToCore(kickCore);
        if (needBspMigrate) mp.noteCrossCoreMigration();
        KiDispatchReadyProcessesToIdleAps();
        return 0ULL;
    }
    if (ssn == 0xCA) { // NtQueryMmSchedScaleTelemetry (arg1=MicaMmSchedScaleTelemetry*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& pfn   = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
        auto& lists = micant::km::mm_baremetal::BareMetalPageListStore::get();
        auto& kp    = micant::km::mm_baremetal::BareMetalHmbKernelPool::get();
        auto& mp    = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        auto& job   = micant::km::job_apc_baremetal::BareMetalJobManager::get();
        auto& smp   = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        uint32_t online = smp.getOnlineCoreCount();
        if (online == 0u) online = 1u;

        micant::abi::MicaMmSchedScaleTelemetry tel{};
        tel.magic                    = 0x4D533531u; // 'MS51'
        tel.pfnSegmentCount          = pfn.getSegmentCount();
        tel.pfnTotalPagesAllSegments = pfn.getTotalPages();
        tel.pfnFreePagesAllSegments  = pfn.getFreePages();
        tel.numaNodeCount            = pfn.getNumaNodeCount();
        tel.cpuSupports1GbPages      = pfn.getCpuSupports1Gb();
        pfn.getNumaStats(tel.numaNodePages, tel.numaNodeFreePages, tel.numaNodeAllocs);
        tel.hugePages1GbTotal        = pfn.getHuge1GbTotal();
        tel.hugePages1GbActive       = pfn.getHuge1GbActive();
        tel.hugePages1GbAllocCount   = pfn.getHuge1GbAllocCount();
        tel.hugePages1GbFreeCount    = pfn.getHuge1GbFreeCount();
        tel.zeroedListCount          = pfn.getZeroedListCount();
        tel.freeListCount            = pfn.getFreeListCount();
        tel.standbyListCount         = lists.getStandbyCount();
        tel.modifiedListCount        = lists.getModifiedCount();
        tel.softFaultsFromModified   = lists.getSoftFaultsFromModified();
        tel.softFaultsFromStandby    = lists.getSoftFaultsFromStandby();
        tel.modifiedWriterRuns       = lists.getModifiedWriterRuns();
        tel.modifiedPagesFlushed     = lists.getModifiedPagesFlushed();
        tel.zeroThreadRuns           = pfn.getZeroThreadRuns();
        tel.zeroThreadPagesScrubbed  = pfn.getZeroThreadPagesScrubbed();
        tel.kpoolDynamicPagesActive  = kp.getDynamicPagesActive();
        tel.kpoolDynamicPagesPeak    = kp.getDynamicPagesPeak();
        tel.kpoolDynamicAllocs       = kp.getDynamicAllocs();
        tel.kpoolDynamicFrees        = kp.getDynamicFrees();
        tel.kpoolBigPoolActive       = kp.getBigPoolActive();
        tel.kpoolBigPoolAllocs       = kp.getBigPoolAllocs();
        tel.kpoolBigPoolFrees        = kp.getBigPoolFrees();
        tel.kpoolBigPoolBytesInUse   = kp.getBigPoolBytesInUse();
        tel.activeGroupCount         = (online + 63u) / 64u;
        tel.maxGroupCount            = 1u;
        tel.cpuSetCount              = online;
        tel.cpuSetDispatches         = mp.getCpuSetDispatches();
        tel.groupAffinitySwitches    = mp.getGroupAffinitySwitches();
        tel.jobCpuRateThrottles      = job.getTotalCpuRateThrottles();
        tel.jobCpuRateWindowResets   = job.getTotalCpuRateWindowResets();
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xCB) { // NtFlushModifiedPagesMica (arg1=MicaFlushModifiedReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaFlushModifiedReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.outPagesWrittenToHmb   = 0u;
        req.outPagesMovedToStandby = 0u;
        req.outPagesZeroed         = 0u;
        if (req.flags == 0u || (req.flags & micant::abi::MICA_FLUSH_MOD_RUN_WRITER) != 0u) {
            uint32_t movedStandby = 0u;
            req.outPagesWrittenToHmb = micant::km::mm_baremetal::BareMetalMemoryManager::get().runModifiedPageWriter(
                req.maxPagesToWrite, movedStandby
            );
            req.outPagesMovedToStandby = movedStandby;
            if (req.outPagesWrittenToHmb > 0u) {
                (void)micant::km::smp_baremetal::BareMetalSmpEngine::get().broadcastTlbShootdownToAps();
            }
        }
        if ((req.flags & micant::abi::MICA_FLUSH_MOD_RUN_ZERO_THRD) != 0u) {
            req.outPagesZeroed = micant::km::mm_baremetal::BareMetalPfnAllocator::get().runZeroPageThread(32u);
        }
        return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
    }
    // --- Milestone 52: Boot + HAL + CPU Security Scale Telemetry (0xCC) & CFG Bitmaps (0xCD/0xCE) ---
    if (ssn == 0xCC) { // NtQueryBootHalCpuScaleTelemetry (arg1=MicaBootHalCpuScaleTelemetry*, arg2=runKppSelfTest)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& ksec    = micant::km::sec_baremetal::BareMetalKernelSec::get();
        auto& acpiHal = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        auto& pciHal  = micant::km::hal_pci_dma::BareMetalHalPciEngine::get();
        auto& intEng  = micant::hal::idt::InterruptEngine64::get();
        auto& hwSmp   = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        auto& cpuSec  = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
        auto& mp      = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();

        if (arg2 != 0ULL) {
            (void)ksec.verifyKppIntegrity(true);
        }

        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;
        uint32_t extCaps = hwSmp.getExtCpuSecurityCaps();

        micant::abi::MicaBootHalCpuScaleTelemetry tel{};
        tel.magic = micant::abi::MICA_BOOT_HAL_SEC_52_MAGIC;

        // 1. Boot: Multi-Entry BCD + Measured-Boot SHA-256 PCR0-8 Chain
        tel.bootScaleValid = ksec.isBootScaleValid() ? 1u : 0u;
        if (ksec.isBootScaleValid()) {
            const auto& ext = ksec.getBootScaleExt();
            tel.bcdEntryCount     = ext.bcdEntryCount;
            tel.bcdSelectedEntry  = ext.bcdSelectedEntry;
            tel.pcrValidMask      = ext.pcrValidMask;
            tel.pcrExtendCount    = ext.pcrExtendCount;
            tel.pcr8ChainVerified = ksec.isPcr8ChainVerified() ? 1u : 0u;
            uint32_t sel = (ext.bcdSelectedEntry < 3u) ? ext.bcdSelectedEntry : 0u;
            std::memcpy(tel.bcdSelectedDesc, ext.bcdEntries[sel].description, sizeof(tel.bcdSelectedDesc));
            std::memcpy(tel.pcr0Prefix, ext.pcrBank[0], sizeof(tel.pcr0Prefix));
            std::memcpy(tel.pcr8Digest, ext.pcrBank[8], sizeof(tel.pcr8Digest));
        }

        // 2. HAL: Clean-Room ACPI DSDT AML Bytecode Interpreter
        tel.amlParsedOk         = acpiHal.isAmlParsedOk() ? 1u : 0u;
        tel.amlNamespaceObjects = acpiHal.getAmlNamespaceObjects();
        tel.amlScopeCount       = acpiHal.getAmlScopeCount();
        tel.amlDeviceCount      = acpiHal.getAmlDeviceCount();
        tel.amlMethodCount      = acpiHal.getAmlMethodCount();
        tel.amlNameOpCount      = acpiHal.getAmlNameOpCount();
        tel.amlPciRootFound     = acpiHal.isAmlPciRootFound() ? 1u : 0u;
        tel.amlS5SlpTypA        = acpiHal.getS5SlpTypA();
        tel.amlS5SlpTypB        = acpiHal.getS5SlpTypB();
        copyStr(tel.amlPciRootHid, acpiHal.getAmlPciRootHid(), sizeof(tel.amlPciRootHid));

        // 3. HAL: Hardware x2APIC (4/4 Cores), PCIe MSI-X Table/PBA & Intel VT-d DMAR MMIO
        tel.x2ApicSupported     = intEng.isX2ApicSupported() ? 1u : 0u;
        tel.x2ApicActive        = intEng.isX2Apic() ? 1u : 0u;
        tel.x2ApicCoresMask     = hwSmp.getX2ApicCoresMask();
        tel.msixDeviceCount     = pciHal.getMsixCapCount();
        tel.msixActiveTableSize = pciHal.getMsixActiveTableSize();
        tel.msixTableBar        = pciHal.getMsixTableBar();
        tel.msixPbaBar          = pciHal.getMsixPbaBar();
        tel.msixMaskRoundtripOk = pciHal.isMsixMaskRoundtripOk() ? 1u : 0u;
        tel.msixPbaReadOk       = pciHal.isMsixPbaReadOk() ? 1u : 0u;
        tel.msixFirstVendorDev  = pciHal.getMsixFirstVendorDev();
        tel.msixPbaQword0       = pciHal.getMsixPbaQword0();
        tel.vtdDmarFound        = acpiHal.hasDmar() ? 1u : 0u;
        tel.vtdDrhdCount        = acpiHal.getDmarDrhdCount();
        tel.vtdMmioMapped       = acpiHal.isVtdMmioMapped() ? 1u : 0u;
        tel.vtdHostAddrWidth    = acpiHal.getDmarHostAddrWidth();
        tel.vtdDrhdPhys         = acpiHal.getDmarDrhdPhys(0);
        tel.vtdVersionReg       = acpiHal.getVtdVersionReg();
        tel.vtdGstsReg          = acpiHal.getVtdGstsReg();
        tel.vtdCapReg           = acpiHal.getVtdCapReg();
        tel.vtdEcapReg          = acpiHal.getVtdEcapReg();

        // 4. CPU Security: Per-Driver KASLR, CFG Indirect-Call Bitmaps, CET & KPP Watchdog
        tel.driverKaslrActive         = micant::km::mm_baremetal::BareMetalPaging::isDriverKaslrActive();
        tel.driverKaslrSlotsAllocated = micant::km::mm_baremetal::BareMetalPaging::getDriverKaslrSlotsAllocated();
        tel.driverKaslrBase0          = micant::km::mm_baremetal::BareMetalPaging::getDriverKaslrBase0();
        tel.driverKaslrBase1          = micant::km::mm_baremetal::BareMetalPaging::getDriverKaslrBase1();
        tel.cfgProcessEnabled         = cpuSec.isProcessCfgEnabled(curPid) ? 1u : 0u;
        tel.cfgValidTargetsCount      = cpuSec.getProcessCfgValidTargetCount(curPid);
        tel.cfgChecksPassed           = cpuSec.getCfgChecksPassed();
        tel.cfgViolationsBlocked      = cpuSec.getCfgViolationsBlocked();
        tel.cetSsSupported            = (extCaps & micant::abi::MICA_EXTCAP_CET_SS) ? 1u : 0u;
        tel.cetIbtSupported           = (extCaps & micant::abi::MICA_EXTCAP_CET_IBT) ? 1u : 0u;
        tel.cetCr4Enabled             = (hwSmp.getCetCoresMask() != 0u) ? 1u : 0u;
        tel.cetShadowStackReady       = (tel.cetSsSupported && tel.cetCr4Enabled) ? 1u : 0u;
        tel.kppInitialized            = ksec.isKppInitialized() ? 1u : 0u;
        tel.kppBaselineCount          = ksec.getKppBaselineCount();
        tel.kppSweepCount             = ksec.getKppSweepCount();
        tel.kppAllBaselinesIntact     = ksec.isKppAllBaselinesIntact() ? 1u : 0u;
        tel.kppTamperDetections       = ksec.getKppTamperDetections();
        tel.kppLastSweepOk            = ksec.isKppLastSweepOk() ? 1u : 0u;
        tel.kppTextHashPrefix         = ksec.getKppTextHashPrefix();
        tel.kppIdtHashPrefix          = ksec.getKppIdtHashPrefix();
        tel.kppGdtHashPrefix          = ksec.getKppGdtHashPrefix();
        tel.kppMsrHashPrefix          = ksec.getKppMsrHashPrefix();
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xCD) { // NtSetProcessValidCallTargets (arg1=MicaCfgSetTargetsReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCfgSetTargetsReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;
        uint32_t targetPid = (req.processHandle == 0ULL || req.processHandle == ~0ULL)
                             ? curPid
                             : static_cast<uint32_t>(req.processHandle & 0xFFFFFFFFULL);
        if (targetPid == 0u || req.regionBase == 0ULL || req.regionSize == 0ULL || req.entryCount == 0u) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& cpuSec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
        req.outProcessed = cpuSec.setProcessValidCallTargets(
            targetPid, req.regionBase, req.regionSize, req.entries, req.entryCount
        );
        if (req.outProcessed == 0u) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xCE) { // NtCheckCfgCallTargetMica (arg1=MicaCfgCheckTargetReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCfgCheckTargetReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;
        uint32_t cfgStatus = 0u;
        bool allowed = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().checkProcessCfgTarget(
            curPid, req.targetVa, cfgStatus
        );
        req.outAllowed = allowed ? 1u : 0u;
        req.outStatus  = cfgStatus;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(cfgStatus);
    }
    if (ssn == 0xCF) { // NtQueryIoPnpPoTelemetry (arg1=MicaIoPnpPoScaleTelemetry*, arg2=MicaPnpTreeSnapshot* optional)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& pnp    = micant::km::pnp_po_flt::BareMetalPnpManager::get();
        auto& po     = micant::km::pnp_po_flt::BareMetalPowerManager::get();
        auto& flt    = micant::km::pnp_po_flt::BareMetalFltMgr::get();
        auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();
        auto& mp     = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;

        micant::abi::MicaPnpTreeSnapshot snap{};
        pnp.fillSnapshot(snap);

        micant::abi::MicaIoPnpPoScaleTelemetry tel{};
        tel.magic                      = micant::abi::MICA_IO_PNP_PO_53_MAGIC;
        tel.pnpTotalDevNodes           = snap.totalDevNodes;
        tel.pnpStartedDevNodes         = snap.startedDevNodes;
        tel.pnpPciDevNodes             = snap.pciDevNodes;
        tel.pnpAttachedFilters         = snap.attachedFilters;
        tel.pnpIrpsDispatched          = snap.pnpIrpsDispatched;
        tel.ioLayeredIrpsCalled        = sysLdr.getLayeredIrpsCalled();
        tel.ioCompletionsUnwound       = sysLdr.getCompletionsUnwound();
        tel.ioAllocatedIrpsActive      = sysLdr.getAllocatedIrpsActive();
        tel.poSystemState              = po.getSystemState();
        tel.poSupportedSStatesMask     = po.getSupportedSStatesMask();
        tel.poCallerExecState          = po.getProcessExecutionState(curPid);
        tel.poSystemRequiredRefs       = po.getSystemRequiredRefs();
        tel.poDisplayRequiredRefs      = po.getDisplayRequiredRefs();
        tel.poPowerIrpsDispatched      = po.getPowerIrpsDispatched();
        tel.poDStateTransitions        = po.getDStateTransitions();
        tel.poPciPmDevices             = snap.pmCapableDevices;
        tel.fltRegisteredFilters       = flt.getRegisteredCount();
        tel.fltActiveFilters           = flt.getActiveCount();
        tel.fltPreOpsTotal             = flt.getPreOpsTotal();
        tel.fltPostOpsTotal            = flt.getPostOpsTotal();
        tel.fltBlockedOpsTotal         = flt.getBlockedOpsTotal();
        tel.fltAltitudeOrderViolations = flt.getAltitudeOrderViolations();
        tel.wdkExportsTotal            = 88u;
        tel.ioTotalIrpsAllDrivers      = static_cast<uint64_t>(sysLdr.getTotalIrps());
        tel.poLastTransitionDevId      = po.getLastTransitionDevId();
        tel.poLastFromD                = po.getLastFromD();
        tel.poLastToD                  = po.getLastToD();
        tel.fltBytesObservedTotal      = flt.getBytesObservedTotal();

        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        if (arg2 != 0ULL) {
            if (!micant::km::smap::copyToUser(arg2, &snap, sizeof(snap))) return 0xC0000005ULL;
        }
        return 0ULL;
    }
    if (ssn == 0xD0) { // NtSetThreadExecutionState (arg1=newFlags, arg2=uint32_t* outPrevFlags)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t curPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 0u;
        if (curPid == 0u) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        uint32_t prev = micant::km::pnp_po_flt::BareMetalPowerManager::get().setThreadExecutionState(
            curPid, static_cast<uint32_t>(arg1)
        );
        if (arg2 != 0ULL) {
            if (!micant::km::smap::copyToUser(arg2, &prev, sizeof(prev))) return 0xC0000005ULL;
        }
        return 0ULL;
    }
    if (ssn == 0xD1) { // NtRequestDevicePowerStateMica (arg1=devNodeId, arg2=targetDState, arg3=uint32_t* outActualD)
        uint32_t actualD = 0u;
        bool ok = micant::km::pnp_po_flt::BareMetalPowerManager::get().requestDevicePowerState(
            static_cast<uint32_t>(arg1), static_cast<uint32_t>(arg2), actualD
        );
        if (arg3 != 0ULL) {
            if (!micant::km::smap::copyToUser(arg3, &actualD, sizeof(actualD))) return 0xC0000005ULL;
        }
        return ok ? 0ULL : 0xC0000022ULL;
    }
    if (ssn == 0xD2) { // NtQueryCmLdrTelemetry (arg1=MicaCmLdrTelemetry*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCmLdrTelemetry tel{};
        tel.magic = micant::abi::MICA_CM_LDR_54_MAGIC;
        micant::km::cm_baremetal::BareMetalConfigManager::get().fillTelemetry(tel);
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        if (const auto* cur = mp.getCurrentProcess()) {
            tel.ldrProcessModuleCount = static_cast<uint32_t>(cur->peLoader.getLoadedModuleCount()) + 1u;
            tel.ldrExeTlsCallbacksVa  = cur->exeTlsCallbacksVa;
        }
        tel.ldrForwardedExportsResolved = micant::km::pe_baremetal::BareMetalPeLoader::getForwardedExportsResolved();
        tel.ldrOrdinalImportsResolved   = micant::km::pe_baremetal::BareMetalPeLoader::getOrdinalImportsResolved();
        tel.ldrTlsModulesDetected       = micant::km::pe_baremetal::BareMetalPeLoader::getTlsModulesDetected();
        tel.ldrDynamicLoadsTotal        = micant::km::pe_baremetal::BareMetalPeLoader::getDynamicLoadsTotal();
        tel.ldrDynamicUnloadsTotal      = micant::km::pe_baremetal::BareMetalPeLoader::getDynamicUnloadsTotal();
        tel.wdkExportsTotal             = 130u;
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xD3) { // NtCreateKeyExMica (arg1=MicaCmCreateKeyExReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCmCreateKeyExReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.subKey[sizeof(req.subKey) - 1] = '\0';
        req.symlinkTarget[sizeof(req.symlinkTarget) - 1] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        if (req.createIfMissing != 0u) {
            auto sysSd = micant::km::srm_baremetal::BareMetalSecurityMonitor::makeSystemProtectedSd();
            uint32_t accSt = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().seAccessCheckForProcess(
                callerPid, sysSd, micant::abi::MICA_KEY_CREATE_SUB_KEY | micant::abi::MICA_ACCESS_GENERIC_WRITE);
            if (accSt != 0u) return static_cast<uint64_t>(accSt);
        }
        uint64_t outH = 0ULL;
        uint32_t outDisp = 0u;
        int32_t cmSt = 0;
        bool ok = micant::km::cm_baremetal::BareMetalConfigManager::get().openOrCreateKeyEx(
            req.rootHandle, req.subKey, (req.createIfMissing != 0u), req.options,
            req.desiredAccess, req.symlinkTarget[0] ? req.symlinkTarget : nullptr,
            callerPid, outH, outDisp, cmSt
        );
        if (!ok) return static_cast<uint64_t>(static_cast<uint32_t>(cmSt ? cmSt : static_cast<int32_t>(0xC0000034u)));
        req.outHandle      = outH;
        req.outDisposition = outDisp;
        return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xD4) { // NtDeleteKey (arg1=hKey)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto sysSd = micant::km::srm_baremetal::BareMetalSecurityMonitor::makeSystemProtectedSd();
        uint32_t accSt = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().seAccessCheckForProcess(
            callerPid, sysSd, micant::abi::MICA_KEY_DELETE | micant::abi::MICA_ACCESS_GENERIC_WRITE);
        if (accSt != 0u) return static_cast<uint64_t>(accSt);
        int32_t st = micant::km::cm_baremetal::BareMetalConfigManager::get().deleteKey(arg1, callerPid);
        return static_cast<uint64_t>(static_cast<uint32_t>(st));
    }
    if (ssn == 0xD5) { // NtQueryKey (arg1=MicaCmQueryKeyReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCmQueryKeyReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        int32_t st = micant::km::cm_baremetal::BareMetalConfigManager::get().queryKey(req.keyHandle, req);
        if (st < 0) return static_cast<uint64_t>(static_cast<uint32_t>(st));
        return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xD6) { // NtNotifyChangeKey (arg1=MicaCmNotifyKeyReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCmNotifyKeyReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        int32_t st = micant::km::cm_baremetal::BareMetalConfigManager::get().registerNotifyWatcher(
            req.keyHandle, req.eventHandle, (req.watchSubtree != 0u), req.notifyFilter, callerPid
        );
        return static_cast<uint64_t>(static_cast<uint32_t>(st));
    }
    if (ssn == 0xD7) { // NtSetKeySecurityMica (arg3=0) / NtQueryKeySecurityMica (arg3=1)
        if (arg1 == 0 || arg2 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& cm = micant::km::cm_baremetal::BareMetalConfigManager::get();
        if (arg3 == 0ULL) {
            micant::abi::MicaSecurityDescriptor sd{};
            if (!micant::km::smap::copyFromUser(&sd, arg2, sizeof(sd))) return 0xC0000005ULL;
            int32_t st = cm.setKeySecurity(arg1, sd, callerPid);
            return static_cast<uint64_t>(static_cast<uint32_t>(st));
        }
        micant::abi::MicaSecurityDescriptor sd{};
        int32_t st = cm.queryKeySecurity(arg1, sd);
        if (st < 0) return static_cast<uint64_t>(static_cast<uint32_t>(st));
        return micant::km::smap::copyToUser(arg2, &sd, sizeof(sd)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xD8) { // NtUnloadDllMica (arg1=moduleBase, arg2=forceFinalUnload)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        if (!mp.isActive()) return 0xC0000001ULL;
        return mp.unloadDllForCurrentProcess(arg1, (arg2 != 0ULL)) ? 0ULL : 0xC0000034ULL;
    }


    return MICA_SYSCALL_NOT_HANDLED;
}

KernelTuSingletonAddrs MmObProbeTuSingletons74() noexcept {
    return HalpCaptureLocalSingletons74();
}

} // namespace micant::kernel
