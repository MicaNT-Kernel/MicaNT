/**
 * @file io_syscall_bm.cpp
 * @brief Freestanding Bare-Metal NT I/O, Driver/WDK, Network/AFD, Cache, Win32k/DWM, Storage, Audio, USB & FS-Notify Syscalls (TU 5/7).
 *
 * Extracted from kernel/init/ntoskrnl.cpp in Milestone 74 modularization.
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include "micant/km/core/ntoskrnl_internal.hpp"

namespace micant::kernel {

uint64_t KiDispatchIoSubsysSyscall(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept {
    if (ssn == 0x7A) { // NtLoadDriver: Runtime PE32+ .sys Load off live NVMe NTFS or AHCI Linux Ext4 (E:\) into PML4[501]
        // Milestone 38 (Se): Authentic NT SeSinglePrivilegeCheck(SE_LOAD_DRIVER_PRIVILEGE)!
        {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
            if (!micant::km::srm_baremetal::BareMetalSecurityMonitor::get().seSinglePrivilegeCheck(
                    callerPid, micant::abi::MICA_SE_LOAD_DRIVER_PRIVILEGE)) {
                UartSerial::print("  -> [Se] NtLoadDriver (0x7A) DENIED for PID=");
                UartSerial::printDec(callerPid);
                UartSerial::print(": Missing active SeLoadDriverPrivilege -> STATUS_PRIVILEGE_NOT_HELD (0xC0000061)\r\n");
                return micant::abi::MICA_STATUS_PRIVILEGE_NOT_HELD;
            }
        }
        char kPath[128]{}, kShort[48]{};
        if (!micant::km::smap::copyUserAsciiString(kPath, sizeof(kPath), arg1)) {
            return 0xC0000005ULL;
        }
        if (arg2 != 0) {
            micant::km::smap::copyUserAsciiString(kShort, sizeof(kShort), arg2);
        }
        const char* nameArg = (kShort[0] != '\0') ? kShort : kPath;
        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();
        // RFLAGS.AC == 0 (SMAP LOCKED) throughout .sys load, IAT bind, W^X lock, & DriverEntry()!
        const micant::km::sys_loader::LoadedSysDriver* drv = nullptr;
        bool loadedFromExt4 = false;
        const char* ext4Rel = nullptr;
        if (isExt4DrivePath(kPath, ext4Rel)) {
            // Milestone 31 (LSW 181): Hot-load Ring-0 PE32+ .sys directly off writable AHCI Linux Ext4 (E:\) via ext4fs.sys!
            size_t ext4Bytes = 0;
            if (readExt4FileSmapLocked(kPath, s_ntfsSyscallReadBuf, sizeof(s_ntfsSyscallReadBuf), ext4Bytes)) {
                drv = sysLdr.loadDriverFromBuffer(s_ntfsSyscallReadBuf, ext4Bytes, nameArg);
                loadedFromExt4 = (drv != nullptr);
            }
        } else {
            drv = sysLdr.loadDriverFromNtfs(ntfs, kPath, nameArg);
        }
        if (!drv || drv->initStatus != 0) {
            return 0xC0000001ULL;
        }
        UartSerial::print(loadedFromExt4 ? "  -> NtLoadDriver (0x7A Ext4 E:\\ LSW181): Loaded '"
                                         : "  -> NtLoadDriver (0x7A): Loaded '");
        UartSerial::print(drv->name);
        UartSerial::print("' @ 0x");
        UartSerial::printHex64(drv->baseVa);
        UartSerial::print(" (IAT=");
        UartSerial::printDec(drv->importsBound);
        UartSerial::print(" | W^X Ring0 | SMAP Locked) -> STATUS_SUCCESS\r\n");
        LogKernel(loadedFromExt4 ? "[SysLdr] NtLoadDriver (0x7A): Runtime .sys Driver Loaded Off Linux Ext4 E:\\!"
                                 : "[SysLdr] NtLoadDriver (0x7A): Runtime .sys Driver Loaded into PML4[501]!");
        return 0;
    }
    if (ssn == 0x7B) { // NtDeviceIoControlFile: Live Ring-3 -> Ring-0 IRP Dispatch into Loaded .sys Drivers!
        micant::abi::MicaDeviceIoControlReq kReq{};
        if (!micant::km::smap::copyFromUser(&kReq, arg1, sizeof(kReq))) {
            return 0xC0000005ULL;
        }
        kReq.deviceName[sizeof(kReq.deviceName) - 1] = '\0';
        // Block kernel-internal VFS pointer IOCTLs from untrusted Ring-3 callers!
        if (kReq.ioControlCode == micant::abi::MICA_IOCTL_EXT4_READ_RANGE ||
            kReq.ioControlCode == micant::abi::MICA_IOCTL_EXT4_WRITE_FILE) {
            return 0xC0000022ULL; // STATUS_ACCESS_DENIED
        }
        alignas(16) uint8_t ioBuf[1024]{};
        uint32_t inLen  = (kReq.inputLength <= sizeof(ioBuf)) ? kReq.inputLength : static_cast<uint32_t>(sizeof(ioBuf));
        uint32_t outLen = (kReq.outputLength <= sizeof(ioBuf)) ? kReq.outputLength : static_cast<uint32_t>(sizeof(ioBuf));
        if (inLen > 0 && kReq.inputPtr != 0) {
            if (!micant::km::smap::copyFromUser(ioBuf, kReq.inputPtr, inLen)) {
                return 0xC0000005ULL;
            }
        }
        // RFLAGS.AC == 0 (SMAP LOCKED) while invoking the high-half .sys kernel driver IRP handler!
        uint64_t outInfo = 0;
        int32_t st = micant::km::sys_loader::BareMetalSysDriverLoader::get().dispatchIrpToDevice(
            kReq.deviceName, micant::abi::MICA_IRP_MJ_DEVICE_CONTROL,
            ioBuf, inLen, outLen, kReq.ioControlCode, outInfo
        );
        if (st != 0) {
            return static_cast<uint64_t>(static_cast<uint32_t>(st));
        }
        uint32_t copyBack = (outInfo <= outLen) ? static_cast<uint32_t>(outInfo) : outLen;
        if (copyBack > 0 && kReq.outputPtr != 0) {
            if (!micant::km::smap::copyToUser(kReq.outputPtr, ioBuf, copyBack)) {
                return 0xC0000005ULL;
            }
        }
        kReq.outBytesReturned = copyBack;
        if (!micant::km::smap::copyToUser(arg1, &kReq, sizeof(kReq))) {
            return 0xC0000005ULL;
        }
        UartSerial::print("  -> NtDeviceIoControlFile (0x7B): ");
        UartSerial::print(kReq.deviceName);
        UartSerial::print(" IOCTL=0x");
        UartSerial::printHex64(kReq.ioControlCode);
        UartSerial::print(" -> Returned ");
        UartSerial::printDec(copyBack);
        UartSerial::print(" B (SMAP Locked IRP) -> STATUS_SUCCESS\r\n");
        return 0;
    }
    if (ssn == 0x7C) { // NtUnloadDriver: Runtime .sys Unload + High-Half PML4[501] PFN Reclamation + 4-Core IPI TLB Shootdown!
        // Milestone 38 (Se): Authentic NT SeSinglePrivilegeCheck(SE_LOAD_DRIVER_PRIVILEGE)!
        {
            auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
            if (!micant::km::srm_baremetal::BareMetalSecurityMonitor::get().seSinglePrivilegeCheck(
                    callerPid, micant::abi::MICA_SE_LOAD_DRIVER_PRIVILEGE)) {
                UartSerial::print("  -> [Se] NtUnloadDriver (0x7C) DENIED for PID=");
                UartSerial::printDec(callerPid);
                UartSerial::print(": Missing active SeLoadDriverPrivilege -> STATUS_PRIVILEGE_NOT_HELD (0xC0000061)\r\n");
                return micant::abi::MICA_STATUS_PRIVILEGE_NOT_HELD;
            }
        }
        char kName[48]{};
        if (!micant::km::smap::copyUserAsciiString(kName, sizeof(kName), arg1) || kName[0] == '\0') {
            return 0xC0000005ULL;
        }
        size_t reclaimedPages = 0;
        // RFLAGS.AC == 0 (SMAP LOCKED) throughout DriverUnload() + high-half PML4[501] teardown!
        int32_t st = micant::km::sys_loader::BareMetalSysDriverLoader::get().unloadDriverByName(kName, reclaimedPages);
        if (st != 0) {
            return static_cast<uint64_t>(static_cast<uint32_t>(st));
        }
        uint32_t tlbAcked = micant::km::smp_baremetal::BareMetalSmpEngine::get().broadcastTlbShootdownToAps();
        UartSerial::print("  -> NtUnloadDriver (0x7C): Unloaded '");
        UartSerial::print(kName);
        UartSerial::print("' (Reclaimed ");
        UartSerial::printDec(static_cast<uint32_t>(reclaimedPages));
        UartSerial::print(" High-Half PFNs | AP TLB Shootdowns=");
        UartSerial::printDec(tlbAcked);
        UartSerial::print(") -> STATUS_SUCCESS\r\n");
        LogKernel("[SysLdr] NtUnloadDriver (0x7C): Runtime .sys Driver Unloaded & High-Half PFNs Reclaimed!");
        return 0;
    }
    if (ssn == 0x11 && arg1 == micant::abi::MICA_SYSINFO_MODULE_CLASS &&
        arg2 != 0 && arg3 >= sizeof(micant::abi::MicaSystemModuleSnapshot)) {
        micant::abi::MicaSystemModuleSnapshot snap{};
        auto& sysLdr = micant::km::sys_loader::BareMetalSysDriverLoader::get();
        auto& smp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        auto& idt = micant::hal::idt::InterruptEngine64::get();
        auto& nvme = micant::km::nvme_baremetal::BareMetalNvmeController::get();
        auto& e1k  = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
        sysLdr.fillSystemModuleSnapshot(
            snap,
            smp.getSmepCoresMask(),
            smp.getSmapCoresMask(),
            idt.getCalibratedBusHz() / 1000u,
            micant::km::mm_baremetal::BareMetalPaging::getWxProtectedPages(),
            micant::km::smap::getSmapCopyCount(),
            static_cast<uint32_t>(nvme.getMsiIrqCount()),
            smp.getTotalTlbShootdowns(),
            static_cast<uint32_t>(nvme.getMsiVector()),
            static_cast<uint32_t>(e1k.getMsiIrqCount()),
            static_cast<uint32_t>(e1k.getMsiVector())
        );
        return micant::km::smap::copyToUser(arg2, &snap, sizeof(snap)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0x26) { // NtIcmpSendEcho (SMAP-Locked, MSI Vector 0x43 IRQ-Driven RX Ring Delivery!)
        uint32_t targetIp = static_cast<uint32_t>(arg1);
        if (targetIp == 0) return 1;
        auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
        if (e1k.isInitialized()) {
            micant::km::e1000_baremetal::NetIcmpReplyInfo rep{};
            uint64_t rxIrqBefore = e1k.getRxIrqPackets();
            bool reenableIrq = e1k.isMsiEnabled();
            uint64_t savedRflags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (reenableIrq) {
                __asm__ __volatile__("pushfq; popq %0; sti" : "=r"(savedRflags) : : "memory");
            }
#endif
            bool ok = e1k.sendPingAndWaitReply(targetIp, rep);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (reenableIrq && (savedRflags & 0x200ULL) == 0) {
                __asm__ __volatile__("cli" : : : "memory");
            }
#else
            (void)savedRflags;
#endif
            if (ok && arg2 != 0 && arg3 >= sizeof(rep)) {
                (void)micant::km::smap::copyToUser(arg2, &rep, sizeof(rep));
            }
            uint64_t rxIrqAfter = e1k.getRxIrqPackets();
            UartSerial::print("  -> NtIcmpSendEcho (0x26 e1000 DMA): ");
            UartSerial::print(ok ? "REAL WIRE ECHO REPLY RECEIVED (TTL=" : "TIMEOUT");
            if (ok) {
                UartSerial::printDec(rep.ttl);
                UartSerial::print(", RTT=");
                UartSerial::printDec(rep.rttUs);
                UartSerial::print("us, RxIrqPkts=");
                UartSerial::printDec(static_cast<uint32_t>(rxIrqAfter));
                UartSerial::print(", DeltaIrq=");
                UartSerial::printDec(static_cast<uint32_t>(rxIrqAfter - rxIrqBefore));
                UartSerial::print(")\r\n");
            } else {
                UartSerial::print("\r\n");
            }
            return ok ? 0ULL : 1ULL;
        }
        auto& nic = micant::km::i210_baremetal::BareMetalI210Driver::get();
        nic.sendPing(targetIp);
        return 0;
    }


    // --- Milestone 55: Unified Cache Manager (Cc) & Coherent File Flush / Seek Syscalls (0xD9..0xDC, SMAP Locked!) ---
    if (ssn == 0xD9) { // NtFlushBuffersFile (arg1=hFile)
        auto* he = lookupKernelFileHandle(arg1);
        if (!he || he->isDirectory) return 0xC0000008ULL; // STATUS_INVALID_HANDLE
        if (he->ccMapIdx == micant::km::cc_baremetal::INVALID_MAP_IDX) return 0ULL;
        bool ok = micant::km::cc_baremetal::BareMetalCacheManager::get().flushMap(he->ccMapIdx, true, false, false, nullptr);
        return ok ? 0ULL : 0xC0000001ULL;
    }
    if (ssn == 0xDA) { // NtQueryCcTelemetryMica (arg1=MicaCcTelemetry*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCcTelemetry tel{};
        micant::km::cc_baremetal::BareMetalCacheManager::get().fillTelemetry(tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xDB) { // NtSetFilePointerMica (arg1=MicaSetFilePointerReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaSetFilePointerReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto* he = lookupKernelFileHandle(req.fileHandle);
        if (!he || he->isDirectory) return 0xC0000008ULL;
        if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
            he->fileSize = micant::km::cc_baremetal::BareMetalCacheManager::get().getCoherentFileSize(he->ccMapIdx, he->fileSize);
        }
        int64_t basePos = 0;
        if (req.moveMethod == micant::abi::MICA_FILE_BEGIN)        basePos = 0;
        else if (req.moveMethod == micant::abi::MICA_FILE_CURRENT) basePos = static_cast<int64_t>(he->cursor);
        else if (req.moveMethod == micant::abi::MICA_FILE_END)     basePos = static_cast<int64_t>(he->fileSize);
        else return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        int64_t newPos = basePos + req.distanceToMove;
        if (newPos < 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        he->cursor = static_cast<uint64_t>(newPos);
        req.outNewPosition = he->cursor;
        return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xDC) { // NtControlCacheMica (arg1=MicaCcControlReq*)
        if (arg1 == 0) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaCcControlReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& cc = micant::km::cc_baremetal::BareMetalCacheManager::get();
        if (req.op == micant::abi::MICA_CC_CTRL_TRIGGER_LAZY_WRITE) {
            req.outValue = cc.runLazyWriterSweep(req.param != 0u);
            return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        }
        if (req.op == micant::abi::MICA_CC_CTRL_PURGE_FILE_HANDLE) {
            auto* he = lookupKernelFileHandle(req.fileHandle);
            if (!he || he->isDirectory || he->ccMapIdx == micant::km::cc_baremetal::INVALID_MAP_IDX) return 0xC0000008ULL;
            uint32_t purged = 0;
            if (!cc.purgeMap(he->ccMapIdx, &purged)) return 0xC0000043ULL; // STATUS_SHARING_VIOLATION (pinned/mapped)
            req.outValue = purged;
            return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        }
        if (req.op == micant::abi::MICA_CC_CTRL_SET_READAHEAD_GRAN) {
            auto* he = lookupKernelFileHandle(req.fileHandle);
            if (!he || he->isDirectory || he->ccMapIdx == micant::km::cc_baremetal::INVALID_MAP_IDX) return 0xC0000008ULL;
            if (!cc.setReadAheadGranularity(he->ccMapIdx, req.param)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            req.outValue = req.param;
            return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }


    // --- Milestone 57: NDIS 6, AFD \Device\Afd Sockets, IPv4 Tables & ICMP Syscalls (0xE1..0xE4, SMAP Locked!) ---
    if (ssn == 0xE1) { // NtAfdSocketOpMica (arg1=MicaAfdOpReq*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAfdOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& afd = micant::km::net_stack::BareMetalNdisAfdEngine::get();

        uint8_t ioBuf[2048]{};
        void* kBuf = nullptr;
        uint32_t kCap = 0u;
        const bool isSendOp = (req.op == micant::abi::MICA_AFD_OP_SEND || req.op == micant::abi::MICA_AFD_OP_SENDTO);
        const bool isRecvOp = (req.op == micant::abi::MICA_AFD_OP_RECV || req.op == micant::abi::MICA_AFD_OP_RECVFROM);

        if (isSendOp) {
            uint32_t cpLen = (req.bufLen <= sizeof(ioBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(ioBuf));
            if (cpLen > 0u) {
                if (req.bufVa == 0ULL || !micant::km::smap::copyFromUser(ioBuf, req.bufVa, cpLen)) {
                    req.outWsaError = micant::abi::MICA_WSAEFAULT;
                    (void)micant::km::smap::copyToUser(arg1, &req, sizeof(req));
                    return 0xC0000005ULL;
                }
            }
            kBuf = ioBuf;
            kCap = cpLen;
        } else if (isRecvOp) {
            uint32_t cpLen = (req.bufLen <= sizeof(ioBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(ioBuf));
            if (cpLen == 0u || req.bufVa == 0ULL) {
                req.outWsaError = micant::abi::MICA_WSAEFAULT;
                (void)micant::km::smap::copyToUser(arg1, &req, sizeof(req));
                return 0xC0000005ULL;
            }
            kBuf = ioBuf;
            kCap = cpLen;
        }

        uint32_t st = afd.socketOp(callerPid, req, kBuf, kCap);
        if (isRecvOp && st == 0u && req.outBytes > 0) {
            if (!micant::km::smap::copyToUser(req.bufVa, ioBuf, static_cast<size_t>(req.outBytes))) {
                return 0xC0000005ULL;
            }
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }
    if (ssn == 0xE2) { // NtAfdPollMica (arg1=MicaAfdPollReq*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAfdPollReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.fdCount == 0u || req.fdCount > 16u || req.fdsVa == 0ULL) {
            req.outWsaError = micant::abi::MICA_WSAEINVAL;
            (void)micant::km::smap::copyToUser(arg1, &req, sizeof(req));
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaWsaPollFd fds[16]{};
        const size_t fdsBytes = static_cast<size_t>(req.fdCount) * sizeof(micant::abi::MicaWsaPollFd);
        if (!micant::km::smap::copyFromUser(fds, req.fdsVa, fdsBytes)) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        req.outReadyCount = micant::km::net_stack::BareMetalNdisAfdEngine::get().pollSockets(callerPid, fds, req.fdCount);
        req.outWsaError   = micant::abi::MICA_WSA_OK;
        if (!micant::km::smap::copyToUser(req.fdsVa, fds, fdsBytes)) return 0xC0000005ULL;
        return micant::km::smap::copyToUser(arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xE3) { // NtNetQueryStackTablesMica (arg1=selector 0..4, arg2=outBufVa, arg3=uint32_t* inMaxOutCount)
        auto& net = micant::km::net_stack::BareMetalNdisAfdEngine::get();
        if (arg1 == micant::abi::MICA_NET_Q_TELEMETRY) {
            if (arg2 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            auto tel = net.getTelemetry(200u);
            return micant::km::smap::copyToUser(arg2, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg2 == 0ULL || arg3 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        uint32_t maxCnt = 0u;
        if (!micant::km::smap::copyFromUser(&maxCnt, arg3, sizeof(maxCnt))) return 0xC0000005ULL;
        if (arg1 == micant::abi::MICA_NET_Q_ADAPTERS) {
            if (maxCnt > 4u) maxCnt = 4u;
            micant::abi::MicaNdisAdapterInfo tmp[4]{};
            uint32_t cnt = net.queryAdapters(tmp, maxCnt);
            if (cnt > 0u && !micant::km::smap::copyToUser(arg2, tmp, cnt * sizeof(tmp[0]))) return 0xC0000005ULL;
            return micant::km::smap::copyToUser(arg3, &cnt, sizeof(cnt)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg1 == micant::abi::MICA_NET_Q_ROUTES) {
            if (maxCnt > 8u) maxCnt = 8u;
            micant::abi::MicaIpRouteEntry tmp[8]{};
            uint32_t cnt = net.queryRoutes(tmp, maxCnt);
            if (cnt > 0u && !micant::km::smap::copyToUser(arg2, tmp, cnt * sizeof(tmp[0]))) return 0xC0000005ULL;
            return micant::km::smap::copyToUser(arg3, &cnt, sizeof(cnt)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg1 == micant::abi::MICA_NET_Q_ARP) {
            if (maxCnt > 8u) maxCnt = 8u;
            micant::abi::MicaArpEntry tmp[8]{};
            uint32_t cnt = net.queryArpCache(tmp, maxCnt);
            if (cnt > 0u && !micant::km::smap::copyToUser(arg2, tmp, cnt * sizeof(tmp[0]))) return 0xC0000005ULL;
            return micant::km::smap::copyToUser(arg3, &cnt, sizeof(cnt)) ? 0ULL : 0xC0000005ULL;
        }
        if (arg1 == micant::abi::MICA_NET_Q_SOCKETS) {
            if (maxCnt > 32u) maxCnt = 32u;
            micant::abi::MicaAfdSocketEntry tmp[32]{};
            uint32_t cnt = net.queryActiveSockets(tmp, maxCnt);
            if (cnt > 0u && !micant::km::smap::copyToUser(arg2, tmp, cnt * sizeof(tmp[0]))) return 0xC0000005ULL;
            return micant::km::smap::copyToUser(arg3, &cnt, sizeof(cnt)) ? 0ULL : 0xC0000005ULL;
        }
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    if (ssn == 0xE4) { // NtNetLoopbackIcmpMica (arg1=destIpNet, arg2=MicaNetPingReply*)
        if (arg1 == 0ULL || arg2 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        const uint32_t dstIp = static_cast<uint32_t>(arg1);
        micant::abi::MicaNetPingReply rep{};
        rep.destIpNet = dstIp;
        if ((dstIp & 0xFFu) == 127u) {
            rep.replyIpNet = dstIp;
            rep.rttUs      = 1u;
            rep.ttl        = 128u;
            rep.bytes      = 32u;
            rep.isLoopback = 1u;
            return micant::km::smap::copyToUser(arg2, &rep, sizeof(rep)) ? 0ULL : 0xC0000005ULL;
        }
        auto& e1k = micant::km::e1000_baremetal::BareMetalE1000Engine::get();
        if (!e1k.isInitialized()) return 0xC0000001ULL;
        micant::km::e1000_baremetal::NetIcmpReplyInfo eRep{};
        bool reenableIrq = e1k.isMsiEnabled();
        uint64_t savedRflags = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (reenableIrq) {
            __asm__ __volatile__("pushfq; popq %0; sti" : "=r"(savedRflags) : : "memory");
        }
#endif
        bool ok = e1k.sendPingAndWaitReply(dstIp, eRep);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (reenableIrq && (savedRflags & 0x200ULL) == 0ULL) {
            __asm__ __volatile__("cli" : : : "memory");
        }
#else
        (void)savedRflags;
#endif
        if (!ok) return 0xC0000001ULL;
        rep.replyIpNet = eRep.replyIp;
        rep.rttUs      = eRep.rttUs;
        rep.ttl        = eRep.ttl;
        rep.bytes      = eRep.bytes;
        rep.isLoopback = 0u;
        return micant::km::smap::copyToUser(arg2, &rep, sizeof(rep)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 58: Win32k / DWM / Hardware Input / Clipboard / WDDM Syscalls (0xE5..0xE8, SMAP Locked!) ---
    if (ssn == 0xE5) { // NtUserWindowOpMica (arg1=MicaWin32kOpReq*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaWin32kOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& dwm = micant::km::win32k_baremetal::BareMetalWin32kCompositor::get();
        uint64_t nowMs = HalpQueryMonotonicMs();

        using namespace micant::abi;
        uint32_t st = 0u;
        if (req.op == MICA_W32K_OP_FIND_WINDOW || req.op == MICA_W32K_OP_SET_WINDOW_TEXT) {
            char strBuf[128]{};
            uint32_t cpLen = (req.bufLen < sizeof(strBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(strBuf) - 1u);
            if (cpLen > 0u && req.bufVa != 0ULL) {
                if (!micant::km::smap::copyFromUser(strBuf, req.bufVa, cpLen)) return 0xC0000005ULL;
            }
            strBuf[cpLen] = '\0';
            st = dwm.windowOp(callerPid, nowMs, req, strBuf, static_cast<uint32_t>(sizeof(strBuf)));
        } else if (req.op == MICA_W32K_OP_GET_WINDOW_TEXT) {
            char strBuf[128]{};
            uint32_t cap = (req.bufLen <= sizeof(strBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(strBuf));
            st = dwm.windowOp(callerPid, nowMs, req, strBuf, cap);
            if (st == 0u && req.bufVa != 0ULL && cap > 0u) {
                uint32_t cpOut = (req.outLen + 1u <= cap) ? (req.outLen + 1u) : cap;
                if (!micant::km::smap::copyToUser(req.bufVa, strBuf, cpOut)) return 0xC0000005ULL;
            }
        } else if (req.op == MICA_W32K_OP_ENUM_WINDOWS) {
            MicaWin32kWindowInfo tmp[16]{};
            uint32_t capBytes = (req.bufLen <= sizeof(tmp)) ? req.bufLen : static_cast<uint32_t>(sizeof(tmp));
            st = dwm.windowOp(callerPid, nowMs, req, tmp, capBytes);
            if (st == 0u && req.outLen > 0u && req.bufVa != 0ULL) {
                size_t copyBytes = static_cast<size_t>(req.outLen) * sizeof(MicaWin32kWindowInfo);
                if (!micant::km::smap::copyToUser(req.bufVa, tmp, copyBytes)) return 0xC0000005ULL;
            }
        } else {
            st = dwm.windowOp(callerPid, nowMs, req, nullptr, 0u);
        }

        if (st == 0u && (req.op == MICA_W32K_OP_SET_WINDOW_POS || req.op == MICA_W32K_OP_SHOW_WINDOW ||
                         req.op == MICA_W32K_OP_SET_FOREGROUND || req.op == MICA_W32K_OP_SET_WINDOW_TEXT ||
                         req.op == MICA_W32K_OP_DWM_SET_ATTR)) {
            s_guiWindowDirtyOnGop = true;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }
    if (ssn == 0xE6) { // NtUserInputOpMica (arg1=MicaWin32kInputReq*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaWin32kInputReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& dwm = micant::km::win32k_baremetal::BareMetalWin32kCompositor::get();
        uint32_t st = dwm.inputOp(HalpQueryMonotonicMs(), req);
        if (st == 0u && (req.op == micant::abi::MICA_INPUT_OP_MOUSE || req.op == micant::abi::MICA_INPUT_OP_SET_CURSOR_POS)) {
            s_guiWindowDirtyOnGop = true;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }
    if (ssn == 0xE7) { // NtUserClipboardOpMica (arg1=MicaWin32kClipboardReq*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaWin32kClipboardReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& dwm = micant::km::win32k_baremetal::BareMetalWin32kCompositor::get();

        uint8_t kBuf[1024]{};
        void* pBuf = nullptr;
        uint32_t pCap = 0u;
        if (req.op == micant::abi::MICA_CLIP_OP_SET_DATA) {
            uint32_t cpLen = (req.bufLen < sizeof(kBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(kBuf) - 1u);
            if (cpLen > 0u) {
                if (req.bufVa == 0ULL || !micant::km::smap::copyFromUser(kBuf, req.bufVa, cpLen)) return 0xC0000005ULL;
            }
            pBuf = kBuf;
            pCap = cpLen;
        } else if (req.op == micant::abi::MICA_CLIP_OP_GET_DATA) {
            pCap = (req.bufLen <= sizeof(kBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(kBuf));
            pBuf = kBuf;
        }

        uint32_t st = dwm.clipboardOp(callerPid, req, pBuf, pCap);
        if (st == 0u && req.op == micant::abi::MICA_CLIP_OP_GET_DATA && req.outBool != 0u && req.bufVa != 0ULL && pCap > 0u) {
            uint32_t cpOut = (req.outLen + 1u <= pCap) ? (req.outLen + 1u) : pCap;
            if (!micant::km::smap::copyToUser(req.bufVa, kBuf, cpOut)) return 0xC0000005ULL;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(st);
    }
    if (ssn == 0xE8) { // NtWin32kQueryTelemetryMica (arg1=MicaWin32kTelemetry*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        auto tel = micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().getTelemetry(130u);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 59: Layered NT Storage Stack, PartMgr, MountMgr & Volume Syscalls (0xE9..0xEA, SMAP Locked!) ---
    if (ssn == 0xE9) { // NtStorageStackOpMica (arg1=MicaStorageOpReq*)
        micant::abi::MicaStorageOpReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.nameA[sizeof(req.nameA) - 1u] = '\0';
        req.nameB[sizeof(req.nameB) - 1u] = '\0';
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        auto& stStack = micant::km::storage_stack::BareMetalStorageStack::get();
        int32_t opSt = 0;

        switch (req.op) {
            case micant::abi::MICA_STOR_OP_ENUM_DISKS: {
                micant::abi::MicaStorDiskDescriptor disks[4]{};
                uint32_t cnt = stStack.enumDisks(disks, 4u);
                req.outCount = cnt;
                if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(micant::abi::MicaStorDiskDescriptor) && cnt > 0u) {
                    uint32_t maxFit = req.userOutCap / static_cast<uint32_t>(sizeof(micant::abi::MicaStorDiskDescriptor));
                    uint32_t cp = (cnt < maxFit) ? cnt : maxFit;
                    if (!micant::km::smap::copyToUser(req.userOutPtr, disks, cp * sizeof(micant::abi::MicaStorDiskDescriptor))) {
                        return 0xC0000005ULL;
                    }
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_GET_DRIVE_LAYOUT: {
                micant::abi::MicaPartitionEntryInfo parts[8]{};
                uint32_t cnt = stStack.getDriveLayout(req.diskOrVolIndex, parts, 8u);
                req.outCount = cnt;
                if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(micant::abi::MicaPartitionEntryInfo) && cnt > 0u) {
                    uint32_t maxFit = req.userOutCap / static_cast<uint32_t>(sizeof(micant::abi::MicaPartitionEntryInfo));
                    uint32_t cp = (cnt < maxFit) ? cnt : maxFit;
                    if (!micant::km::smap::copyToUser(req.userOutPtr, parts, cp * sizeof(micant::abi::MicaPartitionEntryInfo))) {
                        return 0xC0000005ULL;
                    }
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_ENUM_VOLUMES: {
                micant::abi::MicaVolumeMountInfo vols[8]{};
                uint32_t cnt = stStack.enumVolumes(vols, 8u);
                req.outCount = cnt;
                if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(micant::abi::MicaVolumeMountInfo) && cnt > 0u) {
                    uint32_t maxFit = req.userOutCap / static_cast<uint32_t>(sizeof(micant::abi::MicaVolumeMountInfo));
                    uint32_t cp = (cnt < maxFit) ? cnt : maxFit;
                    if (!micant::km::smap::copyToUser(req.userOutPtr, vols, cp * sizeof(micant::abi::MicaVolumeMountInfo))) {
                        return 0xC0000005ULL;
                    }
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_QUERY_VOLUME_BY_NAME: {
                micant::abi::MicaVolumeMountInfo v{};
                opSt = stStack.queryVolumeByName(req.nameA[0] ? req.nameA : nullptr, req.diskOrVolIndex, &v);
                if (opSt == 0) {
                    req.outCount = 1u;
                    if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(v)) {
                        if (!micant::km::smap::copyToUser(req.userOutPtr, &v, sizeof(v))) return 0xC0000005ULL;
                    }
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_DEFINE_DOS_DEVICE: {
                opSt = stStack.defineDosDevice(callerPid, req.flags, req.nameA, req.nameB);
                req.outCount = (opSt == 0) ? 1u : 0u;
                break;
            }
            case micant::abi::MICA_STOR_OP_QUERY_DOS_DEVICE: {
                char target[40]{};
                opSt = stStack.queryDosDevice(req.nameA, target, sizeof(target));
                if (opSt == 0) {
                    copyStr(req.nameB, target, sizeof(req.nameB));
                    size_t tLen = 0u;
                    while (target[tLen]) ++tLen;
                    req.outCount = static_cast<uint32_t>(tLen);
                    if (req.userOutPtr != 0ULL && req.userOutCap >= tLen + 1u) {
                        if (!micant::km::smap::copyToUser(req.userOutPtr, target, tLen + 1u)) return 0xC0000005ULL;
                    }
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_STORAGE_IOCTL: {
                if (req.ioctlCode == micant::abi::MICA_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX ||
                    req.ioctlCode == micant::abi::MICA_IOCTL_STORAGE_QUERY_PROPERTY) {
                    micant::abi::MicaStorDiskDescriptor disks[4]{};
                    uint32_t cnt = stStack.enumDisks(disks, 4u);
                    bool found = false;
                    for (uint32_t i = 0u; i < cnt; ++i) {
                        if (disks[i].diskNumber == req.diskOrVolIndex) {
                            found = true;
                            req.outCount = static_cast<uint32_t>(sizeof(disks[i]));
                            if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(disks[i])) {
                                if (!micant::km::smap::copyToUser(req.userOutPtr, &disks[i], sizeof(disks[i]))) {
                                    return 0xC0000005ULL;
                                }
                            } else {
                                opSt = static_cast<int32_t>(0xC0000023u);
                            }
                            break;
                        }
                    }
                    if (!found) opSt = static_cast<int32_t>(0xC000000Eu);
                } else if (req.ioctlCode == micant::abi::MICA_IOCTL_DISK_GET_DRIVE_LAYOUT_EX) {
                    micant::abi::MicaPartitionEntryInfo parts[8]{};
                    uint32_t cnt = stStack.getDriveLayout(req.diskOrVolIndex, parts, 8u);
                    req.outCount = cnt;
                    if (cnt > 0u && req.userOutPtr != 0ULL && req.userOutCap >= sizeof(micant::abi::MicaPartitionEntryInfo)) {
                        uint32_t maxFit = req.userOutCap / static_cast<uint32_t>(sizeof(micant::abi::MicaPartitionEntryInfo));
                        uint32_t cp = (cnt < maxFit) ? cnt : maxFit;
                        if (!micant::km::smap::copyToUser(req.userOutPtr, parts, cp * sizeof(micant::abi::MicaPartitionEntryInfo))) {
                            return 0xC0000005ULL;
                        }
                    }
                } else if (req.ioctlCode == micant::abi::MICA_IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS) {
                    micant::abi::MicaStorageDiskExtent ext{};
                    opSt = stStack.getVolumeDiskExtent(req.diskOrVolIndex, &ext);
                    if (opSt == 0) {
                        req.outCount = static_cast<uint32_t>(sizeof(ext));
                        if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(ext)) {
                            if (!micant::km::smap::copyToUser(req.userOutPtr, &ext, sizeof(ext))) return 0xC0000005ULL;
                        } else {
                            opSt = static_cast<int32_t>(0xC0000023u);
                        }
                    }
                } else if (req.ioctlCode == micant::abi::MICA_FSCTL_GET_NTFS_VOLUME_DATA) {
                    micant::abi::MicaNtfsVolumeData nd{};
                    opSt = stStack.queryNtfsVolumeData(req.diskOrVolIndex, &nd);
                    if (opSt == 0) {
                        req.outCount = static_cast<uint32_t>(sizeof(nd));
                        if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(nd)) {
                            if (!micant::km::smap::copyToUser(req.userOutPtr, &nd, sizeof(nd))) return 0xC0000005ULL;
                        } else {
                            opSt = static_cast<int32_t>(0xC0000023u);
                        }
                    }
                } else if (req.ioctlCode == micant::abi::MICA_FSCTL_IS_VOLUME_DIRTY) {
                    uint32_t dirtyFlags = 0u;
                    req.outCount = sizeof(dirtyFlags);
                    if (req.userOutPtr != 0ULL && req.userOutCap >= sizeof(dirtyFlags)) {
                        if (!micant::km::smap::copyToUser(req.userOutPtr, &dirtyFlags, sizeof(dirtyFlags))) return 0xC0000005ULL;
                    } else {
                        opSt = static_cast<int32_t>(0xC0000023u);
                    }
                } else {
                    opSt = static_cast<int32_t>(0xC00000BBu);
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_RAW_VOLUME_READ: {
                alignas(16) uint8_t kSec[4096]{};
                uint32_t secs = req.countOrLen;
                if (secs == 0u || secs > 8u) {
                    opSt = static_cast<int32_t>(0xC000000Du);
                } else {
                    opSt = stStack.readVolumeSectors(req.diskOrVolIndex, req.lbaOrOffset, secs, kSec, sizeof(kSec));
                    if (opSt == 0) {
                        uint32_t bytes = secs * 512u;
                        req.outCount = bytes;
                        if (req.userOutPtr == 0ULL || req.userOutCap < bytes) {
                            opSt = static_cast<int32_t>(0xC0000023u);
                        } else if (!micant::km::smap::copyToUser(req.userOutPtr, kSec, bytes)) {
                            return 0xC0000005ULL;
                        }
                    }
                }
                break;
            }
            case micant::abi::MICA_STOR_OP_RESCAN_PARTITIONS: {
                req.outCount = stStack.scanAllDisksAndMountVolumes();
                break;
            }
            case micant::abi::MICA_STOR_OP_GET_LOGICAL_DRIVES: {
                req.outCount = stStack.getLogicalDrivesMask();
                break;
            }
            default:
                opSt = static_cast<int32_t>(0xC000000Du);
                break;
        }
        req.resultStatus = static_cast<uint32_t>(opSt);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(static_cast<uint32_t>(opSt));
    }
    if (ssn == 0xEA) { // NtQueryStorageStackTelemetryMica (arg1=MicaStorageTelemetry*)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaStorageTelemetry tel{};
        micant::km::storage_stack::BareMetalStorageStack::get().queryTelemetry(&tel);
        return micant::km::smap::copyToUser(arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
    }

    // --- Milestone 61: SMAP-Hardened Intel HDA / AC'97 Audio & USB 3.0 xHCI Syscalls (0xA0..0xA3, 0xEB..0xEC) ---
    if (ssn == 0xA0) { // NtAudioQueryDevice (Live Intel ICH9 HDA / AC'97 PCIe DMA Telemetry, SMAP Locked!)
        if (arg1 == 0ULL || arg2 < sizeof(micant::km::ac97_baremetal::NtAudioDeviceInfo)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::km::ac97_baremetal::NtAudioDeviceInfo info{};
        micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().queryLegacyDeviceInfo(info);
        return micant::km::smap::copyToUser(arg1, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
    }
    if (ssn == 0xA1) { // NtAudioOpenStream (Per-PID 48 kHz 16-bit Stereo PCM Stream -> Intel HDA/AC'97 DMA)
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        return micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().openStreamForPid(
            callerPid, static_cast<uint32_t>(arg1), static_cast<uint32_t>(arg2), static_cast<uint32_t>(arg3)
        );
    }
    if (ssn == 0xA2) { // NtAudioWritePcm (SMAP-Hardened Chunked Ring-3 -> Hardware HDA/AC'97 BDL DMA!)
        struct NtAudioWriteK { uint64_t hStream; uint64_t bufPtr; uint32_t len; int32_t outWritten; };
        if (arg1 == 0ULL) return 0xC0000005ULL;
        NtAudioWriteK req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        if (req.bufPtr == 0ULL || req.len < 4u || req.len > (4u * 1024u * 1024u)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        alignas(64) static uint8_t s_audioStageBuf[65536]{};
        uint32_t totalLen = req.len & ~3u;
        uint32_t off = 0u;
        int32_t totalWritten = 0;
        while (off < totalLen) {
            uint32_t chunk = totalLen - off;
            if (chunk > sizeof(s_audioStageBuf)) chunk = static_cast<uint32_t>(sizeof(s_audioStageBuf));
            if (!micant::km::smap::copyFromUser(s_audioStageBuf, req.bufPtr + off, chunk)) {
                return 0xC0000005ULL;
            }
            int32_t w = micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().writePcm(
                req.hStream, callerPid, s_audioStageBuf, chunk
            );
            if (w < 0) { totalWritten = -1; break; }
            if (w == 0) break;
            totalWritten += w;
            off += chunk;
        }
        req.outWritten = totalWritten;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return (totalWritten >= 0) ? 0ULL : 0xC0000001ULL;
    }
    if (ssn == 0xA3) { // NtAudioCloseStream
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint32_t callerPid = mp.getCurrentProcess() ? mp.getCurrentProcess()->pid : 4u;
        return micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().closeStream(arg1, callerPid)
            ? 0ULL : 0xC0000008ULL;
    }
    if (ssn == 0xEB) { // NtAudioControlMica (arg1=MicaAudioControlReq*, SMAP Locked!)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaAudioControlReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& aud = micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get();
        int32_t opSt = 0;
        switch (req.op) {
            case micant::abi::MICA_AUDIO_OP_QUERY_TELEMETRY: {
                if (req.userBufVa == 0ULL || req.userBufLen < sizeof(micant::abi::MicaAudioTelemetry)) {
                    opSt = static_cast<int32_t>(0xC000000Du);
                    break;
                }
                micant::abi::MicaAudioTelemetry tel{};
                aud.queryTelemetry(tel);
                if (!micant::km::smap::copyToUser(req.userBufVa, &tel, sizeof(tel))) return 0xC0000005ULL;
                req.outValue = sizeof(tel);
                break;
            }
            case micant::abi::MICA_AUDIO_OP_SET_VOLUME: {
                if (!aud.setVolume(req.streamHandle, req.value)) opSt = static_cast<int32_t>(0xC0000008u);
                break;
            }
            case micant::abi::MICA_AUDIO_OP_GET_VOLUME: {
                uint32_t vol = 0u;
                if (!aud.getVolume(req.streamHandle, vol)) opSt = static_cast<int32_t>(0xC0000008u);
                else req.outValue = vol;
                break;
            }
            case micant::abi::MICA_AUDIO_OP_CAPTURE_PCM: {
                if (req.userBufVa == 0ULL || req.userBufLen == 0u) {
                    opSt = static_cast<int32_t>(0xC000000Du);
                    break;
                }
                alignas(64) static uint8_t s_capTmp[16384]{};
                uint32_t want = (req.userBufLen > sizeof(s_capTmp)) ? static_cast<uint32_t>(sizeof(s_capTmp)) : req.userBufLen;
                uint32_t got = aud.capturePcm(s_capTmp, want);
                if (got > 0u && !micant::km::smap::copyToUser(req.userBufVa, s_capTmp, got)) return 0xC0000005ULL;
                req.outValue = got;
                break;
            }
            case micant::abi::MICA_AUDIO_OP_GET_POSITION: {
                uint64_t pos = 0ULL;
                if (!aud.getStreamPosition(req.streamHandle, pos)) opSt = static_cast<int32_t>(0xC0000008u);
                else req.outValue = pos;
                break;
            }
            case micant::abi::MICA_AUDIO_OP_RESET_STREAM: {
                if (!aud.resetOrPauseStream(req.streamHandle, true, 0u)) opSt = static_cast<int32_t>(0xC0000008u);
                break;
            }
            case micant::abi::MICA_AUDIO_OP_PAUSE_STREAM: {
                if (!aud.resetOrPauseStream(req.streamHandle, false, req.value)) opSt = static_cast<int32_t>(0xC0000008u);
                break;
            }
            default:
                opSt = static_cast<int32_t>(0xC000000Du);
                break;
        }
        req.outStatus = static_cast<uint32_t>(opSt);
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(static_cast<uint32_t>(opSt));
    }
    if (ssn == 0xEC) { // NtUsbStackOpMica (arg1=MicaUsbStackReq*, SMAP Locked!)
        if (arg1 == 0ULL) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        micant::abi::MicaUsbStackReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto& xhci = micant::km::xhci_baremetal::XhciBareMetalEngine::get();
        int32_t opSt = 0;
        switch (req.op) {
            case micant::abi::MICA_USB_OP_QUERY_TELEMETRY: {
                if (req.userOutVa == 0ULL || req.userOutCap < sizeof(micant::abi::MicaUsbTelemetry)) {
                    opSt = static_cast<int32_t>(0xC000000Du);
                    break;
                }
                micant::abi::MicaUsbTelemetry tel{};
                xhci.queryTelemetry(tel);
                if (!micant::km::smap::copyToUser(req.userOutVa, &tel, sizeof(tel))) return 0xC0000005ULL;
                req.outBytesReturned = static_cast<uint32_t>(sizeof(tel));
                break;
            }
            case micant::abi::MICA_USB_OP_ENUM_DEVICES: {
                if (req.userOutVa == 0ULL || req.userOutCap < sizeof(micant::abi::MicaUsbDeviceInfo)) {
                    opSt = static_cast<int32_t>(0xC000000Du);
                    break;
                }
                micant::abi::MicaUsbDeviceInfo devs[micant::abi::MICA_USB_MAX_DEVICES]{};
                uint32_t maxDevs = req.userOutCap / static_cast<uint32_t>(sizeof(micant::abi::MicaUsbDeviceInfo));
                if (maxDevs > micant::abi::MICA_USB_MAX_DEVICES) maxDevs = micant::abi::MICA_USB_MAX_DEVICES;
                uint32_t n = xhci.enumDevices(devs, maxDevs);
                if (n > 0u && !micant::km::smap::copyToUser(req.userOutVa, devs, n * sizeof(micant::abi::MicaUsbDeviceInfo))) {
                    return 0xC0000005ULL;
                }
                req.outBytesReturned = n * static_cast<uint32_t>(sizeof(micant::abi::MicaUsbDeviceInfo));
                break;
            }
            case micant::abi::MICA_USB_OP_GET_DESCRIPTOR: {
                if (req.userOutVa == 0ULL || req.userOutCap == 0u) {
                    opSt = static_cast<int32_t>(0xC000000Du);
                    break;
                }
                uint8_t descBuf[128]{};
                uint32_t cap = (req.userOutCap > sizeof(descBuf)) ? static_cast<uint32_t>(sizeof(descBuf)) : req.userOutCap;
                uint32_t got = 0u;
                opSt = xhci.submitGetDescriptorUrb(
                    req.slotOrIndex, static_cast<uint8_t>(req.descType), static_cast<uint8_t>(req.descIndex),
                    descBuf, cap, &got
                );
                if (opSt == 0 && got > 0u) {
                    if (!micant::km::smap::copyToUser(req.userOutVa, descBuf, got)) return 0xC0000005ULL;
                    req.outBytesReturned = got;
                }
                break;
            }
            case micant::abi::MICA_USB_OP_POLL_HID: {
                char xc = 0; bool t = false, e = false, en = false;
                (void)xhci.tryGetKeystroke(xc, t, e, en);
                req.outBytesReturned = xhci.getTransferCount();
                break;
            }
            default:
                opSt = static_cast<int32_t>(0xC000000Du);
                break;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return static_cast<uint64_t>(static_cast<uint32_t>(opSt));
    }


    if (ssn == 0xF9) { // NtNotifyChangeDirectoryFile (Milestone 67: ReadDirectoryChangesW, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDirNotifyReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaDirNotifyReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        auto* he = lookupKernelFileHandle(req.dirHandle);
        if (!he || !he->isDirectory) return micant::abi::MICA_STATUS_INVALID_HANDLE;
        auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
        char watchDir[128]{};
        if (he->isExt4) {
            copyStr(watchDir, "E:\\", sizeof(watchDir));
            concatStr(watchDir, he->path, sizeof(watchDir));
        } else {
            copyStr(watchDir, he->path, sizeof(watchDir));
        }
        uint32_t afterSeq = req.afterSeq;
        if (afterSeq == 0u) {
            if (he->watchLastSeq == 0u) he->watchLastSeq = fsNotify.getCurrentEventSeq();
            afterSeq = he->watchLastSeq;
        }
        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t timeoutMs = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs > 15000ULL) ? 15000ULL : req.timeoutMs;
        uint32_t evAction = 0u, evSeq = 0u, evHasMore = 0u;
        char relName[128]{};
        bool matched = false;
        while (true) {
            if (fsNotify.pollMatchingEvent(watchDir, req.watchSubtree != 0u, req.notifyFilter, afterSeq,
                                           evAction, relName, sizeof(relName), evSeq, evHasMore)) {
                matched = true;
                break;
            }
            if (timeoutMs == 0ULL || (HalpQueryMonotonicMs() - startMs) >= timeoutMs) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        if (!matched) return micant::abi::MICA_STATUS_TIMEOUT;
        he->watchLastSeq    = evSeq;
        req.afterSeq        = evSeq;
        req.outAction       = evAction;
        req.outHasMore      = evHasMore;
        copyStr(req.outFileName, relName, sizeof(req.outFileName));
        uint32_t nLen = 0u;
        while (req.outFileName[nLen]) ++nLen;
        req.outNameLenChars = nLen;
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0xFA) { // NtFsMetaControl (Milestone 67: Attributes, Timestamps, FileInfo, Truncate, DeleteOnClose, Symlinks & HardLinks, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaFsMetaReq)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaFsMetaReq req{};
        if (!micant::km::smap::copyFromUser(&req, arg1, sizeof(req))) return 0xC0000005ULL;
        req.path[sizeof(req.path) - 1] = '\0';
        req.targetPath[sizeof(req.targetPath) - 1] = '\0';
        auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
        auto& ntfs     = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        uint64_t nowFt = HalpQueryLiveFileTime100ns();

        auto queryDiskPathMeta = [&](const char* rawPath, bool followReparse, micant::abi::MicaFsMetaReq& out) noexcept -> bool {
            char norm[128]{};
            micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(rawPath, norm, sizeof(norm));
            if (!norm[0]) return false;
            // Check exact symlink first when not following reparse
            char symTarget[128]{};
            bool symIsDir = false;
            if (!followReparse && fsNotify.findSymlinkExact(norm, symTarget, sizeof(symTarget), symIsDir)) {
                out.attributes     = micant::abi::MICA_FILE_ATTR_REPARSE_POINT |
                                     (symIsDir ? micant::abi::MICA_FILE_ATTR_DIRECTORY : micant::abi::MICA_FILE_ATTR_ARCHIVE);
                out.reparseTag     = micant::abi::MICA_IO_REPARSE_TAG_SYMLINK;
                out.fileSize       = 0ULL;
                out.nNumberOfLinks = 1u;
                out.fileIndex      = 0x53594D01ULL;
                out.volumeSerial   = 0x4D494341u;
                out.creationTime   = nowFt;
                out.lastAccessTime = nowFt;
                out.lastWriteTime  = nowFt;
                copyStr(out.path, norm, sizeof(out.path));
                copyStr(out.targetPath, symTarget, sizeof(out.targetPath));
                fsNotify.applyOverrides(norm, out.attributes, out.creationTime, out.lastAccessTime, out.lastWriteTime);
                return true;
            }
            char resolved[128]{};
            if (followReparse) {
                (void)fsNotify.resolveSymlinkPath(norm, resolved, sizeof(resolved));
            } else {
                copyStr(resolved, norm, sizeof(resolved));
            }
            char canonical[128]{};
            (void)fsNotify.resolveHardLink(resolved, canonical, sizeof(canonical));

            char ext4Rel[64]{};
            if (extractExt4RelativePath(canonical, ext4Rel, sizeof(ext4Rel))) {
                micant::abi::MicaExt4FileInfoReq infoReq{};
                copyStr(infoReq.name, ext4Rel, sizeof(infoReq.name));
                infoReq.createIfMissing = 0u;
                uint64_t outInfo = 0;
                if (dispatchExt4VfsIoctlLocked(micant::abi::MICA_IOCTL_EXT4_OPEN_STAT, &infoReq, sizeof(infoReq), outInfo) != 0) {
                    return false;
                }
                out.attributes     = infoReq.isDirectory ? micant::abi::MICA_FILE_ATTR_DIRECTORY : micant::abi::MICA_FILE_ATTR_ARCHIVE;
                out.reparseTag     = 0u;
                out.fileSize       = infoReq.fileSize;
                out.fileIndex      = infoReq.inodeNum;
                out.nNumberOfLinks = fsNotify.getHardLinkCount(canonical);
                out.volumeSerial   = 0x45585434u;
                out.creationTime   = nowFt;
                out.lastAccessTime = nowFt;
                out.lastWriteTime  = nowFt;
                copyStr(out.path, canonical, sizeof(out.path));
                fsNotify.applyOverrides(canonical, out.attributes, out.creationTime, out.lastAccessTime, out.lastWriteTime);
                return true;
            }
            micant::km::ntfs_baremetal::NtfsDirEntry ent{};
            if (!ntfs.isMounted() || !ntfs.findPath(canonical, ent)) return false;
            out.attributes     = ent.isDirectory ? micant::abi::MICA_FILE_ATTR_DIRECTORY : micant::abi::MICA_FILE_ATTR_ARCHIVE;
            out.reparseTag     = 0u;
            out.fileSize       = ent.fileSize;
            out.fileIndex      = ent.mftRecordNumber;
            out.nNumberOfLinks = fsNotify.getHardLinkCount(canonical);
            out.volumeSerial   = 0x4D494341u;
            out.creationTime   = nowFt;
            out.lastAccessTime = nowFt;
            out.lastWriteTime  = nowFt;
            copyStr(out.path, canonical, sizeof(out.path));
            fsNotify.applyOverrides(canonical, out.attributes, out.creationTime, out.lastAccessTime, out.lastWriteTime);
            return true;
        };

        uint64_t rc = 0ULL;
        if (req.op == micant::abi::MICA_FS_OP_QUERY_BY_PATH) {
            fsNotify.noteMetaQuery();
            bool follow = (req.flags & 1u) != 0u;
            if (!queryDiskPathMeta(req.path, follow, req)) return 0xC0000034ULL;
        } else if (req.op == micant::abi::MICA_FS_OP_QUERY_BY_HANDLE) {
            fsNotify.noteMetaQuery();
            auto* he = lookupKernelFileHandle(req.handle);
            if (!he) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            char fullP[128]{};
            if (he->isExt4) { copyStr(fullP, "E:\\", sizeof(fullP)); concatStr(fullP, he->path, sizeof(fullP)); }
            else { copyStr(fullP, he->path, sizeof(fullP)); }
            if (he->isSymlinkHandle) {
                if (!queryDiskPathMeta(he->path, false, req)) return 0xC0000034ULL;
            } else {
                req.attributes     = he->isDirectory ? micant::abi::MICA_FILE_ATTR_DIRECTORY : micant::abi::MICA_FILE_ATTR_ARCHIVE;
                req.reparseTag     = 0u;
                req.fileSize       = he->fileSize;
                req.fileIndex      = he->isExt4 ? static_cast<uint64_t>(he->ext4Inode) : he->mftRecordNumber;
                req.nNumberOfLinks = fsNotify.getHardLinkCount(fullP);
                req.volumeSerial   = he->isExt4 ? 0x45585434u : 0x4D494341u;
                req.creationTime   = nowFt;
                req.lastAccessTime = nowFt;
                req.lastWriteTime  = nowFt;
                micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(fullP, req.path, sizeof(req.path));
                fsNotify.applyOverrides(req.path, req.attributes, req.creationTime, req.lastAccessTime, req.lastWriteTime);
            }
        } else if (req.op == micant::abi::MICA_FS_OP_SET_ATTR_PATH) {
            char norm[128]{};
            micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(req.path, norm, sizeof(norm));
            micant::abi::MicaFsMetaReq probe{};
            if (!queryDiskPathMeta(norm, false, probe)) return 0xC0000034ULL;
            fsNotify.setAttributes(probe.path, req.attributes);
        } else if (req.op == micant::abi::MICA_FS_OP_SET_ATTR_HANDLE) {
            auto* he = lookupKernelFileHandle(req.handle);
            if (!he) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            char fullP[128]{};
            if (he->isExt4) { copyStr(fullP, "E:\\", sizeof(fullP)); concatStr(fullP, he->path, sizeof(fullP)); }
            else { copyStr(fullP, he->path, sizeof(fullP)); }
            fsNotify.setAttributes(fullP, req.attributes);
            if (req.creationTime || req.lastAccessTime || req.lastWriteTime) {
                fsNotify.setTimes(fullP, req.creationTime, req.lastAccessTime, req.lastWriteTime);
            }
        } else if (req.op == micant::abi::MICA_FS_OP_SET_TIME_HANDLE) {
            auto* he = lookupKernelFileHandle(req.handle);
            if (!he) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            char fullP[128]{};
            if (he->isExt4) { copyStr(fullP, "E:\\", sizeof(fullP)); concatStr(fullP, he->path, sizeof(fullP)); }
            else { copyStr(fullP, he->path, sizeof(fullP)); }
            fsNotify.setTimes(fullP, req.creationTime, req.lastAccessTime, req.lastWriteTime);
        } else if (req.op == micant::abi::MICA_FS_OP_SET_END_OF_FILE) {
            auto* he = lookupKernelFileHandle(req.handle);
            if (!he || he->isDirectory || he->isSymlinkHandle) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            size_t newSize = static_cast<size_t>((req.flags & 1u) ? req.fileSize : he->cursor);
            if (newSize > sizeof(s_ntfsSyscallWriteBuf)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
            if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                micant::km::cc_baremetal::BareMetalCacheManager::get().detachFileHandle(he->ccMapIdx);
                he->ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
            }
            std::memset(s_ntfsSyscallWriteBuf, 0, newSize);
            if (!he->isExt4) {
                size_t got = 0;
                if (he->fileSize > 0) ntfs.readFile(he->path, s_ntfsSyscallWriteBuf, sizeof(s_ntfsSyscallWriteBuf), got);
                if (newSize > got) std::memset(s_ntfsSyscallWriteBuf + got, 0, newSize - got);
                if (!ntfs.writeFile(he->path, s_ntfsSyscallWriteBuf, newSize)) return 0xC0000001ULL;
                he->fileSize = newSize;
                if (he->cursor > newSize) he->cursor = newSize;
                micant::km::cc_baremetal::BareMetalCacheManager::get().purgeByPathOnDelete(micant::km::cc_baremetal::CC_VOL_NTFS, he->path);
                fsNotify.noteSetEndOfFile();
                fsNotify.publishEvent(micant::abi::MICA_FILE_ACTION_MODIFIED, he->path);
            } else {
                size_t keep = (he->fileSize < newSize) ? he->fileSize : newSize;
                if (keep > 0 && he->ext4Inode != 0) {
                    micant::abi::MicaExt4ReadRangeReq rr{};
                    rr.inodeNum     = he->ext4Inode;
                    rr.byteOffset   = 0u;
                    rr.length       = static_cast<uint32_t>(keep);
                    rr.dstKernelPtr = reinterpret_cast<uint64_t>(s_ntfsSyscallWriteBuf);
                    uint64_t rrInfo = 0;
                    (void)dispatchExt4VfsIoctlLocked(micant::abi::MICA_IOCTL_EXT4_READ_RANGE, &rr, sizeof(rr), rrInfo);
                }
                micant::abi::MicaExt4WriteFileReq wr{};
                copyStr(wr.name, he->path, sizeof(wr.name));
                wr.srcKernelPtr = reinterpret_cast<uint64_t>(s_ntfsSyscallWriteBuf);
                wr.length = static_cast<uint32_t>(newSize);
                uint64_t wrInfo = 0;
                if (dispatchExt4VfsIoctlLocked(micant::abi::MICA_IOCTL_EXT4_WRITE_FILE, &wr, sizeof(wr), wrInfo) != 0) return 0xC0000001ULL;
                he->fileSize = newSize;
                if (he->cursor > newSize) he->cursor = newSize;
                fsNotify.noteSetEndOfFile();
                fsNotify.publishEvent(micant::abi::MICA_FILE_ACTION_MODIFIED, he->origPath);
            }
            req.fileSize = he->fileSize;
        } else if (req.op == micant::abi::MICA_FS_OP_SET_DISPOSITION) {
            auto* he = lookupKernelFileHandle(req.handle);
            if (!he) return micant::abi::MICA_STATUS_INVALID_HANDLE;
            he->deleteOnClose = (req.flags != 0u);
        } else if (req.op == micant::abi::MICA_FS_OP_CREATE_SYMLINK) {
            if (!fsNotify.createSymlink(req.path, req.targetPath, (req.flags & 1u) != 0u)) {
                return 0xC0000035ULL;
            }
        } else if (req.op == micant::abi::MICA_FS_OP_CREATE_HARDLINK) {
            micant::abi::MicaFsMetaReq probe{};
            if (!queryDiskPathMeta(req.targetPath, true, probe) ||
                (probe.attributes & micant::abi::MICA_FILE_ATTR_DIRECTORY) != 0u) {
                return 0xC0000034ULL;
            }
            if (!fsNotify.createHardLink(req.path, probe.path)) return 0xC0000035ULL;
        } else if (req.op == micant::abi::MICA_FS_OP_READ_SYMLINK) {
            auto* he = lookupKernelFileHandle(req.handle);
            const char* qPath = (he && he->isSymlinkHandle) ? he->path : req.path;
            bool isDir = false;
            if (!fsNotify.findSymlinkExact(qPath, req.targetPath, sizeof(req.targetPath), isDir)) {
                return 0xC0000275ULL; // STATUS_NOT_A_REPARSE_POINT
            }
            req.reparseTag = micant::abi::MICA_IO_REPARSE_TAG_SYMLINK;
            req.flags = isDir ? 1u : 0u;
        } else {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        if (!micant::km::smap::copyToUser(arg1, &req, sizeof(req))) return 0xC0000005ULL;
        return rc;
    }

    if (ssn == 0xFB) { // NtQueryFs67Telemetry (Milestone 67, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaFs67Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaFs67Telemetry tel{};
        micant::km::fs_notify::BareMetalFsNotifyEngine::get().fillTelemetry(tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }

    if (ssn == 0xFC) { // NtQueryNet68Telemetry (Milestone 68, SMAP Locked!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNet68Telemetry)) {
            return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        }
        micant::abi::MicaNet68Telemetry tel{};
        micant::km::net_stack::BareMetalNdisAfdEngine::get().getNet68Telemetry(200u, tel);
        if (!micant::km::smap::copyToUser(arg1, &tel, sizeof(tel))) return 0xC0000005ULL;
        return 0ULL;
    }


    return MICA_SYSCALL_NOT_HANDLED;
}

KernelTuSingletonAddrs IoSubsysProbeTuSingletons74() noexcept {
    return HalpCaptureLocalSingletons74();
}

} // namespace micant::kernel
