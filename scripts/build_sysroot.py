#!/usr/bin/env python3
"""
MicaNT Modular Sysroot Builder
Assembles the authentic freestanding Windows NT operating system directory tree:
  - EFI/BOOT/BOOTX64.EFI          (Freestanding UEFI Boot Application)
  - Windows/System32/ntoskrnl.exe  (Freestanding Native Ring 0 Kernel)
  - Windows/System32/*.dll        (Known DLLs: ntdll, kernel32, user32, etc.)
  - Windows/System32/drivers/*.sys(Kernel Drivers: AHCI, I210, TCP/IP, FS drivers)
  - Windows/System32/*.exe        (Subsystem Services & Shell utilities)
  - Windows/System32/config/*     (Registry Hives: SYSTEM, SOFTWARE, SAM, etc.)
  - Windows/System32/drivers/etc/*(Network configuration databases)
"""

import concurrent.futures
import hashlib
import os
import struct
import sys
import shutil
import subprocess
from pathlib import Path

# ============================================================================
# Clean-Room RFC 8032 Ed25519 Kernel Manifest Signer (Zero third-party deps)
# ============================================================================
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX_SQ = ((_ED_BY * _ED_BY - 1) * pow(_ED_D * _ED_BY * _ED_BY + 1, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = pow(_ED_BX_SQ, (_ED_P + 3) // 8, _ED_P)
if (_ED_BX * _ED_BX - _ED_BX_SQ) % _ED_P != 0:
    _ED_BX = (_ED_BX * _ED_I) % _ED_P
if _ED_BX % 2 != 0:
    _ED_BX = _ED_P - _ED_BX
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)

def _ed_point_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)

def _ed_scalar_mul(pt, scalar):
    q = (0, 1, 1, 0)
    r = pt
    while scalar > 0:
        if scalar & 1:
            q = _ed_point_add(q, r)
        r = _ed_point_add(r, r)
        scalar >>= 1
    return q

def _ed_encode_point(pt):
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    enc = bytearray(((y * zi) % _ED_P).to_bytes(32, "little"))
    enc[31] |= (((x * zi) % _ED_P) & 1) << 7
    return bytes(enc)

def _ed25519_sign_manifest(kernel_bytes: bytes) -> bytes:
    """Build and RFC 8032 Ed25519-sign the 128-byte MicaBootManifest for ntoskrnl.exe."""
    seed32 = hashlib.sha256(b"MicaNT-CleanRoom-Boot-Signing-Key-v1").digest()
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    pub = _ed_encode_point(_ed_scalar_mul(_ED_B, a))

    sha256_digest = hashlib.sha256(kernel_bytes).digest()
    header48 = struct.pack("<QII", 0x4D49434153494731, 1, len(kernel_bytes)) + sha256_digest
    assert len(header48) == 48

    r = int.from_bytes(hashlib.sha512(prefix + header48).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_scalar_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + header48).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    sig64 = r_enc + s.to_bytes(32, "little")
    manifest = header48 + sig64 + (b"\x00" * 16)
    assert len(manifest) == 128
    return manifest

# ============================================================================
# Milestone 131: Clean-Room PE/COFF Authenticode RSA-2048/SHA-256 + X.509/PKCS#7
#                & UEFI 2.10 EFI_SIGNATURE_LIST (db / dbx) Signer (Zero third-party deps)
# ============================================================================
_AUTH_RSA_N = int(
    "cfc5157463a897b4fd92fc5d682dbafb9226e3f1dc2eea6e256bdf01c91eb977"
    "bf8ba0bbfc64da69d2c79ab39f46ad05215c3801fff1a3c73a86e3fc52a80777"
    "22b02e13af093e5d9fc4206527289ff6e7ed782dc40efbf64a73bd196c8082c0"
    "01f7aa00e9ebf45d7233557d7ca0f7d8b58dc8b5751062a743a7a227906d949d"
    "04505dca50eafd413b869ad2fb9cb9b5f526dac5d9fa61a886489087f67a81fe"
    "6d53bc4550900ad808eb1e3ee566055f8d79930d8220a1a7fa8fdcf6b702d784"
    "8688db4647e449583cd1e0d377ba6620b6ecb67b1ff77b4b7bcadc6cf41bc02d"
    "27dfa58c1531e91cb863a13a1368b1f15b7b4efbcdc396ed062ba3c15aa64f61", 16
)
_AUTH_RSA_D = int(
    "175bc8f5b4de976fb9b274bceba1788c1ffa4f5639b2ec98458cc31da846d403"
    "2a7dc02c624bd46261581f84623bc7e7f3c0326bc7229b8f227d57d45e5695c0"
    "471e17900ef5b3154389013b5e13ab284f1adb9009a2c5a102edd02cb38e1f25"
    "07139901514b3dc5e3b8f1bb91ef66edee3b6a7d3c1403835a8fd6232c91a54b"
    "6dfca47c32053078075898b647498d72009e79a72cee3d1f898c6c169ac8f69e"
    "de23fdfa8273b9db81c6d906819dafc958847712dac2a83373cfc1249300df22"
    "4a92fe15f093e31a7a6ed70d2ef75380641ca8bb76818e150e49ec3da9b6ecb9"
    "3f979b743127f1ff9f8273f9cd84e9e74c10a8d03921ca01fbe2856897cebd81", 16
)
_AUTH_RSA_E = 65537

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body

def _der_int(val: int) -> bytes:
    if val == 0:
        b = b"\x00"
    else:
        b = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
    return _der_tlv(0x02, b)

def _rsa2048_pkcs1_sign_sha256(digest32: bytes) -> bytes:
    assert len(digest32) == 32
    di_prefix = bytes([
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20
    ])
    ps = b"\xFF" * (256 - 3 - len(di_prefix) - 32)
    em = b"\x00\x01" + ps + b"\x00" + di_prefix + digest32
    m = int.from_bytes(em, "big")
    s = pow(m, _AUTH_RSA_D, _AUTH_RSA_N)
    return s.to_bytes(256, "big")

def _build_micant_x509_cert() -> tuple[bytes, bytes]:
    """Build a canonical DER X.509 v3 certificate for MicaNT Boot Root CA (RSA-2048/SHA-256)."""
    oid_sha256_rsa = _der_tlv(0x06, bytes([0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B]))
    oid_rsa_enc    = _der_tlv(0x06, bytes([0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01]))
    oid_cn         = _der_tlv(0x06, bytes([0x55,0x04,0x03]))
    der_null       = b"\x05\x00"
    sig_alg        = _der_tlv(0x30, oid_sha256_rsa + der_null)
    cn_val         = _der_tlv(0x0C, b"MicaNT Clean-Room Boot Root CA 2026")
    dn_seq         = _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, oid_cn + cn_val)))
    validity       = _der_tlv(0x30, _der_tlv(0x17, b"260101000000Z") + _der_tlv(0x17, b"361231235959Z"))
    rsa_pub_seq    = _der_tlv(0x30, _der_int(_AUTH_RSA_N) + _der_int(_AUTH_RSA_E))
    spki           = _der_tlv(0x30, _der_tlv(0x30, oid_rsa_enc + der_null) + _der_tlv(0x03, b"\x00" + rsa_pub_seq))
    tbs = _der_tlv(0x30,
        _der_tlv(0xA0, _der_int(2)) +  # v3
        _der_int(0x4D4943410131) +     # serialNumber
        sig_alg +
        dn_seq +                       # issuer
        validity +
        dn_seq +                       # subject
        spki
    )
    cert_sig = _rsa2048_pkcs1_sign_sha256(hashlib.sha256(tbs).digest())
    x509_der = _der_tlv(0x30, tbs + sig_alg + _der_tlv(0x03, b"\x00" + cert_sig))
    return x509_der, dn_seq

def _compute_pe_authenticode_sha256(pe: bytes) -> bytes:
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    num_secs = struct.unpack_from("<H", pe, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", pe, pe_off + 20)[0]
    opt_off = pe_off + 24
    checksum_off = opt_off + 64
    sec_dir_off = opt_off + 112 + 4 * 8
    size_of_hdrs = struct.unpack_from("<I", pe, opt_off + 60)[0]
    h = hashlib.sha256()
    h.update(pe[:checksum_off])
    h.update(pe[checksum_off + 4 : sec_dir_off])
    h.update(pe[sec_dir_off + 8 : size_of_hdrs])
    spans = []
    sh_off = opt_off + opt_sz
    for i in range(num_secs):
        rsz, rptr = struct.unpack_from("<II", pe, sh_off + i * 40 + 16)
        if rsz > 0 and rptr > 0:
            spans.append((rptr, rsz))
    spans.sort(key=lambda x: x[0])
    sum_bytes = size_of_hdrs
    for rptr, rsz in spans:
        h.update(pe[rptr : rptr + rsz])
        if rptr + rsz > sum_bytes:
            sum_bytes = rptr + rsz
    if len(pe) > sum_bytes:
        h.update(pe[sum_bytes:])
    return h.digest()

def _authenticode_sign_pe(pe_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """Embed a canonical PE/COFF Authenticode PKCS#7 RSA-2048 WIN_CERTIFICATE + build UEFI db/dbx ESLs."""
    # Pad PE image to 8-byte alignment before computing Authenticode digest & appending WIN_CERTIFICATE
    pe = bytearray(pe_bytes)
    if len(pe) % 8 != 0:
        pe.extend(b"\x00" * (8 - (len(pe) % 8)))

    pe_digest = _compute_pe_authenticode_sha256(bytes(pe))
    x509_der, dn_seq = _build_micant_x509_cert()

    oid_signed_data  = _der_tlv(0x06, bytes([0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02]))
    oid_spc_indirect = _der_tlv(0x06, bytes([0x2B,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x01,0x04]))
    oid_spc_pe_data  = _der_tlv(0x06, bytes([0x2B,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x01,0x0F]))
    oid_sha256       = _der_tlv(0x06, bytes([0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01]))
    oid_rsa_enc      = _der_tlv(0x06, bytes([0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01]))
    der_null         = b"\x05\x00"
    sha256_alg       = _der_tlv(0x30, oid_sha256 + der_null)
    rsa_alg          = _der_tlv(0x30, oid_rsa_enc + der_null)

    spc_data         = _der_tlv(0x30, oid_spc_pe_data + _der_tlv(0x30, b""))
    msg_digest       = _der_tlv(0x30, sha256_alg + _der_tlv(0x04, pe_digest))
    spc_body         = spc_data + msg_digest
    spc_tlv          = _der_tlv(0x30, spc_body)

    # RFC 2315 / Authenticode: RSA-2048 PKCS#1 v1.5 sign SHA-256(SpcIndirectDataContent inner DER body)
    sig256 = _rsa2048_pkcs1_sign_sha256(hashlib.sha256(spc_body).digest())

    issuer_and_sn    = _der_tlv(0x30, dn_seq + _der_int(0x4D4943410131))
    signer_info      = _der_tlv(0x30, _der_int(1) + issuer_and_sn + sha256_alg + rsa_alg + _der_tlv(0x04, sig256))
    encap_ci         = _der_tlv(0x30, oid_spc_indirect + _der_tlv(0xA0, spc_tlv))
    signed_data      = _der_tlv(0x30, _der_int(1) + _der_tlv(0x31, sha256_alg) + encap_ci + _der_tlv(0xA0, x509_der) + _der_tlv(0x31, signer_info))
    pkcs7_der        = _der_tlv(0x30, oid_signed_data + _der_tlv(0xA0, signed_data))

    cert_raw_len = 8 + len(pkcs7_der)
    cert_pad = (8 - (cert_raw_len % 8)) % 8
    win_cert = struct.pack("<IHH", cert_raw_len + cert_pad, 0x0200, 0x0002) + pkcs7_der + (b"\x00" * cert_pad)

    sec_off = len(pe)
    pe.extend(win_cert)
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    opt_off = pe_off + 24
    sec_dir_off = opt_off + 112 + 4 * 8
    struct.pack_into("<II", pe, sec_dir_off, sec_off, len(win_cert))

    # Build UEFI 2.10 EFI_SIGNATURE_LIST for db (EFI_CERT_X509_GUID) & dbx (EFI_CERT_SHA256_GUID)
    owner_guid = struct.pack("<IHH8B", 0x4D494341, 0x1310, 0x4E54, 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x13,0x31)
    x509_guid  = struct.pack("<IHH8B", 0xA5C059A1, 0x94E4, 0x4AA7, 0x87,0xB5,0xAB,0x15,0x5C,0x2B,0xF0,0x72)
    sha256_guid= struct.pack("<IHH8B", 0xC1C41626, 0x504C, 0x4092, 0xAC,0xA9,0x41,0xF9,0x36,0x93,0x43,0x28)
    db_sig_sz  = 16 + len(x509_der)
    db_esl     = x509_guid + struct.pack("<III", 28 + db_sig_sz, 0, db_sig_sz) + owner_guid + x509_der
    rev_hash   = hashlib.sha256(b"MicaNT-Revoked-Test-Image-DBX-M131").digest()
    dbx_esl    = sha256_guid + struct.pack("<III", 28 + 48, 0, 48) + owner_guid + rev_hash
    return bytes(pe), db_esl, dbx_esl

# ANSI colors for status logging
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
GRAY = "\033[90m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

# Windows color support in cmd/powershell
if sys.platform == "win32":
    os.system("")

def find_compiler():
    """Locate suitable freestanding C++ compiler (prefer clang++)."""
    compiler = shutil.which("clang++")
    if compiler:
        return compiler
    compiler = shutil.which("g++")
    if compiler:
        return compiler
    return None

def run_command(cmd, desc):
    """Run compiler command and exit on error."""
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        print(f"{RED}[FAIL]{RESET} {desc}")
        if res.stderr:
            print(f"{RED}{res.stderr}{RESET}")
        sys.exit(res.returncode)

def main():
    repo_root = Path(__file__).resolve().parent.parent
    sysroot = repo_root / "build" / "sysroot"
    efi_dir = sysroot / "EFI" / "BOOT"
    system32 = sysroot / "Windows" / "System32"
    syswow64 = sysroot / "Windows" / "SysWOW64"
    drivers_dir = system32 / "drivers"
    config_dir = system32 / "config"
    etc_dir = drivers_dir / "etc"

    print(f"{CYAN}{BOLD}========================================================================{RESET}")
    print(f"{CYAN}{BOLD}             Building Authentic MicaNT Kernel Sysroot                   {RESET}")
    print(f"{CYAN}{BOLD}========================================================================{RESET}")

    cxx = find_compiler()
    if not cxx:
        print(f"{RED}[ERROR] Neither clang++ nor g++ found in PATH. Install LLVM/Clang to build the sysroot.{RESET}")
        sys.exit(1)
    print(f"{GRAY}Compiler: {cxx}{RESET}")
    print(f"{GRAY}Target Sysroot: {sysroot}{RESET}\n")

    # 1. Directory Structure
    for d in [efi_dir, system32, syswow64, drivers_dir, config_dir, etc_dir]:
        d.mkdir(parents=True, exist_ok=True)

    include_dir = str(repo_root / "include")
    tools_dir = str(repo_root / "tools")

    # 2. Build BOOTX64.EFI
    print(f"{YELLOW}[1/6] Compiling BOOTX64.EFI (Freestanding UEFI Boot Application)...{RESET}")
    efi_src = repo_root / "boot" / "bootx64.cpp"
    efi_out = efi_dir / "BOOTX64.EFI"
    cmd_efi = [
        cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
        "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
        "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
        "-Wl,--subsystem,efi_application", "-Wl,-e,EfiMain", "-nostdlib",
        str(efi_src), "-o", str(efi_out)
    ]
    run_command(cmd_efi, "BOOTX64.EFI")
    sz = efi_out.stat().st_size
    print(f"      {GREEN}BOOTX64.EFI ready: {sz:,} bytes{RESET}")

    # 3. Build ntoskrnl.exe (Milestone 74: 7 Modular Freestanding Kernel TUs compiled in parallel!)
    print(f"{YELLOW}[2/6] Compiling ntoskrnl.exe (7 Modular Freestanding Native Ring 0 Kernel TUs)...{RESET}")
    krnl_tus = [
        repo_root / "kernel" / "init" / "ntoskrnl.cpp",
        repo_root / "kernel" / "ex"   / "ex_telemetry_bm.cpp",
        repo_root / "kernel" / "ke"   / "ki_trap_irq_bm.cpp",
        repo_root / "kernel" / "ke"   / "ki_ap_syscall_bm.cpp",
        repo_root / "kernel" / "mm"   / "mm_ob_syscall_bm.cpp",
        repo_root / "kernel" / "io"   / "io_syscall_bm.cpp",
        repo_root / "kernel" / "se"   / "se_syscall_bm.cpp",
    ]
    krnl_obj_dir = repo_root / "build" / "obj" / "ntoskrnl"
    krnl_obj_dir.mkdir(parents=True, exist_ok=True)
    krnl_objs = [krnl_obj_dir / f"{tu.stem}.o" for tu in krnl_tus]

    def _compile_krnl_tu(pair):
        src_p, obj_p = pair
        cmd_tu = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics", "-fno-stack-protector",
            "-mno-red-zone", "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-c", str(src_p), "-o", str(obj_p)
        ]
        res = subprocess.run(cmd_tu, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return (src_p.name, obj_p, res.returncode, res.stderr)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(krnl_tus)) as pool:
        results = list(pool.map(_compile_krnl_tu, zip(krnl_tus, krnl_objs)))

    tu_failed = False
    for name, obj_p, rc, err in results:
        if rc != 0:
            print(f"{RED}[FAIL]{RESET} ntoskrnl TU {name}")
            if err:
                print(f"{RED}{err}{RESET}")
            tu_failed = True
        else:
            print(f"      {GRAY}Compiled TU {name:24s} -> {obj_p.name} ({obj_p.stat().st_size:,} bytes){RESET}")
    if tu_failed:
        sys.exit(1)

    krnl_out = system32 / "ntoskrnl.exe"
    cmd_krnl_link = [
        cxx, "-target", "x86_64-w64-mingw32",
        "-Wl,--subsystem,native", "-Wl,-e,KiSystemStartup", "-nostdlib",
        *[str(o) for o in krnl_objs], "-o", str(krnl_out)
    ]
    run_command(cmd_krnl_link, "ntoskrnl.exe (7-TU link)")
    sz = krnl_out.stat().st_size
    print(f"      {GREEN}ntoskrnl.exe ready: {sz:,} bytes (linked from {len(krnl_tus)} modular freestanding TUs){RESET}")

    # Milestone 131: Embed canonical PE/COFF Authenticode RSA-2048/PKCS#7 X.509 WIN_CERTIFICATE + UEFI db/dbx ESLs,
    # THEN deploy to EFI/MicaNT and sign RFC 8032 Ed25519 manifest over the Authenticode-signed ntoskrnl.exe!
    signed_krnl_bytes, sb_db_esl, sb_dbx_esl = _authenticode_sign_pe(krnl_out.read_bytes())
    krnl_out.write_bytes(signed_krnl_bytes)
    micant_efi_dir = sysroot / "EFI" / "MicaNT"
    micant_efi_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(krnl_out, micant_efi_dir / "ntoskrnl.exe")
    (micant_efi_dir / "secureboot_db.esl").write_bytes(sb_db_esl)
    (micant_efi_dir / "secureboot_dbx.esl").write_bytes(sb_dbx_esl)
    manifest_bytes = _ed25519_sign_manifest(signed_krnl_bytes)
    sig_out = micant_efi_dir / "ntoskrnl.sig"
    sig_out.write_bytes(manifest_bytes)
    (system32 / "ntoskrnl.sig").write_bytes(manifest_bytes)
    print(f"      {GREEN}ntoskrnl.exe Authenticode RSA-2048/PKCS#7-signed + RFC 8032 Ed25519-signed ({len(signed_krnl_bytes):,} B | db={len(sb_db_esl)} B | dbx={len(sb_dbx_esl)} B){RESET}")

    # 4. Build Known DLLs
    print(f"{YELLOW}[3/6] Compiling Known DLLs into System32...{RESET}")
    dll_list = [
        ("tools/dlls/ntdll.cpp", "ntdll.dll"),
        ("tools/dlls/kernel32.cpp", "kernel32.dll"),
        ("tools/dlls/kernelbase.cpp", "kernelbase.dll"),
        ("tools/dlls/gdi32.cpp", "gdi32.dll"),
        ("tools/dlls/user32.cpp", "user32.dll"),
        ("tools/dlls/advapi32.cpp", "advapi32.dll"),
        ("tools/dlls/ws2_32.cpp", "ws2_32.dll"),
        ("tools/dlls/iphlpapi.cpp", "iphlpapi.dll"),
        ("tools/dlls/winhttp.cpp", "winhttp.dll"),
        ("tools/dlls/winmm.cpp", "winmm.dll"),
        ("tools/dlls/ucrtbase.cpp", "ucrtbase.dll"),
        ("tools/dlls/msvcrt.cpp", "msvcrt.dll"),
        ("tools/dlls/vcruntime140.cpp", "vcruntime140.dll"),
        ("tools/dlls/combase.cpp", "combase.dll"),
        ("tools/dlls/ole32.cpp", "ole32.dll"),
        ("tools/dlls/shell32.cpp", "shell32.dll"),
        ("tools/dlls/comctl32.cpp", "comctl32.dll"),
        ("tools/dlls/comdlg32.cpp", "comdlg32.dll"),
        ("tools/dlls/shlwapi.cpp", "shlwapi.dll"),
        ("tools/dlls/bcrypt.cpp", "bcrypt.dll"),
        ("tools/dlls/crypt32.cpp", "crypt32.dll"),
        ("tools/dlls/wow64cpu.cpp", "wow64cpu.dll"),
        ("tools/dlls/psapi.cpp", "psapi.dll"),
        ("tools/dlls/version.cpp", "version.dll"),
        ("tools/dlls/dbghelp.cpp", "dbghelp.dll"),
        ("tools/dlls/userenv.cpp", "userenv.dll"),
        ("tools/dlls/rpcrt4.cpp", "rpcrt4.dll"),
        ("tools/dlls/wevtapi.cpp", "wevtapi.dll"),
        ("tools/dlls/oleaut32.cpp", "oleaut32.dll"),
        ("tools/dlls/secur32.cpp", "secur32.dll"),
        ("tools/dlls/netapi32.cpp", "netapi32.dll"),
        ("tools/dlls/wtsapi32.cpp", "wtsapi32.dll"),
        ("tools/dlls/setupapi.cpp", "setupapi.dll"),
        ("tools/dlls/powrprof.cpp", "powrprof.dll"),
        ("tools/dlls/dnsapi.cpp", "dnsapi.dll"),
        ("tools/dlls/wintrust.cpp", "wintrust.dll"),
        ("tools/dlls/dwmapi.cpp", "dwmapi.dll"),
        ("tools/dlls/dxgi.cpp", "dxgi.dll"),
        ("tools/dlls/d3d11.cpp", "d3d11.dll"),
        ("tools/dlls/d2d1.cpp", "d2d1.dll"),
        ("tools/dlls/dwrite.cpp", "dwrite.dll"),
        ("tools/dlls/d3d12.cpp", "d3d12.dll"),
        ("tools/dlls/ktmw32.cpp", "ktmw32.dll"),
        ("tools/dlls/ncrypt.cpp", "ncrypt.dll"),
        ("tools/dlls/shcore.cpp", "shcore.dll"),
        ("tools/dlls/uxtheme.cpp", "uxtheme.dll"),
        ("tools/dlls/cfgmgr32.cpp", "cfgmgr32.dll"),
        ("tools/dlls/hid.cpp", "hid.dll"),
        ("tools/dlls/authz.cpp", "authz.dll"),
        ("tools/dlls/pdh.cpp", "pdh.dll"),
        ("tools/dlls/wininet.cpp", "wininet.dll"),
        ("tools/dlls/avrt.cpp", "avrt.dll"),
        ("tools/dlls/imm32.cpp", "imm32.dll"),
        ("tools/dlls/msimg32.cpp", "msimg32.dll"),
        ("tools/dlls/cabinet.cpp", "cabinet.dll"),
        ("tools/dlls/mpr.cpp", "mpr.dll"),
        ("tools/dlls/xinput1_4.cpp", "xinput1_4.dll"),
        ("tools/dlls/dsound.cpp", "dsound.dll"),
        ("tools/dlls/propsys.cpp", "propsys.dll"),
        ("tools/dlls/wer.cpp", "wer.dll"),
        ("tools/dlls/cryptnet.cpp", "cryptnet.dll"),
        ("tools/dlls/oleacc.cpp", "oleacc.dll"),
        ("tools/dlls/mswsock.cpp", "mswsock.dll"),
        ("tools/dlls/dhcpcsvc.cpp", "dhcpcsvc.dll"),
        ("tools/dlls/wlanapi.cpp", "wlanapi.dll"),
        ("tools/dlls/bluetoothapis.cpp", "bluetoothapis.dll"),
        ("tools/dlls/httpapi.cpp", "httpapi.dll"),
        ("tools/dlls/urlmon.cpp", "urlmon.dll"),
        ("tools/dlls/credui.cpp", "credui.dll"),
        ("tools/dlls/winscard.cpp", "winscard.dll"),
        ("tools/dlls/rasapi32.cpp", "rasapi32.dll"),
        ("tools/dlls/normaliz.cpp", "normaliz.dll"),
        ("tools/dlls/mscms.cpp", "mscms.dll"),
        ("tools/dlls/virtdisk.cpp", "virtdisk.dll"),
        ("tools/dlls/opengl32.cpp", "opengl32.dll"),
        ("tools/dlls/d3d9.cpp", "d3d9.dll"),
        ("tools/dlls/dinput8.cpp", "dinput8.dll"),
        ("tools/dlls/imagehlp.cpp", "imagehlp.dll"),
        ("tools/dlls/mfplat.cpp", "mfplat.dll"),
        ("tools/dlls/msi.cpp", "msi.dll"),
        ("tools/dlls/tapi32.cpp", "tapi32.dll"),
        ("tools/dlls/snmpapi.cpp", "snmpapi.dll"),
        ("tools/dlls/d3dcompiler_47.cpp", "d3dcompiler_47.dll"),
        ("tools/dlls/xmllite.cpp", "xmllite.dll"),
        ("tools/dlls/fltlib.cpp", "fltlib.dll"),
        ("tools/dlls/fwpuclnt.cpp", "fwpuclnt.dll"),
        ("tools/dlls/xaudio2_9.cpp", "xaudio2_9.dll"),
        ("tools/dlls/wldap32.cpp", "wldap32.dll"),
        ("tools/dlls/odbc32.cpp", "odbc32.dll"),
        ("tools/dlls/winusb.cpp", "winusb.dll"),
        ("tools/dlls/msacm32.cpp", "msacm32.dll"),
        ("tools/dlls/glu32.cpp", "glu32.dll"),
        ("tools/dlls/d3d10.cpp", "d3d10.dll"),
        ("tools/dlls/clfsw32.cpp", "clfsw32.dll"),
        ("tools/dlls/usp10.cpp", "usp10.dll"),
        ("tools/dlls/msvfw32.cpp", "msvfw32.dll"),
        ("tools/dlls/ntdsapi.cpp", "ntdsapi.dll"),
        ("tools/dlls/lz32.cpp", "lz32.dll"),
        ("tools/dlls/rstrtmgr.cpp", "rstrtmgr.dll"),
        ("tools/dlls/slc.cpp", "slc.dll"),
        ("tools/dlls/sfc.cpp", "sfc.dll"),
        ("tools/dlls/sensapi.cpp", "sensapi.dll"),
        ("tools/dlls/esent.cpp", "esent.dll"),
        ("tools/dlls/tdh.cpp", "tdh.dll"),
        ("tools/dlls/dxva2.cpp", "dxva2.dll"),
        ("tools/dlls/windowscodecs.cpp", "windowscodecs.dll"),
        ("tools/dlls/gdiplus.cpp", "gdiplus.dll"),
        ("tools/dlls/cryptui.cpp", "cryptui.dll"),
        ("tools/dlls/t2embed.cpp", "t2embed.dll"),
        ("tools/dlls/faultrep.cpp", "faultrep.dll"),
        ("tools/dlls/oledlg.cpp", "oledlg.dll"),
        ("tools/dlls/rtutils.cpp", "rtutils.dll"),
        ("tools/dlls/mgmtapi.cpp", "mgmtapi.dll"),
        ("tools/dlls/srclient.cpp", "srclient.dll"),
        ("tools/dlls/tbs.cpp", "tbs.dll"),
        ("tools/dlls/wscapi.cpp", "wscapi.dll"),
        ("tools/dlls/davclnt.cpp", "davclnt.dll"),
        ("tools/dlls/cscapi.cpp", "cscapi.dll"),
        ("tools/dlls/newdev.cpp", "newdev.dll"),
        ("tools/dlls/loadperf.cpp", "loadperf.dll"),
        ("tools/dlls/odbccp32.cpp", "odbccp32.dll"),
        ("tools/dlls/prntvpt.cpp", "prntvpt.dll"),
        ("tools/dlls/msdmo.cpp", "msdmo.dll"),
        ("tools/dlls/ddraw.cpp", "ddraw.dll"),
        ("tools/dlls/dcomp.cpp", "dcomp.dll"),
        ("tools/dlls/dciman32.cpp", "dciman32.dll"),
        ("tools/dlls/hlink.cpp", "hlink.dll"),
        ("tools/dlls/icm32.cpp", "icm32.dll"),
        ("tools/dlls/txfw32.cpp", "txfw32.dll"),
        ("tools/dlls/gpedit.cpp", "gpedit.dll"),
        ("tools/dlls/avicap32.cpp", "avicap32.dll"),
        ("tools/dlls/shfolder.cpp", "shfolder.dll"),
        ("tools/dlls/url.cpp", "url.dll"),
        ("tools/dlls/rasdlg.cpp", "rasdlg.dll"),
        ("tools/dlls/scarddlg.cpp", "scarddlg.dll"),
        ("tools/dlls/mqrt.cpp", "mqrt.dll"),
        ("tools/dlls/qwave.cpp", "qwave.dll"),
        ("tools/dlls/ndfapi.cpp", "ndfapi.dll"),
        ("tools/dlls/aclui.cpp", "aclui.dll"),
        ("tools/dlls/activeds.cpp", "activeds.dll"),
        ("tools/dlls/clusapi.cpp", "clusapi.dll"),
        ("tools/dlls/traffic.cpp", "traffic.dll"),
        ("tools/dlls/webservices.cpp", "webservices.dll"),
        ("tools/dlls/compstui.cpp", "compstui.dll"),
        ("tools/dlls/wsock32.cpp", "wsock32.dll"),
        ("tools/dlls/mfreadwrite.cpp", "mfreadwrite.dll"),
        ("tools/dlls/wdsclientapi.cpp", "wdsclientapi.dll"),
        ("tools/dlls/evr.cpp", "evr.dll"),
        ("tools/dlls/p2p.cpp", "p2p.dll"),
        ("tools/dlls/schannel.cpp", "schannel.dll"),
        ("tools/dlls/mf.cpp", "mf.dll"),
        ("tools/dlls/ntlanman.cpp", "ntlanman.dll"),
        ("tools/dlls/sti.cpp", "sti.dll"),
        ("tools/dlls/samlib.cpp", "samlib.dll"),
        ("tools/dlls/p2pgraph.cpp", "p2pgraph.dll"),
        ("tools/dlls/mprapi.cpp", "mprapi.dll"),
        ("tools/dlls/dpapi.cpp", "dpapi.dll"),
        ("tools/dlls/dhcpcsvc6.cpp", "dhcpcsvc6.dll"),
        ("tools/dlls/ksuser.cpp", "ksuser.dll"),
        ("tools/dlls/dbgeng.cpp", "dbgeng.dll"),
        ("tools/dlls/avifil32.cpp", "avifil32.dll"),
        ("tools/dlls/rpcns4.cpp", "rpcns4.dll"),
        ("tools/dlls/rtm.cpp", "rtm.dll"),
        ("tools/dlls/mspatcha.cpp", "mspatcha.dll"),
        ("tools/dlls/mapi32.cpp", "mapi32.dll"),
        ("tools/dlls/xinput9_1_0.cpp", "xinput9_1_0.dll"),
        ("tools/dlls/xaudio2_8.cpp", "xaudio2_8.dll"),
        ("tools/dlls/d3dcompiler_43.cpp", "d3dcompiler_43.dll"),
        ("tools/dlls/xinput1_3.cpp", "xinput1_3.dll"),
        ("tools/dlls/sspicli.cpp", "sspicli.dll"),
        ("tools/dlls/mi.cpp", "mi.dll"),
        ("tools/dlls/uiautomationcore.cpp", "uiautomationcore.dll"),
        ("tools/dlls/dinput.cpp", "dinput.dll"),
        ("tools/dlls/quartz.cpp", "quartz.dll"),
        ("tools/dlls/d3dxof.cpp", "d3dxof.dll"),
        ("tools/dlls/cryptsp.cpp", "cryptsp.dll"),
        ("tools/dlls/d3dcompiler_46.cpp", "d3dcompiler_46.dll"),
        ("tools/dlls/xinput1_2.cpp", "xinput1_2.dll"),
        ("tools/dlls/d3dcompiler_42.cpp", "d3dcompiler_42.dll"),
        ("tools/dlls/xinput1_1.cpp", "xinput1_1.dll"),
        ("tools/dlls/sfc_os.cpp", "sfc_os.dll"),
        ("tools/dlls/mscat32.cpp", "mscat32.dll"),
        ("tools/dlls/d3dcompiler_41.cpp", "d3dcompiler_41.dll"),
        ("tools/dlls/dpnet.cpp", "dpnet.dll"),
        ("tools/dlls/ntdsbcli.cpp", "ntdsbcli.dll"),
        ("tools/dlls/wmi.cpp", "wmi.dll"),
        ("tools/dlls/d3dcompiler_40.cpp", "d3dcompiler_40.dll"),
        ("tools/dlls/dsuiext.cpp", "dsuiext.dll"),
        ("tools/dlls/riched20.cpp", "riched20.dll"),
        ("tools/dlls/odbcbcp.cpp", "odbcbcp.dll"),
        ("tools/dlls/d3dcompiler_39.cpp", "d3dcompiler_39.dll"),
        ("tools/dlls/icmp.cpp", "icmp.dll"),
        ("tools/dlls/vssapi.cpp", "vssapi.dll"),
        ("tools/dlls/iprop.cpp", "iprop.dll"),
        ("tools/dlls/d3dcompiler_38.cpp", "d3dcompiler_38.dll"),
        ("tools/dlls/d3dx9_43.cpp", "d3dx9_43.dll"),
        ("tools/dlls/pstorec.cpp", "pstorec.dll"),
        ("tools/dlls/msftedit.cpp", "msftedit.dll"),
        ("tools/dlls/d3dcompiler_37.cpp", "d3dcompiler_37.dll"),
        ("tools/dlls/d3dx9_42.cpp", "d3dx9_42.dll"),
        ("tools/dlls/computecore.cpp", "computecore.dll"),
        ("tools/dlls/computenetwork.cpp", "computenetwork.dll"),
        ("tools/dlls/d3dx9_41.cpp", "d3dx9_41.dll"),
        ("tools/dlls/computestorage.cpp", "computestorage.dll"),
        ("tools/dlls/winhvplatform.cpp", "winhvplatform.dll"),
        ("tools/dlls/webauthn.cpp", "webauthn.dll"),
        ("tools/dlls/d3dx9_40.cpp", "d3dx9_40.dll"),
        ("tools/dlls/winhvemulation.cpp", "winhvemulation.dll"),
        ("tools/dlls/msdrm.cpp", "msdrm.dll"),
        ("tools/dlls/dismapi.cpp", "dismapi.dll"),
        ("tools/dlls/d3dx9_39.cpp", "d3dx9_39.dll"),
        ("tools/dlls/wslapi.cpp", "wslapi.dll"),
        ("tools/dlls/xapofx1_5.cpp", "xapofx1_5.dll"),
        ("tools/dlls/x3daudio1_7.cpp", "x3daudio1_7.dll"),
        ("tools/dlls/d3dx9_38.cpp", "d3dx9_38.dll"),
        ("tools/dlls/mfplay.cpp", "mfplay.dll"),
        ("tools/dlls/bcryptprimitives.cpp", "bcryptprimitives.dll"),
        ("tools/dlls/xinputuap.cpp", "xinputuap.dll"),
        ("tools/dlls/d3dx11_43.cpp", "d3dx11_43.dll"),
        ("tools/dlls/directml.cpp", "directml.dll"),
        ("tools/dlls/d3dx10_43.cpp", "d3dx10_43.dll"),
        ("tools/dlls/cryptbase.cpp", "cryptbase.dll"),
    ]
    for rel_src, name in dll_list:
        src_path = repo_root / rel_src
        out_path = system32 / name
        if src_path.exists():
            cmd = [
                cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-funwind-tables", "-fno-stack-protector", "-mno-red-zone",
                "-mno-stack-arg-probe", "-shared", "-nostdlib",
                "-Wl,-e,DllMain", "-Wl,--subsystem,native", "-Wl,--dynamicbase", "-O2",
                f"-I{include_dir}", str(src_path)
            ]
            if name == "ntdll.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                cmd.append(f"-Wl,--out-implib,{ntdll_implib}")
            elif name == "kernel32.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                implib = repo_root / "build" / "libkernel32.a"
                cmd.append(f"-Wl,--out-implib,{implib}")
            elif name == "kernelbase.dll":
                kbase_def = repo_root / "tools" / "dlls" / "kernelbase.def"
                if kbase_def.exists():
                    cmd.append(str(kbase_def))
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                kbase_implib = repo_root / "build" / "libkernelbase.a"
                cmd.append(f"-Wl,--out-implib,{kbase_implib}")
            elif name == "gdi32.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                gdi_implib = repo_root / "build" / "libgdi32.a"
                cmd.append(f"-Wl,--out-implib,{gdi_implib}")
            elif name == "user32.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                gdi_implib = repo_root / "build" / "libgdi32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if gdi_implib.exists():
                    cmd.append(str(gdi_implib))
                user_implib = repo_root / "build" / "libuser32.a"
                cmd.append(f"-Wl,--out-implib,{user_implib}")
            elif name == "advapi32.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                adv_implib = repo_root / "build" / "libadvapi32.a"
                cmd.append(f"-Wl,--out-implib,{adv_implib}")
            elif name == "ws2_32.dll":
                ws2_def = repo_root / "tools" / "dlls" / "ws2_32.def"
                if ws2_def.exists():
                    cmd.append(str(ws2_def))
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                ws2_implib = repo_root / "build" / "libws2_32.a"
                cmd.append(f"-Wl,--out-implib,{ws2_implib}")
            elif name == "iphlpapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                iphlp_implib = repo_root / "build" / "libiphlpapi.a"
                cmd.append(f"-Wl,--out-implib,{iphlp_implib}")
            elif name == "winhttp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                k32_implib = repo_root / "build" / "libkernel32.a"
                ws2_implib = repo_root / "build" / "libws2_32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ws2_implib.exists():
                    cmd.append(str(ws2_implib))
                winhttp_implib = repo_root / "build" / "libwinhttp.a"
                cmd.append(f"-Wl,--out-implib,{winhttp_implib}")
            elif name == "winmm.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                winmm_implib = repo_root / "build" / "libwinmm.a"
                cmd.append(f"-Wl,--out-implib,{winmm_implib}")
            elif name == "ucrtbase.dll":
                k32_implib = repo_root / "build" / "libkernel32.a"
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                ucrt_implib = repo_root / "build" / "libucrtbase.a"
                cmd.append(f"-Wl,--out-implib,{ucrt_implib}")
            elif name == "msvcrt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ucrt_implib = repo_root / "build" / "libucrtbase.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ucrt_implib.exists():
                    cmd.append(str(ucrt_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                msvcrt_implib = repo_root / "build" / "libmsvcrt.a"
                cmd.append(f"-Wl,--out-implib,{msvcrt_implib}")
            elif name == "vcruntime140.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                vcr_implib = repo_root / "build" / "libvcruntime140.a"
                cmd.append(f"-Wl,--out-implib,{vcr_implib}")
            elif name == "combase.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                combase_implib = repo_root / "build" / "libcombase.a"
                cmd.append(f"-Wl,--out-implib,{combase_implib}")
            elif name == "ole32.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                ole32_implib = repo_root / "build" / "libole32.a"
                cmd.append(f"-Wl,--out-implib,{ole32_implib}")
            elif name == "shell32.dll":
                k32_implib = repo_root / "build" / "libkernel32.a"
                ole32_implib = repo_root / "build" / "libole32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ole32_implib.exists():
                    cmd.append(str(ole32_implib))
                shell32_implib = repo_root / "build" / "libshell32.a"
                cmd.append(f"-Wl,--out-implib,{shell32_implib}")
            elif name == "comctl32.dll":
                k32_implib = repo_root / "build" / "libkernel32.a"
                u32_implib = repo_root / "build" / "libuser32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if u32_implib.exists():
                    cmd.append(str(u32_implib))
                comctl32_implib = repo_root / "build" / "libcomctl32.a"
                cmd.append(f"-Wl,--out-implib,{comctl32_implib}")
            elif name == "bcrypt.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                bcrypt_implib = repo_root / "build" / "libbcrypt.a"
                cmd.append(f"-Wl,--out-implib,{bcrypt_implib}")
            elif name == "crypt32.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                crypt32_implib = repo_root / "build" / "libcrypt32.a"
                cmd.append(f"-Wl,--out-implib,{crypt32_implib}")
            elif name == "wow64cpu.dll":
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                cmd.append("-Wl,--image-base,0x78000000")
            elif name == "psapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                psapi_implib = repo_root / "build" / "libpsapi.a"
                cmd.append(f"-Wl,--out-implib,{psapi_implib}")
            elif name == "version.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                ver_implib = repo_root / "build" / "libversion.a"
                cmd.append(f"-Wl,--out-implib,{ver_implib}")
            elif name == "shlwapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                shlw_implib = repo_root / "build" / "libshlwapi.a"
                cmd.append(f"-Wl,--out-implib,{shlw_implib}")
            elif name == "dbghelp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dbghelp_implib = repo_root / "build" / "libdbghelp.a"
                cmd.append(f"-Wl,--out-implib,{dbghelp_implib}")
            elif name == "userenv.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                k32_implib = repo_root / "build" / "libkernel32.a"
                adv_implib = repo_root / "build" / "libadvapi32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if adv_implib.exists():
                    cmd.append(str(adv_implib))
                userenv_implib = repo_root / "build" / "libuserenv.a"
                cmd.append(f"-Wl,--out-implib,{userenv_implib}")
            elif name == "rpcrt4.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                rpcrt4_implib = repo_root / "build" / "librpcrt4.a"
                cmd.append(f"-Wl,--out-implib,{rpcrt4_implib}")
            elif name == "wevtapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wevtapi_implib = repo_root / "build" / "libwevtapi.a"
                cmd.append(f"-Wl,--out-implib,{wevtapi_implib}")
            elif name == "oleaut32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                oleaut_def = repo_root / "tools" / "dlls" / "oleaut32.def"
                if oleaut_def.exists():
                    cmd.append(str(oleaut_def))
                k32_implib = repo_root / "build" / "libkernel32.a"
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                oleaut_implib = repo_root / "build" / "liboleaut32.a"
                cmd.append(f"-Wl,--out-implib,{oleaut_implib}")
            elif name == "secur32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                adv_implib = repo_root / "build" / "libadvapi32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if adv_implib.exists():
                    cmd.append(str(adv_implib))
                secur32_implib = repo_root / "build" / "libsecur32.a"
                cmd.append(f"-Wl,--out-implib,{secur32_implib}")
            elif name == "netapi32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                netapi_implib = repo_root / "build" / "libnetapi32.a"
                cmd.append(f"-Wl,--out-implib,{netapi_implib}")
            elif name == "wtsapi32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wts_implib = repo_root / "build" / "libwtsapi32.a"
                cmd.append(f"-Wl,--out-implib,{wts_implib}")
            elif name == "setupapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                setupapi_implib = repo_root / "build" / "libsetupapi.a"
                cmd.append(f"-Wl,--out-implib,{setupapi_implib}")
            elif name == "powrprof.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                powrprof_implib = repo_root / "build" / "libpowrprof.a"
                cmd.append(f"-Wl,--out-implib,{powrprof_implib}")
            elif name == "dnsapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dnsapi_implib = repo_root / "build" / "libdnsapi.a"
                cmd.append(f"-Wl,--out-implib,{dnsapi_implib}")
            elif name == "wintrust.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wintrust_implib = repo_root / "build" / "libwintrust.a"
                cmd.append(f"-Wl,--out-implib,{wintrust_implib}")
            elif name == "dwmapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                dwmapi_implib = repo_root / "build" / "libdwmapi.a"
                cmd.append(f"-Wl,--out-implib,{dwmapi_implib}")
            elif name == "dxgi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dxgi_implib = repo_root / "build" / "libdxgi.a"
                cmd.append(f"-Wl,--out-implib,{dxgi_implib}")
            elif name == "d3d11.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                d3d11_implib = repo_root / "build" / "libd3d11.a"
                cmd.append(f"-Wl,--out-implib,{d3d11_implib}")
            elif name == "d2d1.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                d2d1_implib = repo_root / "build" / "libd2d1.a"
                cmd.append(f"-Wl,--out-implib,{d2d1_implib}")
            elif name == "dwrite.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dwrite_implib = repo_root / "build" / "libdwrite.a"
                cmd.append(f"-Wl,--out-implib,{dwrite_implib}")
            elif name == "d3d12.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                d3d12_implib = repo_root / "build" / "libd3d12.a"
                cmd.append(f"-Wl,--out-implib,{d3d12_implib}")
            elif name == "ktmw32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                ktm_implib = repo_root / "build" / "libktmw32.a"
                cmd.append(f"-Wl,--out-implib,{ktm_implib}")
            elif name == "ncrypt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                ncrypt_implib = repo_root / "build" / "libncrypt.a"
                cmd.append(f"-Wl,--out-implib,{ncrypt_implib}")
            elif name == "shcore.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                shcore_implib = repo_root / "build" / "libshcore.a"
                cmd.append(f"-Wl,--out-implib,{shcore_implib}")
            elif name == "uxtheme.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                uxtheme_implib = repo_root / "build" / "libuxtheme.a"
                cmd.append(f"-Wl,--out-implib,{uxtheme_implib}")
            elif name == "cfgmgr32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                cfgmgr32_implib = repo_root / "build" / "libcfgmgr32.a"
                cmd.append(f"-Wl,--out-implib,{cfgmgr32_implib}")
            elif name == "hid.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                hid_implib = repo_root / "build" / "libhid.a"
                cmd.append(f"-Wl,--out-implib,{hid_implib}")
            elif name == "authz.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                authz_implib = repo_root / "build" / "libauthz.a"
                cmd.append(f"-Wl,--out-implib,{authz_implib}")
            elif name == "pdh.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                pdh_implib = repo_root / "build" / "libpdh.a"
                cmd.append(f"-Wl,--out-implib,{pdh_implib}")
            elif name == "wininet.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wininet_implib = repo_root / "build" / "libwininet.a"
                cmd.append(f"-Wl,--out-implib,{wininet_implib}")
            elif name == "avrt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                avrt_implib = repo_root / "build" / "libavrt.a"
                cmd.append(f"-Wl,--out-implib,{avrt_implib}")
            elif name == "imm32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                imm32_implib = repo_root / "build" / "libimm32.a"
                cmd.append(f"-Wl,--out-implib,{imm32_implib}")
            elif name == "msimg32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                msimg32_implib = repo_root / "build" / "libmsimg32.a"
                cmd.append(f"-Wl,--out-implib,{msimg32_implib}")
            elif name == "cabinet.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                cabinet_implib = repo_root / "build" / "libcabinet.a"
                cmd.append(f"-Wl,--out-implib,{cabinet_implib}")
            elif name == "mpr.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                mpr_implib = repo_root / "build" / "libmpr.a"
                cmd.append(f"-Wl,--out-implib,{mpr_implib}")
            elif name == "xinput1_4.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                xinput1_4_implib = repo_root / "build" / "libxinput1_4.a"
                cmd.append(f"-Wl,--out-implib,{xinput1_4_implib}")
            elif name == "dsound.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dsound_implib = repo_root / "build" / "libdsound.a"
                cmd.append(f"-Wl,--out-implib,{dsound_implib}")
            elif name == "propsys.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                propsys_implib = repo_root / "build" / "libpropsys.a"
                cmd.append(f"-Wl,--out-implib,{propsys_implib}")
            elif name == "wer.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wer_implib = repo_root / "build" / "libwer.a"
                cmd.append(f"-Wl,--out-implib,{wer_implib}")
            elif name == "cryptnet.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                cryptnet_implib = repo_root / "build" / "libcryptnet.a"
                cmd.append(f"-Wl,--out-implib,{cryptnet_implib}")
            elif name == "oleacc.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                oleaut_implib = repo_root / "build" / "liboleaut32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if oleaut_implib.exists():
                    cmd.append(str(oleaut_implib))
                oleacc_implib = repo_root / "build" / "liboleacc.a"
                cmd.append(f"-Wl,--out-implib,{oleacc_implib}")
            elif name == "mswsock.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                ws2_implib = repo_root / "build" / "libws2_32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ws2_implib.exists():
                    cmd.append(str(ws2_implib))
                mswsock_implib = repo_root / "build" / "libmswsock.a"
                cmd.append(f"-Wl,--out-implib,{mswsock_implib}")
            elif name == "dhcpcsvc.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                dhcp_implib = repo_root / "build" / "libdhcpcsvc.a"
                cmd.append(f"-Wl,--out-implib,{dhcp_implib}")
            elif name == "wlanapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                wlan_implib = repo_root / "build" / "libwlanapi.a"
                cmd.append(f"-Wl,--out-implib,{wlan_implib}")
            elif name == "bluetoothapis.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                bth_implib = repo_root / "build" / "libbluetoothapis.a"
                cmd.append(f"-Wl,--out-implib,{bth_implib}")
            elif name == "httpapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                httpapi_implib = repo_root / "build" / "libhttpapi.a"
                cmd.append(f"-Wl,--out-implib,{httpapi_implib}")
            elif name == "urlmon.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                ole32_implib = repo_root / "build" / "libole32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if ole32_implib.exists():
                    cmd.append(str(ole32_implib))
                urlmon_implib = repo_root / "build" / "liburlmon.a"
                cmd.append(f"-Wl,--out-implib,{urlmon_implib}")
            elif name == "credui.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                credui_implib = repo_root / "build" / "libcredui.a"
                cmd.append(f"-Wl,--out-implib,{credui_implib}")
            elif name == "winscard.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                winscard_implib = repo_root / "build" / "libwinscard.a"
                cmd.append(f"-Wl,--out-implib,{winscard_implib}")
            elif name == "rasapi32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                rasapi_implib = repo_root / "build" / "librasapi32.a"
                cmd.append(f"-Wl,--out-implib,{rasapi_implib}")
            elif name == "normaliz.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                norm_implib = repo_root / "build" / "libnormaliz.a"
                cmd.append(f"-Wl,--out-implib,{norm_implib}")
            elif name == "mscms.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                mscms_implib = repo_root / "build" / "libmscms.a"
                cmd.append(f"-Wl,--out-implib,{mscms_implib}")
            elif name == "virtdisk.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                virtdisk_implib = repo_root / "build" / "libvirtdisk.a"
                cmd.append(f"-Wl,--out-implib,{virtdisk_implib}")
            elif name == "opengl32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                opengl32_implib = repo_root / "build" / "libopengl32.a"
                cmd.append(f"-Wl,--out-implib,{opengl32_implib}")
            elif name == "d3d9.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                d3d9_implib = repo_root / "build" / "libd3d9.a"
                cmd.append(f"-Wl,--out-implib,{d3d9_implib}")
            elif name == "dinput8.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dinput8_implib = repo_root / "build" / "libdinput8.a"
                cmd.append(f"-Wl,--out-implib,{dinput8_implib}")
            elif name == "imagehlp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                imagehlp_implib = repo_root / "build" / "libimagehlp.a"
                cmd.append(f"-Wl,--out-implib,{imagehlp_implib}")
            elif name == "mfplat.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                mfplat_implib = repo_root / "build" / "libmfplat.a"
                cmd.append(f"-Wl,--out-implib,{mfplat_implib}")
            elif name == "msi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                msi_implib = repo_root / "build" / "libmsi.a"
                cmd.append(f"-Wl,--out-implib,{msi_implib}")
            elif name == "tapi32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                tapi32_implib = repo_root / "build" / "libtapi32.a"
                cmd.append(f"-Wl,--out-implib,{tapi32_implib}")
            elif name == "snmpapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                snmpapi_implib = repo_root / "build" / "libsnmpapi.a"
                cmd.append(f"-Wl,--out-implib,{snmpapi_implib}")
            elif name == "d3dcompiler_47.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                d3dcompiler_implib = repo_root / "build" / "libd3dcompiler_47.a"
                cmd.append(f"-Wl,--out-implib,{d3dcompiler_implib}")
            elif name == "xmllite.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                xmllite_implib = repo_root / "build" / "libxmllite.a"
                cmd.append(f"-Wl,--out-implib,{xmllite_implib}")
            elif name == "fltlib.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                fltlib_implib = repo_root / "build" / "libfltlib.a"
                cmd.append(f"-Wl,--out-implib,{fltlib_implib}")
            elif name == "fwpuclnt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                fwpuclnt_implib = repo_root / "build" / "libfwpuclnt.a"
                cmd.append(f"-Wl,--out-implib,{fwpuclnt_implib}")
            elif name == "xaudio2_9.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                xa2_implib = repo_root / "build" / "libxaudio2_9.a"
                cmd.append(f"-Wl,--out-implib,{xa2_implib}")
            elif name == "wldap32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wldap_implib = repo_root / "build" / "libwldap32.a"
                cmd.append(f"-Wl,--out-implib,{wldap_implib}")
            elif name == "odbc32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                odbc_implib = repo_root / "build" / "libodbc32.a"
                cmd.append(f"-Wl,--out-implib,{odbc_implib}")
            elif name == "winusb.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                winusb_implib = repo_root / "build" / "libwinusb.a"
                cmd.append(f"-Wl,--out-implib,{winusb_implib}")
            elif name == "msacm32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                msacm_implib = repo_root / "build" / "libmsacm32.a"
                cmd.append(f"-Wl,--out-implib,{msacm_implib}")
            elif name == "glu32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                glu_implib = repo_root / "build" / "libglu32.a"
                cmd.append(f"-Wl,--out-implib,{glu_implib}")
            elif name == "d3d10.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                d3d10_implib = repo_root / "build" / "libd3d10.a"
                cmd.append(f"-Wl,--out-implib,{d3d10_implib}")
            elif name == "clfsw32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                clfs_implib = repo_root / "build" / "libclfsw32.a"
                cmd.append(f"-Wl,--out-implib,{clfs_implib}")
            elif name == "usp10.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                usp10_implib = repo_root / "build" / "libusp10.a"
                cmd.append(f"-Wl,--out-implib,{usp10_implib}")
            elif name == "msvfw32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                msvfw_implib = repo_root / "build" / "libmsvfw32.a"
                cmd.append(f"-Wl,--out-implib,{msvfw_implib}")
            elif name == "ntdsapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                ntds_implib = repo_root / "build" / "libntdsapi.a"
                cmd.append(f"-Wl,--out-implib,{ntds_implib}")
            elif name == "lz32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                lz32_implib = repo_root / "build" / "liblz32.a"
                cmd.append(f"-Wl,--out-implib,{lz32_implib}")
            elif name == "rstrtmgr.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                rm_implib = repo_root / "build" / "librstrtmgr.a"
                cmd.append(f"-Wl,--out-implib,{rm_implib}")
            elif name == "slc.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                slc_implib = repo_root / "build" / "libslc.a"
                cmd.append(f"-Wl,--out-implib,{slc_implib}")
            elif name == "sfc.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                sfc_implib = repo_root / "build" / "libsfc.a"
                cmd.append(f"-Wl,--out-implib,{sfc_implib}")
            elif name == "sensapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                sens_implib = repo_root / "build" / "libsensapi.a"
                cmd.append(f"-Wl,--out-implib,{sens_implib}")
            elif name == "esent.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                ese_implib = repo_root / "build" / "libesent.a"
                cmd.append(f"-Wl,--out-implib,{ese_implib}")
            elif name == "tdh.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                tdh_implib = repo_root / "build" / "libtdh.a"
                cmd.append(f"-Wl,--out-implib,{tdh_implib}")
            elif name == "dxva2.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dxva_implib = repo_root / "build" / "libdxva2.a"
                cmd.append(f"-Wl,--out-implib,{dxva_implib}")
            elif name == "windowscodecs.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wic_implib = repo_root / "build" / "libwindowscodecs.a"
                cmd.append(f"-Wl,--out-implib,{wic_implib}")
            elif name == "gdiplus.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                gdip_implib = repo_root / "build" / "libgdiplus.a"
                cmd.append(f"-Wl,--out-implib,{gdip_implib}")
            elif name == "cryptui.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                cui_implib = repo_root / "build" / "libcryptui.a"
                cmd.append(f"-Wl,--out-implib,{cui_implib}")
            elif name == "t2embed.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                t2e_implib = repo_root / "build" / "libt2embed.a"
                cmd.append(f"-Wl,--out-implib,{t2e_implib}")
            elif name == "faultrep.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                frep_implib = repo_root / "build" / "libfaultrep.a"
                cmd.append(f"-Wl,--out-implib,{frep_implib}")
            elif name == "oledlg.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                oledlg_implib = repo_root / "build" / "liboledlg.a"
                cmd.append(f"-Wl,--out-implib,{oledlg_implib}")
            elif name == "rtutils.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                rtutils_implib = repo_root / "build" / "librtutils.a"
                cmd.append(f"-Wl,--out-implib,{rtutils_implib}")
            elif name == "mgmtapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                mgmtapi_implib = repo_root / "build" / "libmgmtapi.a"
                cmd.append(f"-Wl,--out-implib,{mgmtapi_implib}")
            elif name == "srclient.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                srclient_implib = repo_root / "build" / "libsrclient.a"
                cmd.append(f"-Wl,--out-implib,{srclient_implib}")
            elif name == "tbs.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                tbs_implib = repo_root / "build" / "libtbs.a"
                cmd.append(f"-Wl,--out-implib,{tbs_implib}")
            elif name == "wscapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                wsc_implib = repo_root / "build" / "libwscapi.a"
                cmd.append(f"-Wl,--out-implib,{wsc_implib}")
            elif name == "davclnt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                dav_implib = repo_root / "build" / "libdavclnt.a"
                cmd.append(f"-Wl,--out-implib,{dav_implib}")
            elif name == "cscapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                csc_implib = repo_root / "build" / "libcscapi.a"
                cmd.append(f"-Wl,--out-implib,{csc_implib}")
            elif name == "newdev.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                newdev_implib = repo_root / "build" / "libnewdev.a"
                cmd.append(f"-Wl,--out-implib,{newdev_implib}")
            elif name == "loadperf.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                loadperf_implib = repo_root / "build" / "libloadperf.a"
                cmd.append(f"-Wl,--out-implib,{loadperf_implib}")
            elif name == "odbccp32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                odbccp_implib = repo_root / "build" / "libodbccp32.a"
                cmd.append(f"-Wl,--out-implib,{odbccp_implib}")
            elif name == "prntvpt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                prntvpt_implib = repo_root / "build" / "libprntvpt.a"
                cmd.append(f"-Wl,--out-implib,{prntvpt_implib}")
            elif name == "msdmo.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                msdmo_implib = repo_root / "build" / "libmsdmo.a"
                cmd.append(f"-Wl,--out-implib,{msdmo_implib}")
            elif name == "ddraw.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                ddraw_implib = repo_root / "build" / "libddraw.a"
                cmd.append(f"-Wl,--out-implib,{ddraw_implib}")
            elif name == "dcomp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dcomp_implib = repo_root / "build" / "libdcomp.a"
                cmd.append(f"-Wl,--out-implib,{dcomp_implib}")
            elif name == "dciman32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                dciman_implib = repo_root / "build" / "libdciman32.a"
                cmd.append(f"-Wl,--out-implib,{dciman_implib}")
            elif name == "hlink.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                ole32_implib = repo_root / "build" / "libole32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                if ole32_implib.exists():
                    cmd.append(str(ole32_implib))
                hlink_implib = repo_root / "build" / "libhlink.a"
                cmd.append(f"-Wl,--out-implib,{hlink_implib}")
            elif name == "icm32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                icm32_implib = repo_root / "build" / "libicm32.a"
                cmd.append(f"-Wl,--out-implib,{icm32_implib}")
            elif name == "txfw32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                txfw32_implib = repo_root / "build" / "libtxfw32.a"
                cmd.append(f"-Wl,--out-implib,{txfw32_implib}")
            elif name == "gpedit.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                gpedit_implib = repo_root / "build" / "libgpedit.a"
                cmd.append(f"-Wl,--out-implib,{gpedit_implib}")
            elif name == "avicap32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                avicap_implib = repo_root / "build" / "libavicap32.a"
                cmd.append(f"-Wl,--out-implib,{avicap_implib}")
            elif name == "shfolder.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                shfolder_implib = repo_root / "build" / "libshfolder.a"
                cmd.append(f"-Wl,--out-implib,{shfolder_implib}")
            elif name == "url.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                k32_implib = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if k32_implib.exists():
                    cmd.append(str(k32_implib))
                url_implib = repo_root / "build" / "liburl.a"
                cmd.append(f"-Wl,--out-implib,{url_implib}")
            elif name == "rasdlg.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                rasdlg_implib = repo_root / "build" / "librasdlg.a"
                cmd.append(f"-Wl,--out-implib,{rasdlg_implib}")
            elif name == "scarddlg.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                scarddlg_implib = repo_root / "build" / "libscarddlg.a"
                cmd.append(f"-Wl,--out-implib,{scarddlg_implib}")
            elif name == "mqrt.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                mqrt_implib = repo_root / "build" / "libmqrt.a"
                cmd.append(f"-Wl,--out-implib,{mqrt_implib}")
            elif name == "qwave.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                qwave_implib = repo_root / "build" / "libqwave.a"
                cmd.append(f"-Wl,--out-implib,{qwave_implib}")
            elif name == "ndfapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                ndfapi_implib = repo_root / "build" / "libndfapi.a"
                cmd.append(f"-Wl,--out-implib,{ndfapi_implib}")
            elif name == "aclui.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                aclui_implib = repo_root / "build" / "libaclui.a"
                cmd.append(f"-Wl,--out-implib,{aclui_implib}")
            elif name == "activeds.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                activeds_implib = repo_root / "build" / "libactiveds.a"
                cmd.append(f"-Wl,--out-implib,{activeds_implib}")
            elif name == "clusapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                clusapi_implib = repo_root / "build" / "libclusapi.a"
                cmd.append(f"-Wl,--out-implib,{clusapi_implib}")
            elif name == "traffic.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                traffic_implib = repo_root / "build" / "libtraffic.a"
                cmd.append(f"-Wl,--out-implib,{traffic_implib}")
            elif name == "webservices.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                webservices_implib = repo_root / "build" / "libwebservices.a"
                cmd.append(f"-Wl,--out-implib,{webservices_implib}")
            elif name == "compstui.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                compstui_implib = repo_root / "build" / "libcompstui.a"
                cmd.append(f"-Wl,--out-implib,{compstui_implib}")
            elif name == "wsock32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                wsock32_implib = repo_root / "build" / "libwsock32.a"
                cmd.append(f"-Wl,--out-implib,{wsock32_implib}")
            elif name == "mfreadwrite.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mfreadwrite_implib = repo_root / "build" / "libmfreadwrite.a"
                cmd.append(f"-Wl,--out-implib,{mfreadwrite_implib}")
            elif name == "wdsclientapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                wdsclientapi_implib = repo_root / "build" / "libwdsclientapi.a"
                cmd.append(f"-Wl,--out-implib,{wdsclientapi_implib}")
            elif name == "evr.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                evr_implib = repo_root / "build" / "libevr.a"
                cmd.append(f"-Wl,--out-implib,{evr_implib}")
            elif name == "p2p.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                p2p_implib = repo_root / "build" / "libp2p.a"
                cmd.append(f"-Wl,--out-implib,{p2p_implib}")
            elif name == "schannel.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                schannel_implib = repo_root / "build" / "libschannel.a"
                cmd.append(f"-Wl,--out-implib,{schannel_implib}")
            elif name == "mf.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mf_implib = repo_root / "build" / "libmf.a"
                cmd.append(f"-Wl,--out-implib,{mf_implib}")
            elif name == "ntlanman.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                ntlanman_implib = repo_root / "build" / "libntlanman.a"
                cmd.append(f"-Wl,--out-implib,{ntlanman_implib}")
            elif name == "sti.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                sti_implib = repo_root / "build" / "libsti.a"
                cmd.append(f"-Wl,--out-implib,{sti_implib}")
            elif name == "samlib.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                samlib_implib = repo_root / "build" / "libsamlib.a"
                cmd.append(f"-Wl,--out-implib,{samlib_implib}")
            elif name == "p2pgraph.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                p2pgraph_implib = repo_root / "build" / "libp2pgraph.a"
                cmd.append(f"-Wl,--out-implib,{p2pgraph_implib}")
            elif name == "mprapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mprapi_implib = repo_root / "build" / "libmprapi.a"
                cmd.append(f"-Wl,--out-implib,{mprapi_implib}")
            elif name == "dpapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                dpapi_implib = repo_root / "build" / "libdpapi.a"
                cmd.append(f"-Wl,--out-implib,{dpapi_implib}")
            elif name == "dhcpcsvc6.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                dhcpcsvc6_implib = repo_root / "build" / "libdhcpcsvc6.a"
                cmd.append(f"-Wl,--out-implib,{dhcpcsvc6_implib}")
            elif name == "ksuser.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                ksuser_implib = repo_root / "build" / "libksuser.a"
                cmd.append(f"-Wl,--out-implib,{ksuser_implib}")
            elif name == "dbgeng.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                dbgeng_implib = repo_root / "build" / "libdbgeng.a"
                cmd.append(f"-Wl,--out-implib,{dbgeng_implib}")
            elif name == "avifil32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                avifil32_implib = repo_root / "build" / "libavifil32.a"
                cmd.append(f"-Wl,--out-implib,{avifil32_implib}")
            elif name == "rpcns4.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                rpcns4_implib = repo_root / "build" / "librpcns4.a"
                cmd.append(f"-Wl,--out-implib,{rpcns4_implib}")
            elif name == "rtm.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                rtm_implib = repo_root / "build" / "librtm.a"
                cmd.append(f"-Wl,--out-implib,{rtm_implib}")
            elif name == "mspatcha.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mspatcha_implib = repo_root / "build" / "libmspatcha.a"
                cmd.append(f"-Wl,--out-implib,{mspatcha_implib}")
            elif name == "mapi32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mapi32_implib = repo_root / "build" / "libmapi32.a"
                cmd.append(f"-Wl,--out-implib,{mapi32_implib}")
            elif name == "xinput9_1_0.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                xinput9_1_0_implib = repo_root / "build" / "libxinput9_1_0.a"
                cmd.append(f"-Wl,--out-implib,{xinput9_1_0_implib}")
            elif name == "xaudio2_8.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                xaudio2_8_implib = repo_root / "build" / "libxaudio2_8.a"
                cmd.append(f"-Wl,--out-implib,{xaudio2_8_implib}")
            elif name == "d3dcompiler_43.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dcompiler_43_implib = repo_root / "build" / "libd3dcompiler_43.a"
                cmd.append(f"-Wl,--out-implib,{d3dcompiler_43_implib}")
            elif name == "xinput1_3.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                xinput1_3_implib = repo_root / "build" / "libxinput1_3.a"
                cmd.append(f"-Wl,--out-implib,{xinput1_3_implib}")
            elif name == "sspicli.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                sspicli_implib = repo_root / "build" / "libsspicli.a"
                cmd.append(f"-Wl,--out-implib,{sspicli_implib}")
            elif name == "mi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                mi_implib = repo_root / "build" / "libmi.a"
                cmd.append(f"-Wl,--out-implib,{mi_implib}")
            elif name == "uiautomationcore.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                uia_implib = repo_root / "build" / "libuiautomationcore.a"
                cmd.append(f"-Wl,--out-implib,{uia_implib}")
            elif name == "dinput.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                dinput_implib = repo_root / "build" / "libdinput.a"
                cmd.append(f"-Wl,--out-implib,{dinput_implib}")
            elif name == "quartz.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                quartz_implib = repo_root / "build" / "libquartz.a"
                cmd.append(f"-Wl,--out-implib,{quartz_implib}")
            elif name == "d3dxof.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dxof_implib = repo_root / "build" / "libd3dxof.a"
                cmd.append(f"-Wl,--out-implib,{d3dxof_implib}")
            elif name == "cryptsp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                cryptsp_implib = repo_root / "build" / "libcryptsp.a"
                cmd.append(f"-Wl,--out-implib,{cryptsp_implib}")
            elif name == "d3dcompiler_46.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc46_implib = repo_root / "build" / "libd3dcompiler_46.a"
                cmd.append(f"-Wl,--out-implib,{d3dc46_implib}")
            elif name == "xinput1_2.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                xi2_implib = repo_root / "build" / "libxinput1_2.a"
                cmd.append(f"-Wl,--out-implib,{xi2_implib}")
            elif name == "d3dcompiler_42.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc42_implib = repo_root / "build" / "libd3dcompiler_42.a"
                cmd.append(f"-Wl,--out-implib,{d3dc42_implib}")
            elif name == "xinput1_1.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                xi1_implib = repo_root / "build" / "libxinput1_1.a"
                cmd.append(f"-Wl,--out-implib,{xi1_implib}")
            elif name == "sfc_os.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                sfcos_implib = repo_root / "build" / "libsfc_os.a"
                cmd.append(f"-Wl,--out-implib,{sfcos_implib}")
            elif name == "mscat32.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mscat32_implib = repo_root / "build" / "libmscat32.a"
                cmd.append(f"-Wl,--out-implib,{mscat32_implib}")
            elif name == "d3dcompiler_41.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc41_implib = repo_root / "build" / "libd3dcompiler_41.a"
                cmd.append(f"-Wl,--out-implib,{d3dc41_implib}")
            elif name == "dpnet.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                dpnet_implib = repo_root / "build" / "libdpnet.a"
                cmd.append(f"-Wl,--out-implib,{dpnet_implib}")
            elif name == "ntdsbcli.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                ntdsbcli_implib = repo_root / "build" / "libntdsbcli.a"
                cmd.append(f"-Wl,--out-implib,{ntdsbcli_implib}")
            elif name == "wmi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                wmi_implib = repo_root / "build" / "libwmi.a"
                cmd.append(f"-Wl,--out-implib,{wmi_implib}")
            elif name == "d3dcompiler_40.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc40_implib = repo_root / "build" / "libd3dcompiler_40.a"
                cmd.append(f"-Wl,--out-implib,{d3dc40_implib}")
            elif name == "dsuiext.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                dsuiext_implib = repo_root / "build" / "libdsuiext.a"
                cmd.append(f"-Wl,--out-implib,{dsuiext_implib}")
            elif name == "riched20.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                riched20_implib = repo_root / "build" / "libriched20.a"
                cmd.append(f"-Wl,--out-implib,{riched20_implib}")
            elif name == "odbcbcp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                odbcbcp_implib = repo_root / "build" / "libodbcbcp.a"
                cmd.append(f"-Wl,--out-implib,{odbcbcp_implib}")
            elif name == "d3dcompiler_39.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc39_implib = repo_root / "build" / "libd3dcompiler_39.a"
                cmd.append(f"-Wl,--out-implib,{d3dc39_implib}")
            elif name == "icmp.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                icmp_implib = repo_root / "build" / "libicmp.a"
                cmd.append(f"-Wl,--out-implib,{icmp_implib}")
            elif name == "vssapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                vssapi_implib = repo_root / "build" / "libvssapi.a"
                cmd.append(f"-Wl,--out-implib,{vssapi_implib}")
            elif name == "iprop.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                iprop_implib = repo_root / "build" / "libiprop.a"
                cmd.append(f"-Wl,--out-implib,{iprop_implib}")
            elif name == "d3dcompiler_38.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc38_implib = repo_root / "build" / "libd3dcompiler_38.a"
                cmd.append(f"-Wl,--out-implib,{d3dc38_implib}")
            elif name == "d3dx9_43.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx9_implib = repo_root / "build" / "libd3dx9_43.a"
                cmd.append(f"-Wl,--out-implib,{d3dx9_implib}")
            elif name == "pstorec.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                pstorec_implib = repo_root / "build" / "libpstorec.a"
                cmd.append(f"-Wl,--out-implib,{pstorec_implib}")
            elif name == "msftedit.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                msftedit_implib = repo_root / "build" / "libmsftedit.a"
                cmd.append(f"-Wl,--out-implib,{msftedit_implib}")
            elif name == "d3dcompiler_37.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dc37_implib = repo_root / "build" / "libd3dcompiler_37.a"
                cmd.append(f"-Wl,--out-implib,{d3dc37_implib}")
            elif name == "d3dx9_42.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx942_implib = repo_root / "build" / "libd3dx9_42.a"
                cmd.append(f"-Wl,--out-implib,{d3dx942_implib}")
            elif name == "computecore.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                computecore_implib = repo_root / "build" / "libcomputecore.a"
                cmd.append(f"-Wl,--out-implib,{computecore_implib}")
            elif name == "computenetwork.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                computenetwork_implib = repo_root / "build" / "libcomputenetwork.a"
                cmd.append(f"-Wl,--out-implib,{computenetwork_implib}")
            elif name == "d3dx9_41.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx941_implib = repo_root / "build" / "libd3dx9_41.a"
                cmd.append(f"-Wl,--out-implib,{d3dx941_implib}")
            elif name == "computestorage.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                computestorage_implib = repo_root / "build" / "libcomputestorage.a"
                cmd.append(f"-Wl,--out-implib,{computestorage_implib}")
            elif name == "winhvplatform.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                winhvplatform_implib = repo_root / "build" / "libwinhvplatform.a"
                cmd.append(f"-Wl,--out-implib,{winhvplatform_implib}")
            elif name == "webauthn.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                webauthn_implib = repo_root / "build" / "libwebauthn.a"
                cmd.append(f"-Wl,--out-implib,{webauthn_implib}")
            elif name == "d3dx9_40.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx940_implib = repo_root / "build" / "libd3dx9_40.a"
                cmd.append(f"-Wl,--out-implib,{d3dx940_implib}")
            elif name == "winhvemulation.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                winhvemulation_implib = repo_root / "build" / "libwinhvemulation.a"
                cmd.append(f"-Wl,--out-implib,{winhvemulation_implib}")
            elif name == "msdrm.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                msdrm_implib = repo_root / "build" / "libmsdrm.a"
                cmd.append(f"-Wl,--out-implib,{msdrm_implib}")
            elif name == "dismapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                dismapi_implib = repo_root / "build" / "libdismapi.a"
                cmd.append(f"-Wl,--out-implib,{dismapi_implib}")
            elif name == "d3dx9_39.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx939_implib = repo_root / "build" / "libd3dx9_39.a"
                cmd.append(f"-Wl,--out-implib,{d3dx939_implib}")
            elif name == "wslapi.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                wslapi_implib = repo_root / "build" / "libwslapi.a"
                cmd.append(f"-Wl,--out-implib,{wslapi_implib}")
            elif name == "xapofx1_5.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                xapofx15_implib = repo_root / "build" / "libxapofx1_5.a"
                cmd.append(f"-Wl,--out-implib,{xapofx15_implib}")
            elif name == "x3daudio1_7.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                x3daudio17_implib = repo_root / "build" / "libx3daudio1_7.a"
                cmd.append(f"-Wl,--out-implib,{x3daudio17_implib}")
            elif name == "d3dx9_38.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx938_implib = repo_root / "build" / "libd3dx9_38.a"
                cmd.append(f"-Wl,--out-implib,{d3dx938_implib}")
            elif name == "mfplay.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                mfplay_implib = repo_root / "build" / "libmfplay.a"
                cmd.append(f"-Wl,--out-implib,{mfplay_implib}")
            elif name == "bcryptprimitives.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                bcprim_implib = repo_root / "build" / "libbcryptprimitives.a"
                cmd.append(f"-Wl,--out-implib,{bcprim_implib}")
            elif name == "xinputuap.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                xinputuap_implib = repo_root / "build" / "libxinputuap.a"
                cmd.append(f"-Wl,--out-implib,{xinputuap_implib}")
            elif name == "d3dx11_43.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx1143_implib = repo_root / "build" / "libd3dx11_43.a"
                cmd.append(f"-Wl,--out-implib,{d3dx1143_implib}")
            elif name == "directml.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                directml_implib = repo_root / "build" / "libdirectml.a"
                cmd.append(f"-Wl,--out-implib,{directml_implib}")
            elif name == "d3dx10_43.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                kernel32_implib_d = repo_root / "build" / "libkernel32.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                if kernel32_implib_d.exists():
                    cmd.append(str(kernel32_implib_d))
                d3dx1043_implib = repo_root / "build" / "libd3dx10_43.a"
                cmd.append(f"-Wl,--out-implib,{d3dx1043_implib}")
            elif name == "cryptbase.dll":
                cmd.extend(["-Wall", "-Wextra", "-Werror"])
                ntdll_implib = repo_root / "build" / "libntdll.a"
                if ntdll_implib.exists():
                    cmd.append(str(ntdll_implib))
                cryptbase_implib = repo_root / "build" / "libcryptbase.a"
                cmd.append(f"-Wl,--out-implib,{cryptbase_implib}")
            cmd.extend(["-o", str(out_path)])
            run_command(cmd, name)
            print(f"      {GRAY}Compiled {name} ({out_path.stat().st_size:,} bytes){RESET}")

    # 5. Build Kernel Drivers (.sys) with real ntoskrnl.exe PE32+ Import Library (libntoskrnl.a)
    print(f"{YELLOW}[4/6] Compiling Kernel Drivers (.sys) into System32\\drivers...{RESET}")
    ntos_def = repo_root / "tools" / "drivers" / "ntoskrnl.def"
    ntos_implib = repo_root / "build" / "libntoskrnl.a"
    dlltool = Path(cxx).parent / ("llvm-dlltool.exe" if sys.platform == "win32" else "llvm-dlltool")
    if ntos_def.exists() and dlltool.exists():
        run_command([str(dlltool), "-m", "i386:x86-64", "-d", str(ntos_def), "-l", str(ntos_implib)], "libntoskrnl.a")
        print(f"      {GREEN}Generated libntoskrnl.a import library for native .sys drivers{RESET}")

    driver_list = [
        ("tools/drivers/driver_template.cpp", "ahci.sys",     False),
        ("tools/drivers/driver_template.cpp", "i210.sys",     False),
        ("tools/drivers/tcpip_driver.cpp",    "tcpip.sys",      True),
        ("tools/drivers/win32k_driver.cpp",   "win32k.sys",     True),
        ("tools/drivers/fltmgr_driver.cpp",   "fltmgr.sys",     True),
        ("tools/drivers/hdaudio_driver.cpp",  "hdaudio.sys",    True),
        ("tools/drivers/xhci_driver.cpp",     "xhci.sys",       True),
        ("tools/drivers/usbhub_driver.cpp",   "usbhub.sys",     True),
        ("tools/drivers/etwdrv_driver.cpp",   "etwdrv.sys",     True),
        ("tools/drivers/ksecdd_driver.cpp",   "ksecdd.sys",     True),
        ("tools/drivers/ci_driver.cpp",       "ci.sys",         True),
        ("tools/drivers/driver_template.cpp", "extfs.sys",    False),
        ("tools/drivers/null_driver.cpp",     "null.sys",       True),
        ("tools/drivers/beep_driver.cpp",     "beep.sys",       True),
        ("tools/drivers/micadiag_driver.cpp", "micadiag.sys",   True),
        ("tools/drivers/crypto_driver.cpp",   "micacrypto.sys", True),
        ("tools/drivers/prismx_driver.cpp",   "prismx.sys",     True),
        ("tools/drivers/ext4fs_driver.cpp",   "ext4fs.sys",     True),
        ("tools/drivers/storport_driver.cpp", "storport.sys",   True),
        ("tools/drivers/partmgr_driver.cpp",  "partmgr.sys",    True),
        ("tools/drivers/mountmgr_driver.cpp", "mountmgr.sys",   True),
        ("tools/drivers/ntfs_driver.cpp",     "ntfs.sys",       True),
        ("tools/drivers/exfat_driver.cpp",    "exfat.sys",    False),
        ("tools/drivers/cdfs_driver.cpp",     "cdfs.sys",     False),
        ("tools/drivers/udfs_driver.cpp",     "udfs.sys",     False),
        ("tools/drivers/refs_driver.cpp",     "refs.sys",     False),
        ("tools/drivers/zfs_driver.cpp",      "zfs.sys",      False),
    ]
    for rel_src, name, link_ntos in driver_list:
        src_path = repo_root / rel_src
        out_path = drivers_dir / name
        if src_path.exists():
            cmd = [
                cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
                "-mno-stack-arg-probe", "-nostdlib",
                "-Wl,-e,DriverEntry", "-Wl,--subsystem,native", "-Wl,--dynamicbase", "-O2",
                f"-I{include_dir}", str(src_path),
            ]
            if link_ntos and ntos_implib.exists():
                cmd.append(str(ntos_implib))
            cmd.extend(["-o", str(out_path)])
            run_command(cmd, name)
            tag = " (dynamic ntoskrnl.exe IAT)" if (link_ntos and ntos_implib.exists()) else ""
            print(f"      {GREEN if tag else GRAY}Compiled {name} ({out_path.stat().st_size:,} bytes{tag}){RESET}")

    # 6. Build Core System Services & Shell Tools
    print(f"{YELLOW}[5/6] Compiling System Services and Shell Tools...{RESET}")
    svc_list = [
        ("tools/svchost_app.cpp", "svchost.exe"),
        ("tools/conhost_app.cpp", "conhost.exe"),
        ("tools/whoami_app.cpp", "whoami.exe"),
        ("tools/systeminfo_app.cpp", "systeminfo.exe"),
        ("tools/netstat_app.cpp", "netstat.exe"),
        ("tools/chkdsk_app.cpp", "chkdsk.exe"),
        ("tools/shutdown_app.cpp", "shutdown.exe"),
    ]
    for rel_src, name in svc_list:
        src_path = repo_root / rel_src
        out_path = system32 / name
        if src_path.exists():
            cmd = [
                cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
                "-mno-stack-arg-probe", "-O2", f"-I{include_dir}", f"-I{tools_dir}",
                "-Wl,--subsystem,console", "-Wl,-e,_start", "-nostdlib",
                str(src_path), "-o", str(out_path)
            ]
            run_command(cmd, name)
            print(f"      {GRAY}Compiled {name} ({out_path.stat().st_size:,} bytes){RESET}")

    # Build authentic dynamically linked Win32 PE32+ executables (import KERNEL32.dll -> NTDLL.dll via real IAT)
    kernel32_implib = repo_root / "build" / "libkernel32.a"
    win32_apps = [
        ("tools/cmd_app.cpp",           "cmd.exe"),
        ("tools/tasklist_app.cpp",      "tasklist.exe"),
        ("tools/taskkill_app.cpp",      "taskkill.exe"),
        ("tools/cksum_app.cpp",         "cksum.exe"),
        ("tools/driverquery_app.cpp",   "driverquery.exe"),
        ("tools/sc_app.cpp",            "sc.exe"),
        ("tools/win32_ntfs_probe.cpp",  "win32_ntfs_probe.exe"),
        ("tools/win32_proc_a.cpp",      "win32_proc_a.exe"),
        ("tools/win32_proc_b.cpp",      "win32_proc_b.exe"),
        ("tools/win32_nt_suite.cpp",    "win32_nt_suite.exe"),
        ("tools/win32_section_test.cpp","win32_section_test.exe"),
        ("tools/win32_hal_sec_test.cpp","win32_hal_sec_test.exe"),
        ("tools/win32_mm_vmm_test.cpp", "win32_mm_vmm_test.exe"),
        ("tools/win32_ob_sync_test.cpp","win32_ob_sync_test.exe"),
        ("tools/win32_sched_irql_test.cpp","win32_sched_irql_test.exe"),
        ("tools/win32_ipc_pipe_alpc_test.cpp","win32_ipc_pipe_alpc_test.exe"),
        ("tools/win32_iocp_io_test.cpp",      "win32_iocp_io_test.exe"),
        ("tools/win32_job_apc_test.cpp",      "win32_job_apc_test.exe"),
        ("tools/win32_smp_kprcb_test.cpp",    "win32_smp_kprcb_test.exe"),
        ("tools/win32_boot_hal_sec_test.cpp", "win32_boot_hal_sec_test.exe"),
        ("tools/win32_hal_full_test.cpp",     "win32_hal_full_test.exe"),
        ("tools/win32_cpu_sec_full_test.cpp", "win32_cpu_sec_full_test.exe"),
        ("tools/win32_sched_smp_full_test.cpp","win32_sched_smp_full_test.exe"),
        ("tools/win32_mm_hmb_full_test.cpp",  "win32_mm_hmb_full_test.exe"),
        ("tools/win32_ob_sync_full_test.cpp", "win32_ob_sync_full_test.exe"),
        ("tools/win32_mm_sched_scale_test.cpp","win32_mm_sched_scale_test.exe"),
        ("tools/win32_boot_hal_sec_scale_test.cpp","win32_boot_hal_sec_scale_test.exe"),
        ("tools/win32_io_pnp_po_test.cpp",    "win32_io_pnp_po_test.exe"),
        ("tools/win32_cc_mm_test.cpp",        "win32_cc_mm_test.exe"),
        ("tools/win32_storage_stack_test.cpp","win32_storage_stack_test.exe"),
        ("tools/diskpart_app.cpp",            "diskpart.exe"),
        ("tools/csrss_app.cpp",               "csrss.exe"),
        ("tools/win32_smp_threads.cpp", "win32_smp_threads.exe"),
    ]
    if kernel32_implib.exists():
        for rel_src, exe_name in win32_apps:
            app_src = repo_root / rel_src
            if app_src.exists():
                app_out = system32 / exe_name
                cmd_app = [
                    cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                    "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
                    "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
                    "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
                    "-nostdlib", str(app_src), str(kernel32_implib),
                    "-o", str(app_out)
                ]
                run_command(cmd_app, exe_name)
                print(f"      {GREEN}Compiled {exe_name} ({app_out.stat().st_size:,} bytes, dynamic KERNEL32.dll IAT){RESET}")

    # Build authentic dynamic Win32 GUI PE32+ executables (import KERNEL32.dll + USER32.dll + GDI32.dll [+ WS2_32.dll] -> NTDLL.dll)
    user32_implib = repo_root / "build" / "libuser32.a"
    gdi32_implib = repo_root / "build" / "libgdi32.a"
    ws2_implib_gui = repo_root / "build" / "libws2_32.a"
    if kernel32_implib.exists() and user32_implib.exists() and gdi32_implib.exists():
        for rel_src, exe_name, extra_ws2 in [
            ("tools/win32_gui_app.cpp", "win32_gui_app.exe", False),
            ("tools/explorer_app.cpp",  "explorer.exe",      False),
            ("tools/notepad_app.cpp",   "notepad.exe",       False),
            ("tools/taskmgr_app.cpp",   "taskmgr.exe",       True),
        ]:
            gui_src = repo_root / rel_src
            if gui_src.exists():
                gui_out = system32 / exe_name
                cmd_gui = [
                    cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                    "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
                    "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
                    "-Wl,--subsystem,windows", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
                    "-nostdlib", str(gui_src), str(kernel32_implib), str(user32_implib), str(gdi32_implib),
                ]
                if extra_ws2 and ws2_implib_gui.exists():
                    cmd_gui.append(str(ws2_implib_gui))
                cmd_gui.extend(["-o", str(gui_out)])
                run_command(cmd_gui, exe_name)
                iat_tag = "KERNEL32+USER32+GDI32+WS2_32" if extra_ws2 else "KERNEL32+USER32+GDI32"
                print(f"      {GREEN}Compiled {exe_name} ({gui_out.stat().st_size:,} bytes, dynamic {iat_tag} IAT){RESET}")

    # Build authentic dynamic Ring-3 PrismX 3D + Mica Showcase & M58 Win32k/DWM Suite (KERNEL32+USER32+GDI32 IAT)
    for rel_src, exe_name in [
        ("tools/prism3d_app.cpp",          "prism3d.exe"),
        ("tools/win32_win32k_dwm_test.cpp","win32_win32k_dwm_test.exe"),
    ]:
        p3d_src = repo_root / rel_src
        if kernel32_implib.exists() and user32_implib.exists() and gdi32_implib.exists() and p3d_src.exists():
            p3d_out = system32 / exe_name
            cmd_p3d = [
                cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
                "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
                "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
                "-nostdlib", str(p3d_src), str(kernel32_implib), str(user32_implib), str(gdi32_implib),
                "-o", str(p3d_out)
            ]
            run_command(cmd_p3d, exe_name)
            print(f"      {GREEN}Compiled {exe_name} ({p3d_out.stat().st_size:,} bytes, dynamic KERNEL32+USER32+GDI32 IAT){RESET}")

    # Build authentic dynamic Ring-3 reg.exe (imports KERNEL32.dll + ADVAPI32.dll -> NTDLL.dll)
    advapi32_implib = repo_root / "build" / "libadvapi32.a"
    reg_src = repo_root / "tools" / "reg_app.cpp"
    if kernel32_implib.exists() and advapi32_implib.exists() and reg_src.exists():
        reg_out = system32 / "reg.exe"
        cmd_reg = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(reg_src), str(kernel32_implib), str(advapi32_implib),
            "-o", str(reg_out)
        ]
        run_command(cmd_reg, "reg.exe")
        print(f"      {GREEN}Compiled reg.exe ({reg_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32 IAT){RESET}")

    # Build authentic dynamic Ring-3 Milestone 38 SRM Security Test & Milestone 40 NT Session/SEH Binaries
    # (import KERNEL32.dll + ADVAPI32.dll -> NTDLL.dll; 0 direct syscalls!)
    if kernel32_implib.exists() and advapi32_implib.exists():
        for rel_src, exe_name, use_seh in [
            ("tools/win32_srm_security_test.cpp", "win32_srm_security_test.exe", False),
            ("tools/win32_ob_scale_test.cpp",     "win32_ob_scale_test.exe",     False),
            ("tools/smss_app.cpp",                "smss.exe",                    False),
            ("tools/lsass_app.cpp",               "lsass.exe",                   False),
            ("tools/services_app.cpp",            "services.exe",                False),
            ("tools/winlogon_app.cpp",            "winlogon.exe",                False),
            ("tools/win32_seh_session_test.cpp",  "win32_seh_session_test.exe",  True),
            ("tools/win32_srm_lsa_test.cpp",      "win32_srm_lsa_test.exe",      False),
            ("tools/xperf_app.cpp",               "xperf.exe",                   False),
            ("tools/win32_dbg_etw_test.cpp",      "win32_dbg_etw_test.exe",      False),
        ]:
            src_f = repo_root / rel_src
            if src_f.exists():
                out_f = system32 / exe_name
                cmd_adv = [
                    cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                    "-fno-exceptions", "-fno-rtti", "-funwind-tables", "-fno-stack-protector", "-mno-red-zone",
                    "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
                ]
                if use_seh:
                    cmd_adv.append("-fms-extensions")
                cmd_adv.extend([
                    "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
                    "-nostdlib", str(src_f), str(kernel32_implib), str(advapi32_implib),
                    "-o", str(out_f)
                ])
                run_command(cmd_adv, exe_name)
                seh_tag = " + PE32+ .pdata SEH" if use_seh else ""
                print(f"      {GREEN}Compiled {exe_name} ({out_f.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32 IAT{seh_tag}){RESET}")

    # Build authentic Milestone 54 Cm + PE32+ Ldr Suite (KERNEL32 + ADVAPI32 + KERNELBASE ordinal/forwarder + .tls!)
    kernelbase_implib = repo_root / "build" / "libkernelbase.a"
    cm_ldr_src = repo_root / "tools" / "win32_cm_ldr_test.cpp"
    if kernel32_implib.exists() and advapi32_implib.exists() and kernelbase_implib.exists() and cm_ldr_src.exists():
        cm_ldr_out = system32 / "win32_cm_ldr_test.exe"
        cmd_cm = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-funwind-tables", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-Wl,-u,_tls_used",
            "-nostdlib", str(cm_ldr_src),
            str(kernel32_implib), str(advapi32_implib), str(kernelbase_implib),
            "-o", str(cm_ldr_out)
        ]
        run_command(cmd_cm, "win32_cm_ldr_test.exe")
        print(f"      {GREEN}Compiled win32_cm_ldr_test.exe ({cm_ldr_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+KERNELBASE IAT + PE32+ .tls){RESET}")

    # Build authentic dynamic Ring-3 Network Utilities (import KERNEL32.dll + WS2_32.dll -> NTDLL.dll)
    ws2_implib = repo_root / "build" / "libws2_32.a"
    if kernel32_implib.exists() and ws2_implib.exists():
        for rel_src, exe_name in [
            ("tools/ipconfig_app.cpp", "ipconfig.exe"),
            ("tools/ping_app.cpp",     "ping.exe"),
            ("tools/curl_app.cpp",     "curl.exe"),
            ("tools/nslookup_app.cpp", "nslookup.exe"),
            ("tools/httpd_app.cpp",    "httpd.exe"),
            ("tools/win32_net_stack_test.cpp", "win32_net_stack_test.exe"),
        ]:
            nsrc = repo_root / rel_src
            if nsrc.exists():
                nout = system32 / exe_name
                cmd_net = [
                    cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
                    "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
                    "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
                    "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
                    "-nostdlib", str(nsrc), str(kernel32_implib), str(ws2_implib),
                    "-o", str(nout)
                ]
                run_command(cmd_net, exe_name)
                print(f"      {GREEN}Compiled {exe_name} ({nout.stat().st_size:,} bytes, dynamic KERNEL32+WS2_32 IAT){RESET}")

    # Build authentic dynamic Ring-3 Multimedia Audio App & Milestone 61 Audio/USB Suite
    winmm_implib = repo_root / "build" / "libwinmm.a"
    snd_src = repo_root / "tools" / "sndrec_app.cpp"
    if kernel32_implib.exists() and winmm_implib.exists() and snd_src.exists():
        snd_out = system32 / "sndrec.exe"
        cmd_snd = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(snd_src), str(kernel32_implib), str(winmm_implib),
            "-o", str(snd_out)
        ]
        run_command(cmd_snd, "sndrec.exe")
        print(f"      {GREEN}Compiled sndrec.exe ({snd_out.stat().st_size:,} bytes, dynamic KERNEL32+WINMM IAT){RESET}")

    m61_src = repo_root / "tools" / "win32_audio_usb_test.cpp"
    if kernel32_implib.exists() and winmm_implib.exists() and user32_implib.exists() and m61_src.exists():
        m61_out = system32 / "win32_audio_usb_test.exe"
        cmd_m61 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m61_src), str(kernel32_implib), str(winmm_implib), str(user32_implib),
            "-o", str(m61_out)
        ]
        run_command(cmd_m61, "win32_audio_usb_test.exe")
        print(f"      {GREEN}Compiled win32_audio_usb_test.exe ({m61_out.stat().st_size:,} bytes, dynamic KERNEL32+WINMM+USER32 IAT){RESET}")

    # Build authentic Milestone 60 User-Mode Runtime & Win32 Subsystem Parity Suite
    # (imports KERNEL32 + USER32 + UCRTBASE + OLE32 + SHELL32 + COMCTL32 -> 0 direct syscalls!)
    ucrt_implib     = repo_root / "build" / "libucrtbase.a"
    ole32_implib    = repo_root / "build" / "libole32.a"
    shell32_implib  = repo_root / "build" / "libshell32.a"
    comctl32_implib = repo_root / "build" / "libcomctl32.a"
    m60_src = repo_root / "tools" / "win32_um_runtime_test.cpp"
    if (kernel32_implib.exists() and user32_implib.exists() and ucrt_implib.exists()
            and ole32_implib.exists() and shell32_implib.exists() and comctl32_implib.exists()
            and m60_src.exists()):
        m60_out = system32 / "win32_um_runtime_test.exe"
        cmd_m60 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-funwind-tables", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m60_src),
            str(kernel32_implib), str(user32_implib), str(ucrt_implib),
            str(ole32_implib), str(shell32_implib), str(comctl32_implib),
            "-o", str(m60_out)
        ]
        run_command(cmd_m60, "win32_um_runtime_test.exe")
        print(f"      {GREEN}Compiled win32_um_runtime_test.exe ({m60_out.stat().st_size:,} bytes, dynamic 6-DLL Win32+UCRT+COM+Shell+ComCtl IAT){RESET}")

    # Build Milestone 63 0-syscall certutil.exe & CNG/DPAPI/CertStore/CodeIntegrity Suite
    bcrypt_implib  = repo_root / "build" / "libbcrypt.a"
    crypt32_implib = repo_root / "build" / "libcrypt32.a"
    certutil_src   = repo_root / "tools" / "certutil_app.cpp"
    if kernel32_implib.exists() and bcrypt_implib.exists() and crypt32_implib.exists() and certutil_src.exists():
        certutil_out = system32 / "certutil.exe"
        cmd_cu = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(certutil_src),
            str(kernel32_implib), str(bcrypt_implib), str(crypt32_implib),
            "-o", str(certutil_out)
        ]
        run_command(cmd_cu, "certutil.exe")
        print(f"      {GREEN}Compiled certutil.exe ({certutil_out.stat().st_size:,} bytes, dynamic KERNEL32+BCRYPT+CRYPT32 IAT){RESET}")

    m63_src = repo_root / "tools" / "win32_cng_ci_test.cpp"
    if (kernel32_implib.exists() and advapi32_implib.exists() and bcrypt_implib.exists()
            and crypt32_implib.exists() and m63_src.exists()):
        m63_out = system32 / "win32_cng_ci_test.exe"
        cmd_m63 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-funwind-tables", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m63_src),
            str(kernel32_implib), str(advapi32_implib), str(bcrypt_implib), str(crypt32_implib),
            "-o", str(m63_out)
        ]
        run_command(cmd_m63, "win32_cng_ci_test.exe")
        print(f"      {GREEN}Compiled win32_cng_ci_test.exe ({m63_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+BCRYPT+CRYPT32 IAT){RESET}")

    # Build Milestone 64 Unmodified Retail Standard-Toolchain Windows PE32+ Binaries
    # (NO -ffreestanding, NO -nostdlib, NO MicaNT headers — 100% genuine retail Win64 UCRT/C++23!)
    unmod_cxx_src = repo_root / "tools" / "unmod_cxx23_app.cpp"
    if unmod_cxx_src.exists():
        unmod_cxx_out = system32 / "unmod_cxx23_app.exe"
        cmd_ucxx = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc",
            str(unmod_cxx_src), "-o", str(unmod_cxx_out)
        ]
        run_command(cmd_ucxx, "unmod_cxx23_app.exe (Unmodified Retail C++23)")
        print(f"      {GREEN}Compiled unmod_cxx23_app.exe ({unmod_cxx_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 STL+EH, UCRT API-Set v6){RESET}")

    unmod_c_src = repo_root / "tools" / "unmod_c_app.cpp"
    if unmod_c_src.exists():
        unmod_c_out = system32 / "unmod_c_app.exe"
        cmd_uc = [
            cxx, "-x", "c", "-O2", "-Wl,-s",
            str(unmod_c_src), "-o", str(unmod_c_out)
        ]
        run_command(cmd_uc, "unmod_c_app.exe (Unmodified Retail UCRT C)")
        print(f"      {GREEN}Compiled unmod_c_app.exe ({unmod_c_out.stat().st_size:,} bytes, UNMODIFIED RETAIL UCRT C, API-Set v6){RESET}")

    m64_src = repo_root / "tools" / "win32_unmod_scale_test.cpp"
    if kernel32_implib.exists() and m64_src.exists():
        m64_out = system32 / "win32_unmod_scale_test.exe"
        cmd_m64 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-ffreestanding",
            "-fno-exceptions", "-fno-rtti", "-funwind-tables", "-fno-stack-protector", "-mno-red-zone",
            "-mno-stack-arg-probe", "-O2", f"-I{include_dir}",
            "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m64_src),
            str(kernel32_implib),
            "-o", str(m64_out)
        ]
        run_command(cmd_m64, "win32_unmod_scale_test.exe")
        print(f"      {GREEN}Compiled win32_unmod_scale_test.exe ({m64_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT){RESET}")

    # Build Milestone 65 32-Bit x86 Hardware WoW64 SysWOW64 DLL Suite & 32-Bit PE32 Binaries
    cxx_dir = Path(cxx).resolve().parent
    i686_cxx = None
    for cand in [
        cxx_dir / ("i686-w64-mingw32-clang++.exe" if sys.platform == "win32" else "i686-w64-mingw32-clang++"),
        shutil.which("i686-w64-mingw32-clang++"),
    ]:
        if cand and Path(cand).exists():
            i686_cxx = str(cand)
            break
    i686_cc = None
    for cand in [
        cxx_dir / ("i686-w64-mingw32-clang.exe" if sys.platform == "win32" else "i686-w64-mingw32-clang"),
        shutil.which("i686-w64-mingw32-clang"),
    ]:
        if cand and Path(cand).exists():
            i686_cc = str(cand)
            break

    if i686_cxx:
        print(f"{YELLOW}[5b/6] Compiling C:\\Windows\\SysWOW64 32-Bit PE32 DLLs & Unmodified 32-Bit Apps (Milestone 65)...{RESET}")
        ntdll32_implib = repo_root / "build" / "libntdll32.a"
        k32_32_implib  = repo_root / "build" / "libkernel32_32.a"

        ntdll32_src = repo_root / "tools" / "dlls" / "wow64" / "ntdll32.cpp"
        ntdll32_out = syswow64 / "ntdll.dll"
        if ntdll32_src.exists():
            run_command([
                i686_cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-stack-arg-probe",
                "-O2", "-shared", "-nostdlib", f"-I{include_dir}",
                "-Wl,-e,_DllMain@12", "-Wl,--subsystem,native", "-Wl,--image-base,0x70000000",
                "-Wl,--dynamicbase", f"-Wl,--out-implib,{ntdll32_implib}",
                str(ntdll32_src), "-o", str(ntdll32_out)
            ], "SysWOW64/ntdll.dll (32-bit PE32)")
            print(f"      {GREEN}Compiled SysWOW64/ntdll.dll ({ntdll32_out.stat().st_size:,} bytes, 32-bit PE32 Heaven's Gate){RESET}")

        k32_32_src = repo_root / "tools" / "dlls" / "wow64" / "kernel32_32.cpp"
        k32_32_out = syswow64 / "kernel32.dll"
        if k32_32_src.exists() and ntdll32_implib.exists():
            run_command([
                i686_cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-stack-arg-probe",
                "-O2", "-shared", "-nostdlib", f"-I{include_dir}",
                "-Wl,-e,_DllMain@12", "-Wl,--subsystem,native", "-Wl,--image-base,0x70100000",
                "-Wl,--dynamicbase", "-Wl,--kill-at", f"-Wl,--out-implib,{k32_32_implib}",
                str(k32_32_src), str(ntdll32_implib), "-o", str(k32_32_out)
            ], "SysWOW64/kernel32.dll (32-bit PE32)")
            print(f"      {GREEN}Compiled SysWOW64/kernel32.dll ({k32_32_out.stat().st_size:,} bytes, 32-bit PE32 undecorated stdcall){RESET}")

        ucrt32_src = repo_root / "tools" / "dlls" / "wow64" / "ucrtbase32.cpp"
        ucrt32_out = syswow64 / "ucrtbase.dll"
        if ucrt32_src.exists() and k32_32_implib.exists():
            run_command([
                i686_cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-stack-arg-probe",
                "-O2", "-shared", "-nostdlib", f"-I{include_dir}",
                "-Wl,-e,_DllMain@12", "-Wl,--subsystem,native", "-Wl,--image-base,0x70200000",
                "-Wl,--dynamicbase", "-Wl,--enable-stdcall-fixup",
                str(ucrt32_src), str(k32_32_implib), "-o", str(ucrt32_out)
            ], "SysWOW64/ucrtbase.dll (32-bit PE32)")
            print(f"      {GREEN}Compiled SysWOW64/ucrtbase.dll ({ucrt32_out.stat().st_size:,} bytes, 32-bit PE32 UCRT){RESET}")

        probe32_src = repo_root / "tools" / "wow64" / "wow32_probe.cpp"
        probe32_out = syswow64 / "wow32_probe.exe"
        if probe32_src.exists() and k32_32_implib.exists():
            run_command([
                i686_cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-mno-stack-arg-probe",
                "-O2", "-nostdlib", f"-I{include_dir}",
                "-Wl,--subsystem,console", "-Wl,-e,__start", "-Wl,--image-base,0x00400000",
                "-Wl,--dynamicbase", "-Wl,--enable-stdcall-fixup",
                str(probe32_src), str(k32_32_implib), "-o", str(probe32_out)
            ], "SysWOW64/wow32_probe.exe (32-bit PE32)")
            print(f"      {GREEN}Compiled SysWOW64/wow32_probe.exe ({probe32_out.stat().st_size:,} bytes, 32-bit PE32 HW probe){RESET}")

        unmod32_c_src = repo_root / "tools" / "wow64" / "unmod_wow32_c.c"
        unmod32_c_out = syswow64 / "unmod_wow32_c.exe"
        if unmod32_c_src.exists() and i686_cc:
            run_command([
                i686_cc, "-O2", "-Wl,-s", str(unmod32_c_src), "-o", str(unmod32_c_out)
            ], "SysWOW64/unmod_wow32_c.exe (Unmodified Retail 32-bit C)")
            print(f"      {GREEN}Compiled SysWOW64/unmod_wow32_c.exe ({unmod32_c_out.stat().st_size:,} bytes, UNMODIFIED RETAIL 32-BIT C){RESET}")

        unmod32_cxx_src = repo_root / "tools" / "wow64" / "unmod_wow32_cxx.cpp"
        unmod32_cxx_out = syswow64 / "unmod_wow32_cxx.exe"
        if unmod32_cxx_src.exists():
            run_command([
                i686_cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
                str(unmod32_cxx_src), "-o", str(unmod32_cxx_out)
            ], "SysWOW64/unmod_wow32_cxx.exe (Unmodified Retail 32-bit C++23 STL+EH)")
            print(f"      {GREEN}Compiled SysWOW64/unmod_wow32_cxx.exe ({unmod32_cxx_out.stat().st_size:,} bytes, UNMODIFIED RETAIL 32-BIT C++23 STL+EH){RESET}")

    m65_src = repo_root / "tools" / "win32_wow64_test.cpp"
    if kernel32_implib.exists() and m65_src.exists():
        m65_out = system32 / "win32_wow64_test.exe"
        cmd_m65 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m65_src), str(kernel32_implib), "-o", str(m65_out)
        ]
        run_command(cmd_m65, "win32_wow64_test.exe")
        print(f"      {GREEN}Compiled win32_wow64_test.exe ({m65_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT){RESET}")

    # Milestone 66: Unmodified Retail Multi-Threaded C++23 (<iostream>, std::thread, mutex/CV, thread_local, std::async/future)
    unmod_mt_src = repo_root / "tools" / "unmod_mt_cxx23.cpp"
    if unmod_mt_src.exists():
        unmod_mt_out = system32 / "unmod_mt_cxx23.exe"
        cmd_umt = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_mt_src), "-o", str(unmod_mt_out)
        ]
        run_command(cmd_umt, "unmod_mt_cxx23.exe (Unmodified Retail MT C++23)")
        print(f"      {GREEN}Compiled unmod_mt_cxx23.exe ({unmod_mt_out.stat().st_size:,} bytes, UNMODIFIED RETAIL MT C++23 <iostream>+std::thread+future){RESET}")

    m66_src = repo_root / "tools" / "win32_mt_threadpool_test.cpp"
    if kernel32_implib.exists() and m66_src.exists():
        m66_out = system32 / "win32_mt_threadpool_test.exe"
        cmd_m66 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-Wl,-u,_tls_used",
            "-nostdlib", str(m66_src), str(kernel32_implib), "-o", str(m66_out)
        ]
        run_command(cmd_m66, "win32_mt_threadpool_test.exe")
        print(f"      {GREEN}Compiled win32_mt_threadpool_test.exe ({m66_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT + PE32+ .tls){RESET}")

    # Milestone 67: Unmodified Retail C++23 <filesystem> + <fstream> + <regex> + <chrono> (C:\ NTFS 3.1 + E:\ LSW 180 Ext4)
    unmod_fs_src = repo_root / "tools" / "unmod_fs_cxx23.cpp"
    if unmod_fs_src.exists():
        unmod_fs_out = system32 / "unmod_fs_cxx23.exe"
        cmd_ufs = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_fs_src), "-o", str(unmod_fs_out)
        ]
        run_command(cmd_ufs, "unmod_fs_cxx23.exe (Unmodified Retail C++23 <filesystem>)")
        print(f"      {GREEN}Compiled unmod_fs_cxx23.exe ({unmod_fs_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 <filesystem>+<fstream>+<regex>+<chrono>){RESET}")

    m67_src = repo_root / "tools" / "win32_fs_tp_test.cpp"
    if kernel32_implib.exists() and m67_src.exists():
        m67_out = system32 / "win32_fs_tp_test.exe"
        cmd_m67 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m67_src), str(kernel32_implib), "-o", str(m67_out)
        ]
        run_command(cmd_m67, "win32_fs_tp_test.exe")
        print(f"      {GREEN}Compiled win32_fs_tp_test.exe ({m67_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT){RESET}")

    # Milestone 68: Unmodified Retail Multi-Threaded C++23 Winsock2 Network Binary + M68 8-Test Suite
    unmod_net_src = repo_root / "tools" / "unmod_net_cxx23.cpp"
    if unmod_net_src.exists():
        unmod_net_out = system32 / "unmod_net_cxx23.exe"
        cmd_unet = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_net_src), "-lws2_32", "-o", str(unmod_net_out)
        ]
        run_command(cmd_unet, "unmod_net_cxx23.exe (Unmodified Retail MT C++23 Winsock2)")
        print(f"      {GREEN}Compiled unmod_net_cxx23.exe ({unmod_net_out.stat().st_size:,} bytes, UNMODIFIED RETAIL MT C++23 Winsock2 IPv4+IPv6){RESET}")

    iphlp_implib   = repo_root / "build" / "libiphlpapi.a"
    winhttp_implib = repo_root / "build" / "libwinhttp.a"
    m68_src = repo_root / "tools" / "win32_net68_test.cpp"
    if (kernel32_implib.exists() and ws2_implib.exists() and iphlp_implib.exists()
            and winhttp_implib.exists() and m68_src.exists()):
        m68_out = system32 / "win32_net68_test.exe"
        cmd_m68 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m68_src),
            str(kernel32_implib), str(ws2_implib), str(iphlp_implib), str(winhttp_implib),
            "-o", str(m68_out)
        ]
        run_command(cmd_m68, "win32_net68_test.exe")
        print(f"      {GREEN}Compiled win32_net68_test.exe ({m68_out.stat().st_size:,} bytes, dynamic KERNEL32+WS2_32+IPHLPAPI+WINHTTP IAT){RESET}")

    # Milestone 69: Unmodified Retail C++23 System Introspection Binary + M69 8-Test Suite
    unmod_si_src = repo_root / "tools" / "unmod_sysinfo_cxx23.cpp"
    if unmod_si_src.exists():
        unmod_si_out = system32 / "unmod_sysinfo_cxx23.exe"
        cmd_usi = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_si_src), "-lpsapi", "-lversion", "-ladvapi32", "-o", str(unmod_si_out)
        ]
        run_command(cmd_usi, "unmod_sysinfo_cxx23.exe (Unmodified Retail C++23 System Introspection)")
        print(f"      {GREEN}Compiled unmod_sysinfo_cxx23.exe ({unmod_si_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 Toolhelp32+PSAPI+Version+Advapi32){RESET}")

    ntdll_implib   = repo_root / "build" / "libntdll.a"
    advapi_implib  = repo_root / "build" / "libadvapi32.a"
    psapi_implib   = repo_root / "build" / "libpsapi.a"
    version_implib = repo_root / "build" / "libversion.a"
    m69_src = repo_root / "tools" / "win32_sysinfo69_test.cpp"
    if (ntdll_implib.exists() and kernel32_implib.exists() and advapi_implib.exists()
            and psapi_implib.exists() and version_implib.exists() and m69_src.exists()):
        m69_out = system32 / "win32_sysinfo69_test.exe"
        cmd_m69 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m69_src),
            str(ntdll_implib), str(kernel32_implib), str(advapi_implib),
            str(psapi_implib), str(version_implib),
            "-o", str(m69_out)
        ]
        run_command(cmd_m69, "win32_sysinfo69_test.exe")
        print(f"      {GREEN}Compiled win32_sysinfo69_test.exe ({m69_out.stat().st_size:,} bytes, dynamic NTDLL+KERNEL32+ADVAPI32+PSAPI+VERSION IAT){RESET}")

    # Milestone 70: Unmodified Retail C++23 Diagnostics/SCM/Console Binary + M70 8-Test Suite
    unmod_dg_src = repo_root / "tools" / "unmod_diag_cxx23.cpp"
    if unmod_dg_src.exists():
        unmod_dg_out = system32 / "unmod_diag_cxx23.exe"
        cmd_udg = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_dg_src), "-ldbghelp", "-ladvapi32", "-o", str(unmod_dg_out)
        ]
        run_command(cmd_udg, "unmod_diag_cxx23.exe (Unmodified Retail C++23 DbgHelp+SCM+Console)")
        print(f"      {GREEN}Compiled unmod_diag_cxx23.exe ({unmod_dg_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 DbgHelp+SCM+Console){RESET}")

    dbghelp_implib = repo_root / "build" / "libdbghelp.a"
    m70_src = repo_root / "tools" / "win32_diag70_test.cpp"
    if (kernel32_implib.exists() and advapi_implib.exists()
            and dbghelp_implib.exists() and m70_src.exists()):
        m70_out = system32 / "win32_diag70_test.exe"
        cmd_m70 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry", "-Wl,--dynamicbase",
            "-nostdlib", str(m70_src),
            str(kernel32_implib), str(advapi_implib), str(dbghelp_implib),
            "-o", str(m70_out)
        ]
        run_command(cmd_m70, "win32_diag70_test.exe")
        print(f"      {GREEN}Compiled win32_diag70_test.exe ({m70_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+DBGHELP IAT){RESET}")

    # Milestone 71: Unmodified Retail C++23 Shell/UserEnv/Shlwapi/Suspended App + M71 8-Test Suite
    unmod_sh_src = repo_root / "tools" / "unmod_shell_cxx23.cpp"
    if unmod_sh_src.exists():
        unmod_sh_out = system32 / "unmod_shell_cxx23.exe"
        cmd_ush = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_sh_src), "-luserenv", "-lshlwapi", "-lshell32", "-lole32", "-luuid", "-o", str(unmod_sh_out)
        ]
        run_command(cmd_ush, "unmod_shell_cxx23.exe (Unmodified Retail C++23 UserEnv+Shlwapi+Shell32+Suspended)")
        print(f"      {GREEN}Compiled unmod_shell_cxx23.exe ({unmod_sh_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 UserEnv+Shlwapi+Shell32+Suspended){RESET}")

    userenv_implib = repo_root / "build" / "libuserenv.a"
    shlwapi_implib = repo_root / "build" / "libshlwapi.a"
    m71_src = repo_root / "tools" / "win32_proc_env71_test.cpp"
    if (kernel32_implib.exists() and advapi_implib.exists()
            and userenv_implib.exists() and shlwapi_implib.exists() and m71_src.exists()):
        m71_out = system32 / "win32_proc_env71_test.exe"
        cmd_m71 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m71_src),
            str(kernel32_implib), str(advapi_implib), str(userenv_implib), str(shlwapi_implib),
            "-o", str(m71_out)
        ]
        run_command(cmd_m71, "win32_proc_env71_test.exe")
        print(f"      {GREEN}Compiled win32_proc_env71_test.exe ({m71_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+USERENV+SHLWAPI IAT){RESET}")

    # Milestone 72: Unmodified Retail C++23 RPC & EventLog App + M72 8-Test Suite
    unmod_re_src = repo_root / "tools" / "unmod_rpc_evt_cxx23.cpp"
    if unmod_re_src.exists():
        unmod_re_out = system32 / "unmod_rpc_evt_cxx23.exe"
        cmd_ure = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_re_src), "-lrpcrt4", "-lwevtapi", "-ladvapi32", "-o", str(unmod_re_out)
        ]
        run_command(cmd_ure, "unmod_rpc_evt_cxx23.exe (Unmodified Retail C++23 RPC+EventLog+WevtApi)")
        print(f"      {GREEN}Compiled unmod_rpc_evt_cxx23.exe ({unmod_re_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 RPCRT4+WEVTAPI+ADVAPI32){RESET}")

    rpcrt4_implib  = repo_root / "build" / "librpcrt4.a"
    wevtapi_implib = repo_root / "build" / "libwevtapi.a"
    m72_src = repo_root / "tools" / "win32_rpc_evt72_test.cpp"
    if (kernel32_implib.exists() and advapi_implib.exists()
            and rpcrt4_implib.exists() and wevtapi_implib.exists() and m72_src.exists()):
        m72_out = system32 / "win32_rpc_evt72_test.exe"
        cmd_m72 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m72_src),
            str(kernel32_implib), str(advapi_implib), str(rpcrt4_implib), str(wevtapi_implib),
            "-o", str(m72_out)
        ]
        run_command(cmd_m72, "win32_rpc_evt72_test.exe")
        print(f"      {GREEN}Compiled win32_rpc_evt72_test.exe ({m72_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+RPCRT4+WEVTAPI IAT){RESET}")

    # Milestone 73: Unmodified Retail C++23 OLE Automation & SSPI App + M73 8-Test Suite
    unmod_so_src = repo_root / "tools" / "unmod_ole_sspi_cxx23.cpp"
    if unmod_so_src.exists():
        unmod_so_out = system32 / "unmod_ole_sspi_cxx23.exe"
        cmd_uso = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_so_src), "-loleaut32", "-lsecur32", "-lole32", "-o", str(unmod_so_out)
        ]
        run_command(cmd_uso, "unmod_ole_sspi_cxx23.exe (Unmodified Retail C++23 OLEAUT32+SECUR32+OLE32)")
        print(f"      {GREEN}Compiled unmod_ole_sspi_cxx23.exe ({unmod_so_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 OLEAUT32+SECUR32+OLE32){RESET}")

    oleaut32_implib = repo_root / "build" / "liboleaut32.a"
    secur32_implib  = repo_root / "build" / "libsecur32.a"
    m73_src = repo_root / "tools" / "win32_sspi_ole73_test.cpp"
    if (kernel32_implib.exists() and advapi_implib.exists()
            and oleaut32_implib.exists() and secur32_implib.exists() and m73_src.exists()):
        m73_out = system32 / "win32_sspi_ole73_test.exe"
        cmd_m73 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m73_src),
            str(kernel32_implib), str(advapi32_implib), str(oleaut32_implib), str(secur32_implib),
            "-o", str(m73_out)
        ]
        run_command(cmd_m73, "win32_sspi_ole73_test.exe")
        print(f"      {GREEN}Compiled win32_sspi_ole73_test.exe ({m73_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+OLEAUT32+SECUR32 IAT){RESET}")

    # Milestone 74: Multi-TU Kernel Scaling, Dynamic PFN-Backed VAD Slabs & Landmark 224-Export WDK Suite
    m74_src = repo_root / "tools" / "win32_scale74_test.cpp"
    if kernel32_implib.exists() and m74_src.exists():
        m74_out = system32 / "win32_scale74_test.exe"
        cmd_m74 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m74_src), str(kernel32_implib),
            "-o", str(m74_out)
        ]
        run_command(cmd_m74, "win32_scale74_test.exe")
        print(f"      {GREEN}Compiled win32_scale74_test.exe ({m74_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT){RESET}")

    # Milestone 75: Unmodified Retail C++23 Admin Binary (NETAPI32+WTSAPI32) + M75 8-Test Suite
    unmod_nw_src = repo_root / "tools" / "unmod_net_wts_cxx23.cpp"
    if unmod_nw_src.exists():
        unmod_nw_out = system32 / "unmod_net_wts_cxx23.exe"
        cmd_unw = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_nw_src), "-lnetapi32", "-lwtsapi32", "-o", str(unmod_nw_out)
        ]
        run_command(cmd_unw, "unmod_net_wts_cxx23.exe (Unmodified Retail C++23 NETAPI32+WTSAPI32)")
        print(f"      {GREEN}Compiled unmod_net_wts_cxx23.exe ({unmod_nw_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 NETAPI32+WTSAPI32){RESET}")

    netapi32_implib = repo_root / "build" / "libnetapi32.a"
    wtsapi32_implib = repo_root / "build" / "libwtsapi32.a"
    m75_src = repo_root / "tools" / "win32_net_wts75_test.cpp"
    if (kernel32_implib.exists() and netapi32_implib.exists()
            and wtsapi32_implib.exists() and m75_src.exists()):
        m75_out = system32 / "win32_net_wts75_test.exe"
        cmd_m75 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m75_src),
            str(kernel32_implib), str(netapi32_implib), str(wtsapi32_implib),
            "-o", str(m75_out)
        ]
        run_command(cmd_m75, "win32_net_wts75_test.exe")
        print(f"      {GREEN}Compiled win32_net_wts75_test.exe ({m75_out.stat().st_size:,} bytes, dynamic KERNEL32+NETAPI32+WTSAPI32 IAT){RESET}")

    # Milestone 76: Unmodified Retail C++23 Hardware/Power Utility (SETUPAPI+POWRPROF) + M76 8-Test Suite
    unmod_pp_src = repo_root / "tools" / "unmod_pnp_pwr_cxx23.cpp"
    if unmod_pp_src.exists():
        unmod_pp_out = system32 / "unmod_pnp_pwr_cxx23.exe"
        cmd_upp = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_pp_src), "-lsetupapi", "-lpowrprof", "-o", str(unmod_pp_out)
        ]
        run_command(cmd_upp, "unmod_pnp_pwr_cxx23.exe (Unmodified Retail C++23 SETUPAPI+POWRPROF)")
        print(f"      {GREEN}Compiled unmod_pnp_pwr_cxx23.exe ({unmod_pp_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 SETUPAPI+POWRPROF){RESET}")

    setupapi_implib = repo_root / "build" / "libsetupapi.a"
    powrprof_implib = repo_root / "build" / "libpowrprof.a"
    m76_src = repo_root / "tools" / "win32_pnp_pwr76_test.cpp"
    if (kernel32_implib.exists() and setupapi_implib.exists()
            and powrprof_implib.exists() and m76_src.exists()):
        m76_out = system32 / "win32_pnp_pwr76_test.exe"
        cmd_m76 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m76_src),
            str(kernel32_implib), str(setupapi_implib), str(powrprof_implib),
            "-o", str(m76_out)
        ]
        run_command(cmd_m76, "win32_pnp_pwr76_test.exe")
        print(f"      {GREEN}Compiled win32_pnp_pwr76_test.exe ({m76_out.stat().st_size:,} bytes, dynamic KERNEL32+SETUPAPI+POWRPROF IAT){RESET}")

    # Milestone 77: Unmodified Retail C++23 DNS & Authenticode Utility (DNSAPI+WINTRUST) + M77 8-Test Suite
    unmod_dt_src = repo_root / "tools" / "unmod_dns_trust_cxx23.cpp"
    if unmod_dt_src.exists():
        unmod_dt_out = system32 / "unmod_dns_trust_cxx23.exe"
        cmd_udt = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_dt_src), "-ldnsapi", "-lwintrust", "-o", str(unmod_dt_out)
        ]
        run_command(cmd_udt, "unmod_dns_trust_cxx23.exe (Unmodified Retail C++23 DNSAPI+WINTRUST)")
        print(f"      {GREEN}Compiled unmod_dns_trust_cxx23.exe ({unmod_dt_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 DNSAPI+WINTRUST){RESET}")

    dnsapi_implib   = repo_root / "build" / "libdnsapi.a"
    wintrust_implib = repo_root / "build" / "libwintrust.a"
    m77_src = repo_root / "tools" / "win32_dns_trust77_test.cpp"
    if (kernel32_implib.exists() and dnsapi_implib.exists()
            and wintrust_implib.exists() and m77_src.exists()):
        m77_out = system32 / "win32_dns_trust77_test.exe"
        cmd_m77 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m77_src),
            str(kernel32_implib), str(dnsapi_implib), str(wintrust_implib),
            "-o", str(m77_out)
        ]
        run_command(cmd_m77, "win32_dns_trust77_test.exe")
        print(f"      {GREEN}Compiled win32_dns_trust77_test.exe ({m77_out.stat().st_size:,} bytes, dynamic KERNEL32+DNSAPI+WINTRUST IAT){RESET}")

    # Milestone 78: Unmodified Retail Classic MSVCRT C99 + Modern COM/WinRT C++23 + M78 8-Test Suite
    unmod_com_src = repo_root / "tools" / "unmod_com_winrt_cxx23.cpp"
    if unmod_com_src.exists():
        unmod_com_out = system32 / "unmod_com_winrt_cxx23.exe"
        cmd_ucom = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_com_src), "-lole32", "-lruntimeobject", "-luuid", "-o", str(unmod_com_out)
        ]
        run_command(cmd_ucom, "unmod_com_winrt_cxx23.exe (Unmodified Retail C++23 COM+WinRT)")
        print(f"      {GREEN}Compiled unmod_com_winrt_cxx23.exe ({unmod_com_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 OLE32+WINRT->COMBASE){RESET}")

    unmod_crt_src = repo_root / "tools" / "unmod_msvcrt_c99.c"
    if unmod_crt_src.exists():
        cc = shutil.which("clang") or str(Path(cxx).with_name("clang.exe" if sys.platform == "win32" else "clang"))
        rtlib = subprocess.check_output([cc, "--print-libgcc-file-name"], text=True).strip()
        unmod_crt_out = system32 / "unmod_msvcrt_c99.exe"
        cmd_ucrt = [
            cc, "-O2", "-U_UCRT", str(unmod_crt_src),
            "-nodefaultlibs", "-lmingw32", rtlib, "-lmingwex", "-lmsvcrt-os", "-lkernel32",
            "-Wl,-s", "-o", str(unmod_crt_out)
        ]
        run_command(cmd_ucrt, "unmod_msvcrt_c99.exe (Unmodified Retail Classic MSVCRT C99)")
        print(f"      {GREEN}Compiled unmod_msvcrt_c99.exe ({unmod_crt_out.stat().st_size:,} bytes, UNMODIFIED RETAIL CLASSIC MSVCRT.DLL C99){RESET}")

    combase_implib = repo_root / "build" / "libcombase.a"
    msvcrt_implib  = repo_root / "build" / "libmsvcrt.a"
    m78_src = repo_root / "tools" / "win32_com_crt78_test.cpp"
    if (kernel32_implib.exists() and combase_implib.exists()
            and msvcrt_implib.exists() and m78_src.exists()):
        m78_out = system32 / "win32_com_crt78_test.exe"
        cmd_m78 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m78_src),
            str(kernel32_implib), str(combase_implib), str(msvcrt_implib),
            "-o", str(m78_out)
        ]
        run_command(cmd_m78, "win32_com_crt78_test.exe")
        print(f"      {GREEN}Compiled win32_com_crt78_test.exe ({m78_out.stat().st_size:,} bytes, dynamic KERNEL32+COMBASE+MSVCRT IAT){RESET}")

    # Milestone 79: Unmodified Retail C++23 Desktop DWM+DXGI Utility + M79 8-Test Suite
    unmod_dd_src = repo_root / "tools" / "unmod_dwm_dxgi_cxx23.cpp"
    if unmod_dd_src.exists():
        unmod_dd_out = system32 / "unmod_dwm_dxgi_cxx23.exe"
        cmd_udd = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_dd_src), "-ldwmapi", "-ldxgi", "-luuid", "-o", str(unmod_dd_out)
        ]
        run_command(cmd_udd, "unmod_dwm_dxgi_cxx23.exe (Unmodified Retail C++23 DWMAPI+DXGI)")
        print(f"      {GREEN}Compiled unmod_dwm_dxgi_cxx23.exe ({unmod_dd_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 DWMAPI+DXGI){RESET}")

    dwmapi_implib = repo_root / "build" / "libdwmapi.a"
    dxgi_implib   = repo_root / "build" / "libdxgi.a"
    m79_src = repo_root / "tools" / "win32_dwm_dxgi79_test.cpp"
    if (kernel32_implib.exists() and dwmapi_implib.exists()
            and dxgi_implib.exists() and m79_src.exists()):
        m79_out = system32 / "win32_dwm_dxgi79_test.exe"
        cmd_m79 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m79_src),
            str(kernel32_implib), str(dwmapi_implib), str(dxgi_implib),
            "-o", str(m79_out)
        ]
        run_command(cmd_m79, "win32_dwm_dxgi79_test.exe")
        print(f"      {GREEN}Compiled win32_dwm_dxgi79_test.exe ({m79_out.stat().st_size:,} bytes, dynamic KERNEL32+DWMAPI+DXGI IAT){RESET}")

    # Milestone 80: Unmodified Retail C++23 Direct3D 11 + Direct2D App + M80 8-Test Suite (Landmark 40 Known DLLs!)
    unmod_g80_src = repo_root / "tools" / "unmod_d3d11_d2d1_cxx23.cpp"
    if unmod_g80_src.exists():
        unmod_g80_out = system32 / "unmod_d3d11_d2d1_cxx23.exe"
        cmd_ug80 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_g80_src), "-ld3d11", "-ld2d1", "-ldxgi", "-luuid", "-o", str(unmod_g80_out)
        ]
        run_command(cmd_ug80, "unmod_d3d11_d2d1_cxx23.exe (Unmodified Retail C++23 D3D11+D2D1)")
        print(f"      {GREEN}Compiled unmod_d3d11_d2d1_cxx23.exe ({unmod_g80_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3D11+D2D1){RESET}")

    d3d11_implib = repo_root / "build" / "libd3d11.a"
    d2d1_implib  = repo_root / "build" / "libd2d1.a"
    m80_src = repo_root / "tools" / "win32_d3d_d2d80_test.cpp"
    if (kernel32_implib.exists() and d3d11_implib.exists()
            and d2d1_implib.exists() and m80_src.exists()):
        m80_out = system32 / "win32_d3d_d2d80_test.exe"
        cmd_m80 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m80_src),
            str(kernel32_implib), str(d3d11_implib), str(d2d1_implib),
            "-o", str(m80_out)
        ]
        run_command(cmd_m80, "win32_d3d_d2d80_test.exe")
        print(f"      {GREEN}Compiled win32_d3d_d2d80_test.exe ({m80_out.stat().st_size:,} bytes, dynamic KERNEL32+D3D11+D2D1 IAT){RESET}")

    # Milestone 81: Unmodified Retail C++23 Direct3D 12 + DirectWrite App + M81 8-Test Suite (42 Known DLLs, 280 WDK!)
    unmod_g81_src = repo_root / "tools" / "unmod_d3d12_dwrite_cxx23.cpp"
    if unmod_g81_src.exists():
        unmod_g81_out = system32 / "unmod_d3d12_dwrite_cxx23.exe"
        cmd_ug81 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_g81_src), "-ld3d12", "-ldwrite", "-luuid", "-o", str(unmod_g81_out)
        ]
        run_command(cmd_ug81, "unmod_d3d12_dwrite_cxx23.exe (Unmodified Retail C++23 D3D12+DWrite)")
        print(f"      {GREEN}Compiled unmod_d3d12_dwrite_cxx23.exe ({unmod_g81_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3D12+DWRITE){RESET}")

    dwrite_implib = repo_root / "build" / "libdwrite.a"
    d3d12_implib  = repo_root / "build" / "libd3d12.a"
    m81_src = repo_root / "tools" / "win32_d3d12_dw81_test.cpp"
    if (kernel32_implib.exists() and dwrite_implib.exists()
            and d3d12_implib.exists() and m81_src.exists()):
        m81_out = system32 / "win32_d3d12_dw81_test.exe"
        cmd_m81 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m81_src),
            str(kernel32_implib), str(dwrite_implib), str(d3d12_implib),
            "-o", str(m81_out)
        ]
        run_command(cmd_m81, "win32_d3d12_dw81_test.exe")
        print(f"      {GREEN}Compiled win32_d3d12_dw81_test.exe ({m81_out.stat().st_size:,} bytes, dynamic KERNEL32+DWRITE+D3D12 IAT){RESET}")

    # Milestone 82: Unmodified Retail C++23 KTM + CNG KSP App + M82 8-Test Suite (44 Known DLLs, 288 WDK!)
    unmod_k82_src = repo_root / "tools" / "unmod_ktm_ncrypt_cxx23.cpp"
    if unmod_k82_src.exists():
        unmod_k82_out = system32 / "unmod_ktm_ncrypt_cxx23.exe"
        cmd_uk82 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_k82_src), "-lktmw32", "-lncrypt", "-o", str(unmod_k82_out)
        ]
        run_command(cmd_uk82, "unmod_ktm_ncrypt_cxx23.exe (Unmodified Retail C++23 KTMW32+NCRYPT)")
        print(f"      {GREEN}Compiled unmod_ktm_ncrypt_cxx23.exe ({unmod_k82_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 KTMW32+NCRYPT){RESET}")

    ktm_implib    = repo_root / "build" / "libktmw32.a"
    ncrypt_implib = repo_root / "build" / "libncrypt.a"
    m82_src = repo_root / "tools" / "win32_ktm_wnf_ksp82_test.cpp"
    if (kernel32_implib.exists() and advapi32_implib.exists()
            and ktm_implib.exists() and ncrypt_implib.exists() and m82_src.exists()):
        m82_out = system32 / "win32_ktm_wnf_ksp82_test.exe"
        cmd_m82 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m82_src),
            str(kernel32_implib), str(advapi32_implib), str(ktm_implib), str(ncrypt_implib),
            "-o", str(m82_out)
        ]
        run_command(cmd_m82, "win32_ktm_wnf_ksp82_test.exe")
        print(f"      {GREEN}Compiled win32_ktm_wnf_ksp82_test.exe ({m82_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32+KTMW32+NCRYPT IAT){RESET}")

    # Milestone 83: Unmodified Retail C++23 IoRing + Extended VM + ShCore + UxTheme Utility + M83 8-Test Suite (46 Known DLLs, 296 WDK!)
    unmod_m83_src = repo_root / "tools" / "unmod_ioring_vm_theme_cxx23.cpp"
    if unmod_m83_src.exists():
        unmod_m83_out = system32 / "unmod_ioring_vm_theme_cxx23.exe"
        cmd_um83 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m83_src), "-lkernel32", "-lmincore", "-lshcore", "-luxtheme", "-o", str(unmod_m83_out)
        ]
        run_command(cmd_um83, "unmod_ioring_vm_theme_cxx23.exe (Unmodified Retail C++23 IoRing+VM+ShCore+UxTheme)")
        print(f"      {GREEN}Compiled unmod_ioring_vm_theme_cxx23.exe ({unmod_m83_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 IORING+VM+SHCORE+UXTHEME){RESET}")

    shcore_implib  = repo_root / "build" / "libshcore.a"
    uxtheme_implib = repo_root / "build" / "libuxtheme.a"
    m83_src = repo_root / "tools" / "win32_ioring_vm_theme83_test.cpp"
    if (kernel32_implib.exists() and shcore_implib.exists()
            and uxtheme_implib.exists() and m83_src.exists()):
        m83_out = system32 / "win32_ioring_vm_theme83_test.exe"
        cmd_m83 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m83_src),
            str(kernel32_implib), str(shcore_implib), str(uxtheme_implib),
            "-o", str(m83_out)
        ]
        run_command(cmd_m83, "win32_ioring_vm_theme83_test.exe")
        print(f"      {GREEN}Compiled win32_ioring_vm_theme83_test.exe ({m83_out.stat().st_size:,} bytes, dynamic KERNEL32+SHCORE+UXTHEME IAT){RESET}")

    # Milestone 84: LANDMARK 50 Known DLLs (cfgmgr32/hid/authz/pdh) + Unmodified Retail C++23 4-DLL Utility + M84 8-Test Suite (65 API-Sets, 304 WDK!)
    unmod_m84_src = repo_root / "tools" / "unmod_cfg_hid_authz_pdh_cxx23.cpp"
    if unmod_m84_src.exists():
        unmod_m84_out = system32 / "unmod_cfg_hid_authz_pdh_cxx23.exe"
        cmd_um84 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m84_src), "-lcfgmgr32", "-lhid", "-lauthz", "-lpdh", "-o", str(unmod_m84_out)
        ]
        run_command(cmd_um84, "unmod_cfg_hid_authz_pdh_cxx23.exe (Unmodified Retail C++23 CFGMGR32+HID+AUTHZ+PDH)")
        print(f"      {GREEN}Compiled unmod_cfg_hid_authz_pdh_cxx23.exe ({unmod_m84_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 CFGMGR32+HID+AUTHZ+PDH){RESET}")

    cfgmgr32_implib = repo_root / "build" / "libcfgmgr32.a"
    hid_implib      = repo_root / "build" / "libhid.a"
    authz_implib    = repo_root / "build" / "libauthz.a"
    pdh_implib      = repo_root / "build" / "libpdh.a"
    m84_src = repo_root / "tools" / "win32_cfg_hid_authz_pdh84_test.cpp"
    if (kernel32_implib.exists() and cfgmgr32_implib.exists() and hid_implib.exists()
            and authz_implib.exists() and pdh_implib.exists() and m84_src.exists()):
        m84_out = system32 / "win32_cfg_hid_authz_pdh84_test.exe"
        cmd_m84 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m84_src),
            str(kernel32_implib), str(cfgmgr32_implib), str(hid_implib), str(authz_implib), str(pdh_implib),
            "-o", str(m84_out)
        ]
        run_command(cmd_m84, "win32_cfg_hid_authz_pdh84_test.exe")
        print(f"      {GREEN}Compiled win32_cfg_hid_authz_pdh84_test.exe ({m84_out.stat().st_size:,} bytes, dynamic KERNEL32+CFGMGR32+HID+AUTHZ+PDH IAT){RESET}")

    # Milestone 85: 54 Known DLLs (wininet/avrt/imm32/msimg32) + Unmodified Retail C++23 4-DLL Utility + M85 8-Test Suite (69 API-Sets, 312 WDK!)
    unmod_m85_src = repo_root / "tools" / "unmod_m85_cxx23.cpp"
    if unmod_m85_src.exists():
        unmod_m85_out = system32 / "unmod_m85_cxx23.exe"
        cmd_um85 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m85_src), "-lwininet", "-lavrt", "-limm32", "-lmsimg32", "-o", str(unmod_m85_out)
        ]
        run_command(cmd_um85, "unmod_m85_cxx23.exe (Unmodified Retail C++23 WININET+AVRT+IMM32+MSIMG32)")
        print(f"      {GREEN}Compiled unmod_m85_cxx23.exe ({unmod_m85_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 WININET+AVRT+IMM32+MSIMG32){RESET}")

    wininet_implib = repo_root / "build" / "libwininet.a"
    avrt_implib    = repo_root / "build" / "libavrt.a"
    imm32_implib   = repo_root / "build" / "libimm32.a"
    msimg32_implib = repo_root / "build" / "libmsimg32.a"
    m85_src = repo_root / "tools" / "win32_m85_test.cpp"
    if (kernel32_implib.exists() and wininet_implib.exists() and avrt_implib.exists()
            and imm32_implib.exists() and msimg32_implib.exists() and m85_src.exists()):
        m85_out = system32 / "win32_m85_test.exe"
        cmd_m85 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m85_src),
            str(kernel32_implib), str(wininet_implib), str(avrt_implib), str(imm32_implib), str(msimg32_implib),
            "-o", str(m85_out)
        ]
        run_command(cmd_m85, "win32_m85_test.exe")
        print(f"      {GREEN}Compiled win32_m85_test.exe ({m85_out.stat().st_size:,} bytes, dynamic KERNEL32+WININET+AVRT+IMM32+MSIMG32 IAT){RESET}")

    # Milestone 86: 58 Known DLLs (cabinet/mpr/xinput1_4/dsound) + Unmodified Retail C++23 4-DLL Utility + M86 8-Test Suite (73 API-Sets, Landmark 320 WDK!)
    unmod_m86_src = repo_root / "tools" / "unmod_m86_cxx23.cpp"
    if unmod_m86_src.exists():
        unmod_m86_out = system32 / "unmod_m86_cxx23.exe"
        cmd_um86 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m86_src), "-lcabinet", "-lmpr", "-lxinput1_4", "-ldsound", "-o", str(unmod_m86_out)
        ]
        run_command(cmd_um86, "unmod_m86_cxx23.exe (Unmodified Retail C++23 CABINET+MPR+XINPUT1_4+DSOUND)")
        print(f"      {GREEN}Compiled unmod_m86_cxx23.exe ({unmod_m86_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 CABINET+MPR+XINPUT1_4+DSOUND){RESET}")

    cabinet_implib   = repo_root / "build" / "libcabinet.a"
    mpr_implib       = repo_root / "build" / "libmpr.a"
    xinput1_4_implib = repo_root / "build" / "libxinput1_4.a"
    dsound_implib    = repo_root / "build" / "libdsound.a"
    m86_src = repo_root / "tools" / "win32_m86_test.cpp"
    if (kernel32_implib.exists() and cabinet_implib.exists() and mpr_implib.exists()
            and xinput1_4_implib.exists() and dsound_implib.exists() and m86_src.exists()):
        m86_out = system32 / "win32_m86_test.exe"
        cmd_m86 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m86_src),
            str(kernel32_implib), str(cabinet_implib), str(mpr_implib), str(xinput1_4_implib), str(dsound_implib),
            "-o", str(m86_out)
        ]
        run_command(cmd_m86, "win32_m86_test.exe")
        print(f"      {GREEN}Compiled win32_m86_test.exe ({m86_out.stat().st_size:,} bytes, dynamic KERNEL32+CABINET+MPR+XINPUT1_4+DSOUND IAT){RESET}")

    # Milestone 87: Landmark 62 Known DLLs (propsys/wer/cryptnet/oleacc) + Unmodified Retail C++23 4-DLL Utility + M87 8-Test Suite (77 API-Sets, Landmark 328 WDK!)
    unmod_m87_src = repo_root / "tools" / "unmod_m87_cxx23.cpp"
    if unmod_m87_src.exists():
        unmod_m87_out = system32 / "unmod_m87_cxx23.exe"
        cmd_um87 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m87_src), "-lpropsys", "-lwer", "-lcryptnet", "-loleacc", "-lole32", "-loleaut32", "-luuid", "-o", str(unmod_m87_out)
        ]
        run_command(cmd_um87, "unmod_m87_cxx23.exe (Unmodified Retail C++23 PROPSYS+WER+CRYPTNET+OLEACC)")
        print(f"      {GREEN}Compiled unmod_m87_cxx23.exe ({unmod_m87_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 PROPSYS+WER+CRYPTNET+OLEACC){RESET}")

    propsys_implib  = repo_root / "build" / "libpropsys.a"
    wer_implib      = repo_root / "build" / "libwer.a"
    cryptnet_implib = repo_root / "build" / "libcryptnet.a"
    oleacc_implib   = repo_root / "build" / "liboleacc.a"
    oleaut_implib   = repo_root / "build" / "liboleaut32.a"
    m87_src = repo_root / "tools" / "win32_m87_test.cpp"
    if (kernel32_implib.exists() and propsys_implib.exists() and wer_implib.exists()
            and cryptnet_implib.exists() and oleacc_implib.exists() and oleaut_implib.exists() and m87_src.exists()):
        m87_out = system32 / "win32_m87_test.exe"
        cmd_m87 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m87_src),
            str(kernel32_implib), str(propsys_implib), str(wer_implib), str(cryptnet_implib), str(oleacc_implib), str(oleaut_implib),
            "-o", str(m87_out)
        ]
        run_command(cmd_m87, "win32_m87_test.exe")
        print(f"      {GREEN}Compiled win32_m87_test.exe ({m87_out.stat().st_size:,} bytes, dynamic KERNEL32+PROPSYS+WER+CRYPTNET+OLEACC+OLEAUT32 IAT){RESET}")

    # Milestone 88: Landmark 66 Known DLLs (mswsock/dhcpcsvc/wlanapi/bluetoothapis) + Unmodified Retail C++23 4-DLL Utility + M88 8-Test Suite (81 API-Sets, Landmark 336 WDK!)
    unmod_m88_src = repo_root / "tools" / "unmod_m88_cxx23.cpp"
    if unmod_m88_src.exists():
        unmod_m88_out = system32 / "unmod_m88_cxx23.exe"
        cmd_um88 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m88_src), "-lmswsock", "-ldhcpcsvc", "-lwlanapi", "-lbluetoothapis", "-lws2_32", "-o", str(unmod_m88_out)
        ]
        run_command(cmd_um88, "unmod_m88_cxx23.exe (Unmodified Retail C++23 MSWSOCK+DHCPCSVC+WLANAPI+BLUETOOTHAPIS)")
        print(f"      {GREEN}Compiled unmod_m88_cxx23.exe ({unmod_m88_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 MSWSOCK+DHCPCSVC+WLANAPI+BLUETOOTHAPIS){RESET}")

    mswsock_implib = repo_root / "build" / "libmswsock.a"
    dhcp_implib    = repo_root / "build" / "libdhcpcsvc.a"
    wlan_implib    = repo_root / "build" / "libwlanapi.a"
    bth_implib     = repo_root / "build" / "libbluetoothapis.a"
    ws2_implib_m88 = repo_root / "build" / "libws2_32.a"
    m88_src = repo_root / "tools" / "win32_m88_test.cpp"
    if (kernel32_implib.exists() and ws2_implib_m88.exists() and mswsock_implib.exists()
            and dhcp_implib.exists() and wlan_implib.exists() and bth_implib.exists() and m88_src.exists()):
        m88_out = system32 / "win32_m88_test.exe"
        cmd_m88 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m88_src),
            str(kernel32_implib), str(ws2_implib_m88), str(mswsock_implib), str(dhcp_implib), str(wlan_implib), str(bth_implib),
            "-o", str(m88_out)
        ]
        run_command(cmd_m88, "win32_m88_test.exe")
        print(f"      {GREEN}Compiled win32_m88_test.exe ({m88_out.stat().st_size:,} bytes, dynamic KERNEL32+WS2_32+MSWSOCK+DHCPCSVC+WLANAPI+BLUETOOTHAPIS IAT){RESET}")

    # Milestone 89: Landmark 70 Known DLLs (httpapi/urlmon/credui/winscard) + Unmodified Retail C++23 4-DLL Utility + M89 8-Test Suite (85 API-Sets, Landmark 344 WDK!)
    unmod_m89_src = repo_root / "tools" / "unmod_m89_cxx23.cpp"
    if unmod_m89_src.exists():
        unmod_m89_out = system32 / "unmod_m89_cxx23.exe"
        cmd_um89 = [
            cxx, "-std=c++23", "-O2", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m89_src), "-lhttpapi", "-lurlmon", "-lcredui", "-lwinscard", "-lole32", "-o", str(unmod_m89_out)
        ]
        run_command(cmd_um89, "unmod_m89_cxx23.exe (Unmodified Retail C++23 HTTPAPI+URLMON+CREDUI+WINSCARD)")
        print(f"      {GREEN}Compiled unmod_m89_cxx23.exe ({unmod_m89_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 HTTPAPI+URLMON+CREDUI+WINSCARD){RESET}")

    httpapi_implib  = repo_root / "build" / "libhttpapi.a"
    urlmon_implib   = repo_root / "build" / "liburlmon.a"
    credui_implib   = repo_root / "build" / "libcredui.a"
    winscard_implib = repo_root / "build" / "libwinscard.a"
    ole32_implib_89 = repo_root / "build" / "libole32.a"
    m89_src = repo_root / "tools" / "win32_m89_test.cpp"
    if (kernel32_implib.exists() and ole32_implib_89.exists() and httpapi_implib.exists()
            and urlmon_implib.exists() and credui_implib.exists() and winscard_implib.exists() and m89_src.exists()):
        m89_out = system32 / "win32_m89_test.exe"
        cmd_m89 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m89_src),
            str(kernel32_implib), str(ole32_implib_89), str(httpapi_implib), str(urlmon_implib), str(credui_implib), str(winscard_implib),
            "-o", str(m89_out)
        ]
        run_command(cmd_m89, "win32_m89_test.exe")
        print(f"      {GREEN}Compiled win32_m89_test.exe ({m89_out.stat().st_size:,} bytes, dynamic KERNEL32+OLE32+HTTPAPI+URLMON+CREDUI+WINSCARD IAT){RESET}")

    # Milestone 90: 74 Known DLLs (rasapi32/normaliz/mscms/virtdisk) + Unmodified Retail C++23 4-DLL Utility + M90 8-Test Suite (89 API-Sets, Landmark 352 WDK!)
    unmod_m90_src = repo_root / "tools" / "unmod_m90_cxx23.cpp"
    if unmod_m90_src.exists():
        unmod_m90_out = system32 / "unmod_m90_cxx23.exe"
        cmd_um90 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m90_src), "-lrasapi32", "-lnormaliz", "-lmscms", "-lvirtdisk", "-luuid", "-o", str(unmod_m90_out)
        ]
        run_command(cmd_um90, "unmod_m90_cxx23.exe (Unmodified Retail C++23 RASAPI32+NORMALIZ+MSCMS+VIRTDISK)")
        print(f"      {GREEN}Compiled unmod_m90_cxx23.exe ({unmod_m90_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 RASAPI32+NORMALIZ+MSCMS+VIRTDISK){RESET}")

    rasapi_implib   = repo_root / "build" / "librasapi32.a"
    norm_implib     = repo_root / "build" / "libnormaliz.a"
    mscms_implib    = repo_root / "build" / "libmscms.a"
    virtdisk_implib = repo_root / "build" / "libvirtdisk.a"
    m90_src = repo_root / "tools" / "win32_m90_test.cpp"
    if (kernel32_implib.exists() and rasapi_implib.exists() and norm_implib.exists()
            and mscms_implib.exists() and virtdisk_implib.exists() and m90_src.exists()):
        m90_out = system32 / "win32_m90_test.exe"
        cmd_m90 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m90_src),
            str(kernel32_implib), str(rasapi_implib), str(norm_implib), str(mscms_implib), str(virtdisk_implib),
            "-o", str(m90_out)
        ]
        run_command(cmd_m90, "win32_m90_test.exe")
        print(f"      {GREEN}Compiled win32_m90_test.exe ({m90_out.stat().st_size:,} bytes, dynamic KERNEL32+RASAPI32+NORMALIZ+MSCMS+VIRTDISK IAT){RESET}")

    # Milestone 91: 78 Known DLLs (opengl32/d3d9/dinput8/imagehlp) + Unmodified Retail C++23 4-DLL Utility + M91 8-Test Suite (93 API-Sets, Landmark 360 WDK!)
    unmod_m91_src = repo_root / "tools" / "unmod_m91_cxx23.cpp"
    if unmod_m91_src.exists():
        unmod_m91_out = system32 / "unmod_m91_cxx23.exe"
        cmd_um91 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m91_src), "-lopengl32", "-ld3d9", "-ldinput8", "-limagehlp", "-ldxguid", "-luuid", "-o", str(unmod_m91_out)
        ]
        run_command(cmd_um91, "unmod_m91_cxx23.exe (Unmodified Retail C++23 OPENGL32+D3D9+DINPUT8+IMAGEHLP)")
        print(f"      {GREEN}Compiled unmod_m91_cxx23.exe ({unmod_m91_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 OPENGL32+D3D9+DINPUT8+IMAGEHLP){RESET}")

    opengl32_implib = repo_root / "build" / "libopengl32.a"
    d3d9_implib     = repo_root / "build" / "libd3d9.a"
    dinput8_implib  = repo_root / "build" / "libdinput8.a"
    imagehlp_implib = repo_root / "build" / "libimagehlp.a"
    m91_src = repo_root / "tools" / "win32_m91_test.cpp"
    if (kernel32_implib.exists() and opengl32_implib.exists() and d3d9_implib.exists()
            and dinput8_implib.exists() and imagehlp_implib.exists() and m91_src.exists()):
        m91_out = system32 / "win32_m91_test.exe"
        cmd_m91 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m91_src),
            str(kernel32_implib), str(opengl32_implib), str(d3d9_implib), str(dinput8_implib), str(imagehlp_implib),
            "-o", str(m91_out)
        ]
        run_command(cmd_m91, "win32_m91_test.exe")
        print(f"      {GREEN}Compiled win32_m91_test.exe ({m91_out.stat().st_size:,} bytes, dynamic KERNEL32+OPENGL32+D3D9+DINPUT8+IMAGEHLP IAT){RESET}")

    # Milestone 92: LANDMARK 82 Known DLLs (mfplat/msi-80th!/tapi32/snmpapi) + Unmodified Retail C++23 4-DLL Utility + M92 8-Test Suite (97 API-Sets, Landmark 368 WDK!)
    unmod_m92_src = repo_root / "tools" / "unmod_m92_cxx23.cpp"
    if unmod_m92_src.exists():
        unmod_m92_out = system32 / "unmod_m92_cxx23.exe"
        cmd_um92 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m92_src), "-lmfplat", "-lmsi", "-ltapi32", "-lsnmpapi", "-luuid", "-o", str(unmod_m92_out)
        ]
        run_command(cmd_um92, "unmod_m92_cxx23.exe (Unmodified Retail C++23 MFPLAT+MSI+TAPI32+SNMPAPI)")
        print(f"      {GREEN}Compiled unmod_m92_cxx23.exe ({unmod_m92_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 MFPLAT+MSI+TAPI32+SNMPAPI){RESET}")

    mfplat_implib  = repo_root / "build" / "libmfplat.a"
    msi_implib     = repo_root / "build" / "libmsi.a"
    tapi32_implib  = repo_root / "build" / "libtapi32.a"
    snmpapi_implib = repo_root / "build" / "libsnmpapi.a"
    m92_src = repo_root / "tools" / "win32_m92_test.cpp"
    if (kernel32_implib.exists() and mfplat_implib.exists() and msi_implib.exists()
            and tapi32_implib.exists() and snmpapi_implib.exists() and m92_src.exists()):
        m92_out = system32 / "win32_m92_test.exe"
        cmd_m92 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m92_src),
            str(kernel32_implib), str(mfplat_implib), str(msi_implib), str(tapi32_implib), str(snmpapi_implib),
            "-o", str(m92_out)
        ]
        run_command(cmd_m92, "win32_m92_test.exe")
        print(f"      {GREEN}Compiled win32_m92_test.exe ({m92_out.stat().st_size:,} bytes, dynamic KERNEL32+MFPLAT+MSI+TAPI32+SNMPAPI IAT){RESET}")

    # Milestone 93: 86 Known DLLs (d3dcompiler_47/xmllite/fltlib/fwpuclnt) + LANDMARK 101 API-Sets + Unmodified Retail C++23 4-DLL Utility + M93 8-Test Suite (Landmark 376 WDK!)
    unmod_m93_src = repo_root / "tools" / "unmod_m93_cxx23.cpp"
    if unmod_m93_src.exists():
        unmod_m93_out = system32 / "unmod_m93_cxx23.exe"
        cmd_um93 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m93_src), "-ld3dcompiler_47", "-lxmllite", "-lfltlib", "-lfwpuclnt", "-luuid", "-o", str(unmod_m93_out)
        ]
        run_command(cmd_um93, "unmod_m93_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_47+XMLLITE+FLTLIB+FWPUCLNT)")
        print(f"      {GREEN}Compiled unmod_m93_cxx23.exe ({unmod_m93_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_47+XMLLITE+FLTLIB+FWPUCLNT){RESET}")

    d3dc_implib = repo_root / "build" / "libd3dcompiler_47.a"
    xml_implib  = repo_root / "build" / "libxmllite.a"
    flt_implib  = repo_root / "build" / "libfltlib.a"
    wfp_implib  = repo_root / "build" / "libfwpuclnt.a"
    m93_src = repo_root / "tools" / "win32_m93_test.cpp"
    if (kernel32_implib.exists() and d3dc_implib.exists() and xml_implib.exists()
            and flt_implib.exists() and wfp_implib.exists() and m93_src.exists()):
        m93_out = system32 / "win32_m93_test.exe"
        cmd_m93 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m93_src),
            str(kernel32_implib), str(d3dc_implib), str(xml_implib), str(flt_implib), str(wfp_implib),
            "-o", str(m93_out)
        ]
        run_command(cmd_m93, "win32_m93_test.exe")
        print(f"      {GREEN}Compiled win32_m93_test.exe ({m93_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_47+XMLLITE+FLTLIB+FWPUCLNT IAT){RESET}")

    # Milestone 94: LANDMARK 90 Known DLLs (xaudio2_9/wldap32/odbc32/winusb) + 105 API-Sets + Unmodified Retail C++23 4-DLL Utility + M94 8-Test Suite (Landmark 384 WDK!)
    unmod_m94_src = repo_root / "tools" / "unmod_m94_cxx23.cpp"
    if unmod_m94_src.exists():
        unmod_m94_out = system32 / "unmod_m94_cxx23.exe"
        cmd_um94 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m94_src), "-lxaudio2_9", "-lwldap32", "-lodbc32", "-lwinusb", "-luuid", "-o", str(unmod_m94_out)
        ]
        run_command(cmd_um94, "unmod_m94_cxx23.exe (Unmodified Retail C++23 XAUDIO2_9+WLDAP32+ODBC32+WINUSB)")
        print(f"      {GREEN}Compiled unmod_m94_cxx23.exe ({unmod_m94_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 XAUDIO2_9+WLDAP32+ODBC32+WINUSB){RESET}")

    xa2_implib    = repo_root / "build" / "libxaudio2_9.a"
    wldap_implib  = repo_root / "build" / "libwldap32.a"
    odbc_implib   = repo_root / "build" / "libodbc32.a"
    winusb_implib = repo_root / "build" / "libwinusb.a"
    m94_src = repo_root / "tools" / "win32_m94_test.cpp"
    if (kernel32_implib.exists() and xa2_implib.exists() and wldap_implib.exists()
            and odbc_implib.exists() and winusb_implib.exists() and m94_src.exists()):
        m94_out = system32 / "win32_m94_test.exe"
        cmd_m94 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m94_src),
            str(kernel32_implib), str(xa2_implib), str(wldap_implib), str(odbc_implib), str(winusb_implib),
            "-o", str(m94_out)
        ]
        run_command(cmd_m94, "win32_m94_test.exe")
        print(f"      {GREEN}Compiled win32_m94_test.exe ({m94_out.stat().st_size:,} bytes, dynamic KERNEL32+XAUDIO2_9+WLDAP32+ODBC32+WINUSB IAT){RESET}")

    # Milestone 95: 94 Known DLLs (msacm32/glu32/d3d10/clfsw32) + 109 API-Sets + Unmodified Retail C++23 4-DLL Utility + M95 8-Test Suite (Landmark 392 WDK!)
    unmod_m95_src = repo_root / "tools" / "unmod_m95_cxx23.cpp"
    if unmod_m95_src.exists():
        unmod_m95_out = system32 / "unmod_m95_cxx23.exe"
        cmd_um95 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m95_src), "-lmsacm32", "-lglu32", "-ld3d10", "-lclfsw32", "-luuid", "-o", str(unmod_m95_out)
        ]
        run_command(cmd_um95, "unmod_m95_cxx23.exe (Unmodified Retail C++23 MSACM32+GLU32+D3D10+CLFSW32)")
        print(f"      {GREEN}Compiled unmod_m95_cxx23.exe ({unmod_m95_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 MSACM32+GLU32+D3D10+CLFSW32){RESET}")

    msacm_implib = repo_root / "build" / "libmsacm32.a"
    glu_implib   = repo_root / "build" / "libglu32.a"
    d3d10_implib = repo_root / "build" / "libd3d10.a"
    clfs_implib  = repo_root / "build" / "libclfsw32.a"
    m95_src = repo_root / "tools" / "win32_m95_test.cpp"
    if (kernel32_implib.exists() and msacm_implib.exists() and glu_implib.exists()
            and d3d10_implib.exists() and clfs_implib.exists() and m95_src.exists()):
        m95_out = system32 / "win32_m95_test.exe"
        cmd_m95 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m95_src),
            str(kernel32_implib), str(msacm_implib), str(glu_implib), str(d3d10_implib), str(clfs_implib),
            "-o", str(m95_out)
        ]
        run_command(cmd_m95, "win32_m95_test.exe")
        print(f"      {GREEN}Compiled win32_m95_test.exe ({m95_out.stat().st_size:,} bytes, dynamic KERNEL32+MSACM32+GLU32+D3D10+CLFSW32 IAT){RESET}")

    # Milestone 96: 98 Known DLLs (usp10/msvfw32/ntdsapi/lz32) + 113 API-Sets + Unmodified Retail C++23 4-DLL Utility + M96 8-Test Suite (LANDMARK 400 WDK!)
    unmod_m96_src = repo_root / "tools" / "unmod_m96_cxx23.cpp"
    if unmod_m96_src.exists():
        unmod_m96_out = system32 / "unmod_m96_cxx23.exe"
        cmd_um96 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m96_src), "-lusp10", "-lmsvfw32", "-lntdsapi", "-llz32", "-o", str(unmod_m96_out)
        ]
        run_command(cmd_um96, "unmod_m96_cxx23.exe (Unmodified Retail C++23 USP10+MSVFW32+NTDSAPI+LZ32)")
        print(f"      {GREEN}Compiled unmod_m96_cxx23.exe ({unmod_m96_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 USP10+MSVFW32+NTDSAPI+LZ32){RESET}")

    usp10_implib = repo_root / "build" / "libusp10.a"
    msvfw_implib = repo_root / "build" / "libmsvfw32.a"
    ntds_implib  = repo_root / "build" / "libntdsapi.a"
    lz32_implib  = repo_root / "build" / "liblz32.a"
    m96_src = repo_root / "tools" / "win32_m96_test.cpp"
    if (kernel32_implib.exists() and usp10_implib.exists() and msvfw_implib.exists()
            and ntds_implib.exists() and lz32_implib.exists() and m96_src.exists()):
        m96_out = system32 / "win32_m96_test.exe"
        cmd_m96 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m96_src),
            str(kernel32_implib), str(usp10_implib), str(msvfw_implib), str(ntds_implib), str(lz32_implib),
            "-o", str(m96_out)
        ]
        run_command(cmd_m96, "win32_m96_test.exe")
        print(f"      {GREEN}Compiled win32_m96_test.exe ({m96_out.stat().st_size:,} bytes, dynamic KERNEL32+USP10+MSVFW32+NTDSAPI+LZ32 IAT){RESET}")

    # Milestone 97: LANDMARK 102 Known DLLs (rstrtmgr 99th, slc 100th LANDMARK!, sfc 101st, sensapi 102nd) + 117 API-Sets + LANDMARK 408 WDK!
    unmod_m97_src = repo_root / "tools" / "unmod_m97_cxx23.cpp"
    if unmod_m97_src.exists():
        unmod_m97_out = system32 / "unmod_m97_cxx23.exe"
        cmd_um97 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m97_src), "-lrstrtmgr", "-lslc", "-lsfc", "-lsensapi", "-o", str(unmod_m97_out)
        ]
        run_command(cmd_um97, "unmod_m97_cxx23.exe (Unmodified Retail C++23 RSTRTMGR+SLC+SFC+SENSAPI)")
        print(f"      {GREEN}Compiled unmod_m97_cxx23.exe ({unmod_m97_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 RSTRTMGR+SLC+SFC+SENSAPI){RESET}")

    rm_implib   = repo_root / "build" / "librstrtmgr.a"
    slc_implib  = repo_root / "build" / "libslc.a"
    sfc_implib  = repo_root / "build" / "libsfc.a"
    sens_implib = repo_root / "build" / "libsensapi.a"
    ntdll_implib_m97 = repo_root / "build" / "libntdll.a"
    m97_src = repo_root / "tools" / "win32_m97_test.cpp"
    if (kernel32_implib.exists() and ntdll_implib_m97.exists() and rm_implib.exists()
            and slc_implib.exists() and sfc_implib.exists() and sens_implib.exists() and m97_src.exists()):
        m97_out = system32 / "win32_m97_test.exe"
        cmd_m97 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m97_src),
            str(kernel32_implib), str(ntdll_implib_m97),
            str(rm_implib), str(slc_implib), str(sfc_implib), str(sens_implib),
            "-o", str(m97_out)
        ]
        run_command(cmd_m97, "win32_m97_test.exe")
        print(f"      {GREEN}Compiled win32_m97_test.exe ({m97_out.stat().st_size:,} bytes, dynamic KERNEL32+NTDLL+RSTRTMGR+SLC+SFC+SENSAPI IAT){RESET}")

    # Milestone 98: 106 Known DLLs (esent/tdh/dxva2/windowscodecs) + 121 API-Sets + LANDMARK 416 WDK!
    unmod_m98_src = repo_root / "tools" / "unmod_m98_cxx23.cpp"
    if unmod_m98_src.exists():
        unmod_m98_out = system32 / "unmod_m98_cxx23.exe"
        cmd_um98 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m98_src), "-lesent", "-ltdh", "-ldxva2", "-lwindowscodecs", "-luuid", "-o", str(unmod_m98_out)
        ]
        run_command(cmd_um98, "unmod_m98_cxx23.exe (Unmodified Retail C++23 ESENT+TDH+DXVA2+WINDOWSCODECS)")
        print(f"      {GREEN}Compiled unmod_m98_cxx23.exe ({unmod_m98_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 ESENT+TDH+DXVA2+WINDOWSCODECS){RESET}")

    ese_implib  = repo_root / "build" / "libesent.a"
    tdh_implib  = repo_root / "build" / "libtdh.a"
    dxva_implib = repo_root / "build" / "libdxva2.a"
    wic_implib  = repo_root / "build" / "libwindowscodecs.a"
    m98_src = repo_root / "tools" / "win32_m98_test.cpp"
    if (kernel32_implib.exists() and ese_implib.exists() and tdh_implib.exists()
            and dxva_implib.exists() and wic_implib.exists() and m98_src.exists()):
        m98_out = system32 / "win32_m98_test.exe"
        cmd_m98 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m98_src),
            str(kernel32_implib), str(ese_implib), str(tdh_implib), str(dxva_implib), str(wic_implib),
            "-o", str(m98_out)
        ]
        run_command(cmd_m98, "win32_m98_test.exe")
        print(f"      {GREEN}Compiled win32_m98_test.exe ({m98_out.stat().st_size:,} bytes, dynamic KERNEL32+ESENT+TDH+DXVA2+WINDOWSCODECS IAT){RESET}")

    # Milestone 99: 110 Known DLLs (gdiplus/cryptui/t2embed/faultrep) + 125 API-Sets + LANDMARK 424 WDK!
    unmod_m99_src = repo_root / "tools" / "unmod_m99_cxx23.cpp"
    if unmod_m99_src.exists():
        unmod_m99_out = system32 / "unmod_m99_cxx23.exe"
        cmd_um99 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m99_src), "-lgdiplus", "-lcryptui", "-lt2embed", "-lfaultrep", "-o", str(unmod_m99_out)
        ]
        run_command(cmd_um99, "unmod_m99_cxx23.exe (Unmodified Retail C++23 GDIPLUS+CRYPTUI+T2EMBED+FAULTREP)")
        print(f"      {GREEN}Compiled unmod_m99_cxx23.exe ({unmod_m99_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 GDIPLUS+CRYPTUI+T2EMBED+FAULTREP){RESET}")

    gdip_implib = repo_root / "build" / "libgdiplus.a"
    cui_implib  = repo_root / "build" / "libcryptui.a"
    t2e_implib  = repo_root / "build" / "libt2embed.a"
    frep_implib = repo_root / "build" / "libfaultrep.a"
    ntdll_implib_m99 = repo_root / "build" / "libntdll.a"
    m99_src = repo_root / "tools" / "win32_m99_test.cpp"
    if (kernel32_implib.exists() and ntdll_implib_m99.exists() and gdip_implib.exists()
            and cui_implib.exists() and t2e_implib.exists() and frep_implib.exists() and m99_src.exists()):
        m99_out = system32 / "win32_m99_test.exe"
        cmd_m99 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m99_src),
            str(kernel32_implib), str(ntdll_implib_m99),
            str(gdip_implib), str(cui_implib), str(t2e_implib), str(frep_implib),
            "-o", str(m99_out)
        ]
        run_command(cmd_m99, "win32_m99_test.exe")
        print(f"      {GREEN}Compiled win32_m99_test.exe ({m99_out.stat().st_size:,} bytes, dynamic KERNEL32+NTDLL+GDIPLUS+CRYPTUI+T2EMBED+FAULTREP IAT){RESET}")

    # Milestone 100 CENTURY SEAL: 114 Known DLLs (oledlg/rtutils/mgmtapi/srclient) + 129 API-Sets + LANDMARK 432 WDK!
    unmod_m100_src = repo_root / "tools" / "unmod_m100_cxx23.cpp"
    if unmod_m100_src.exists():
        unmod_m100_out = system32 / "unmod_m100_cxx23.exe"
        cmd_um100 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m100_src), "-loledlg", "-lrtutils", "-lmgmtapi", "-lsrclient", "-luuid", "-o", str(unmod_m100_out)
        ]
        run_command(cmd_um100, "unmod_m100_cxx23.exe (Unmodified Retail C++23 OLEDLG+RTUTILS+MGMTAPI+SRCLIENT)")
        print(f"      {GREEN}Compiled unmod_m100_cxx23.exe ({unmod_m100_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 OLEDLG+RTUTILS+MGMTAPI+SRCLIENT){RESET}")

    oledlg_implib   = repo_root / "build" / "liboledlg.a"
    rtutils_implib  = repo_root / "build" / "librtutils.a"
    mgmtapi_implib  = repo_root / "build" / "libmgmtapi.a"
    srclient_implib = repo_root / "build" / "libsrclient.a"
    m100_src = repo_root / "tools" / "win32_m100_test.cpp"
    if (kernel32_implib.exists() and oledlg_implib.exists() and rtutils_implib.exists()
            and mgmtapi_implib.exists() and srclient_implib.exists() and m100_src.exists()):
        m100_out = system32 / "win32_m100_test.exe"
        cmd_m100 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m100_src),
            str(kernel32_implib), str(oledlg_implib), str(rtutils_implib),
            str(mgmtapi_implib), str(srclient_implib),
            "-o", str(m100_out)
        ]
        run_command(cmd_m100, "win32_m100_test.exe")
        print(f"      {GREEN}Compiled win32_m100_test.exe ({m100_out.stat().st_size:,} bytes, dynamic KERNEL32+OLEDLG+RTUTILS+MGMTAPI+SRCLIENT IAT){RESET}")

    # Milestone 101: 118 Known DLLs (tbs/wscapi/davclnt/cscapi) + 133 API-Sets + LANDMARK 440 WDK!
    unmod_m101_src = repo_root / "tools" / "unmod_m101_cxx23.cpp"
    if unmod_m101_src.exists():
        unmod_m101_out = system32 / "unmod_m101_cxx23.exe"
        cmd_um101 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m101_src), "-ltbs", "-lwscapi", "-ldavclnt", "-lcscapi", "-o", str(unmod_m101_out)
        ]
        run_command(cmd_um101, "unmod_m101_cxx23.exe (Unmodified Retail C++23 TBS+WSCAPI+DAVCLNT+CSCAPI)")
        print(f"      {GREEN}Compiled unmod_m101_cxx23.exe ({unmod_m101_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 TBS+WSCAPI+DAVCLNT+CSCAPI){RESET}")

    tbs_implib = repo_root / "build" / "libtbs.a"
    wsc_implib = repo_root / "build" / "libwscapi.a"
    dav_implib = repo_root / "build" / "libdavclnt.a"
    csc_implib = repo_root / "build" / "libcscapi.a"
    m101_src = repo_root / "tools" / "win32_m101_test.cpp"
    if (kernel32_implib.exists() and tbs_implib.exists() and wsc_implib.exists()
            and dav_implib.exists() and csc_implib.exists() and m101_src.exists()):
        m101_out = system32 / "win32_m101_test.exe"
        cmd_m101 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m101_src),
            str(kernel32_implib), str(tbs_implib), str(wsc_implib),
            str(dav_implib), str(csc_implib),
            "-o", str(m101_out)
        ]
        run_command(cmd_m101, "win32_m101_test.exe")
        print(f"      {GREEN}Compiled win32_m101_test.exe ({m101_out.stat().st_size:,} bytes, dynamic KERNEL32+TBS+WSCAPI+DAVCLNT+CSCAPI IAT){RESET}")

    # Milestone 102: LANDMARK 122 Known DLLs (newdev/loadperf #120!/odbccp32/prntvpt) + 137 API-Sets + LANDMARK 448 WDK!
    unmod_m102_src = repo_root / "tools" / "unmod_m102_cxx23.cpp"
    if unmod_m102_src.exists():
        unmod_m102_out = system32 / "unmod_m102_cxx23.exe"
        cmd_um102 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m102_src), "-lnewdev", "-lloadperf", "-lodbccp32", "-lprntvpt", "-o", str(unmod_m102_out)
        ]
        run_command(cmd_um102, "unmod_m102_cxx23.exe (Unmodified Retail C++23 NEWDEV+LOADPERF+ODBCCP32+PRNTVPT)")
        print(f"      {GREEN}Compiled unmod_m102_cxx23.exe ({unmod_m102_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 NEWDEV+LOADPERF+ODBCCP32+PRNTVPT){RESET}")

    newdev_implib   = repo_root / "build" / "libnewdev.a"
    loadperf_implib = repo_root / "build" / "libloadperf.a"
    odbccp_implib   = repo_root / "build" / "libodbccp32.a"
    prntvpt_implib  = repo_root / "build" / "libprntvpt.a"
    m102_src = repo_root / "tools" / "win32_m102_test.cpp"
    if (kernel32_implib.exists() and newdev_implib.exists() and loadperf_implib.exists()
            and odbccp_implib.exists() and prntvpt_implib.exists() and m102_src.exists()):
        m102_out = system32 / "win32_m102_test.exe"
        cmd_m102 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m102_src),
            str(kernel32_implib), str(newdev_implib), str(loadperf_implib),
            str(odbccp_implib), str(prntvpt_implib),
            "-o", str(m102_out)
        ]
        run_command(cmd_m102, "win32_m102_test.exe")
        print(f"      {GREEN}Compiled win32_m102_test.exe ({m102_out.stat().st_size:,} bytes, dynamic KERNEL32+NEWDEV+LOADPERF+ODBCCP32+PRNTVPT IAT){RESET}")

    # Milestone 103: 126 Known DLLs (msdmo/ddraw/dcomp/dciman32) + 141 API-Sets + LANDMARK 456 WDK!
    unmod_m103_src = repo_root / "tools" / "unmod_m103_cxx23.cpp"
    if unmod_m103_src.exists():
        unmod_m103_out = system32 / "unmod_m103_cxx23.exe"
        cmd_um103 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m103_src), "-lmsdmo", "-lddraw", "-ldcomp", "-ldciman32", "-luuid", "-o", str(unmod_m103_out)
        ]
        run_command(cmd_um103, "unmod_m103_cxx23.exe (Unmodified Retail C++23 MSDMO+DDRAW+DCOMP+DCIMAN32)")
        print(f"      {GREEN}Compiled unmod_m103_cxx23.exe ({unmod_m103_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 MSDMO+DDRAW+DCOMP+DCIMAN32){RESET}")

    msdmo_implib  = repo_root / "build" / "libmsdmo.a"
    ddraw_implib  = repo_root / "build" / "libddraw.a"
    dcomp_implib  = repo_root / "build" / "libdcomp.a"
    dciman_implib = repo_root / "build" / "libdciman32.a"
    m103_src = repo_root / "tools" / "win32_m103_test.cpp"
    if (kernel32_implib.exists() and msdmo_implib.exists() and ddraw_implib.exists()
            and dcomp_implib.exists() and dciman_implib.exists() and m103_src.exists()):
        m103_out = system32 / "win32_m103_test.exe"
        cmd_m103 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m103_src),
            str(kernel32_implib), str(msdmo_implib), str(ddraw_implib),
            str(dcomp_implib), str(dciman_implib),
            "-o", str(m103_out)
        ]
        run_command(cmd_m103, "win32_m103_test.exe")
        print(f"      {GREEN}Compiled win32_m103_test.exe ({m103_out.stat().st_size:,} bytes, dynamic KERNEL32+MSDMO+DDRAW+DCOMP+DCIMAN32 IAT){RESET}")

    # Milestone 104: LANDMARK 501/501 TESTS + 130 Known DLLs (hlink/icm32/txfw32/gpedit #130!) + 145 API-Sets + LANDMARK 464 WDK!
    unmod_m104_src = repo_root / "tools" / "unmod_m104_cxx23.cpp"
    if unmod_m104_src.exists():
        unmod_m104_out = system32 / "unmod_m104_cxx23.exe"
        cmd_um104 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m104_src), "-lhlink", "-licm32", "-ltxfw32", "-lgpedit", "-lole32", "-luuid", "-o", str(unmod_m104_out)
        ]
        run_command(cmd_um104, "unmod_m104_cxx23.exe (Unmodified Retail C++23 HLINK+ICM32+TXFW32+GPEDIT)")
        print(f"      {GREEN}Compiled unmod_m104_cxx23.exe ({unmod_m104_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 HLINK+ICM32+TXFW32+GPEDIT){RESET}")

    hlink_implib  = repo_root / "build" / "libhlink.a"
    icm32_implib  = repo_root / "build" / "libicm32.a"
    txfw32_implib = repo_root / "build" / "libtxfw32.a"
    gpedit_implib = repo_root / "build" / "libgpedit.a"
    ole32_implib_m104 = repo_root / "build" / "libole32.a"
    m104_src = repo_root / "tools" / "win32_m104_test.cpp"
    if (kernel32_implib.exists() and ole32_implib_m104.exists() and hlink_implib.exists() and icm32_implib.exists()
            and txfw32_implib.exists() and gpedit_implib.exists() and m104_src.exists()):
        m104_out = system32 / "win32_m104_test.exe"
        cmd_m104 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m104_src),
            str(kernel32_implib), str(ole32_implib_m104), str(hlink_implib), str(icm32_implib),
            str(txfw32_implib), str(gpedit_implib),
            "-o", str(m104_out)
        ]
        run_command(cmd_m104, "win32_m104_test.exe")
        print(f"      {GREEN}Compiled win32_m104_test.exe ({m104_out.stat().st_size:,} bytes, dynamic KERNEL32+OLE32+HLINK+ICM32+TXFW32+GPEDIT IAT){RESET}")

    # Milestone 105: 134 Known DLLs (avicap32/shfolder/url/rasdlg) + 0xFFxx Extended 16-Bit Handle Tags + 149 API-Sets + LANDMARK 472 WDK!
    unmod_m105_src = repo_root / "tools" / "unmod_m105_cxx23.cpp"
    if unmod_m105_src.exists():
        unmod_m105_out = system32 / "unmod_m105_cxx23.exe"
        cmd_um105 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m105_src), "-lavicap32", "-lshfolder", "-lurl", "-lrasdlg", "-o", str(unmod_m105_out)
        ]
        run_command(cmd_um105, "unmod_m105_cxx23.exe (Unmodified Retail C++23 AVICAP32+SHFOLDER+URL+RASDLG)")
        print(f"      {GREEN}Compiled unmod_m105_cxx23.exe ({unmod_m105_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 AVICAP32+SHFOLDER+URL+RASDLG){RESET}")

    avicap_implib   = repo_root / "build" / "libavicap32.a"
    shfolder_implib = repo_root / "build" / "libshfolder.a"
    url_implib      = repo_root / "build" / "liburl.a"
    rasdlg_implib   = repo_root / "build" / "librasdlg.a"
    ntdll_implib_m105 = repo_root / "build" / "libntdll.a"
    m105_src = repo_root / "tools" / "win32_m105_test.cpp"
    if (kernel32_implib.exists() and ntdll_implib_m105.exists() and avicap_implib.exists()
            and shfolder_implib.exists() and url_implib.exists() and rasdlg_implib.exists() and m105_src.exists()):
        m105_out = system32 / "win32_m105_test.exe"
        cmd_m105 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m105_src),
            str(kernel32_implib), str(ntdll_implib_m105), str(avicap_implib), str(shfolder_implib),
            str(url_implib), str(rasdlg_implib),
            "-o", str(m105_out)
        ]
        run_command(cmd_m105, "win32_m105_test.exe")
        print(f"      {GREEN}Compiled win32_m105_test.exe ({m105_out.stat().st_size:,} bytes, dynamic KERNEL32+NTDLL+AVICAP32+SHFOLDER+URL+RASDLG IAT){RESET}")

    # Milestone 106: 138 Known DLLs (scarddlg/mqrt/qwave/ndfapi) + LANDMARK 153 API-Sets (150+!) + LANDMARK 480 WDK!
    unmod_m106_src = repo_root / "tools" / "unmod_m106_cxx23.cpp"
    if unmod_m106_src.exists():
        unmod_m106_out = system32 / "unmod_m106_cxx23.exe"
        cmd_um106 = [
            cxx, "-std=c++23", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m106_src), "-lscarddlg", "-lmqrt", "-lqwave", "-lndfapi", "-o", str(unmod_m106_out)
        ]
        run_command(cmd_um106, "unmod_m106_cxx23.exe (Unmodified Retail C++23 SCARDDLG+MQRT+QWAVE+NDFAPI)")
        print(f"      {GREEN}Compiled unmod_m106_cxx23.exe ({unmod_m106_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 SCARDDLG+MQRT+QWAVE+NDFAPI){RESET}")

    scarddlg_implib = repo_root / "build" / "libscarddlg.a"
    mqrt_implib     = repo_root / "build" / "libmqrt.a"
    qwave_implib    = repo_root / "build" / "libqwave.a"
    ndfapi_implib   = repo_root / "build" / "libndfapi.a"
    m106_src = repo_root / "tools" / "win32_m106_test.cpp"
    if (kernel32_implib.exists() and scarddlg_implib.exists() and mqrt_implib.exists()
            and qwave_implib.exists() and ndfapi_implib.exists() and m106_src.exists()):
        m106_out = system32 / "win32_m106_test.exe"
        cmd_m106 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m106_src),
            str(kernel32_implib), str(scarddlg_implib), str(mqrt_implib),
            str(qwave_implib), str(ndfapi_implib),
            "-o", str(m106_out)
        ]
        run_command(cmd_m106, "win32_m106_test.exe")
        print(f"      {GREEN}Compiled win32_m106_test.exe ({m106_out.stat().st_size:,} bytes, dynamic KERNEL32+SCARDDLG+MQRT+QWAVE+NDFAPI IAT){RESET}")

    # Milestone 107: LANDMARK 142 Known DLLs (140+! aclui/activeds/clusapi/traffic) + 157 API-Sets + LANDMARK 488 WDK!
    unmod_m107_src = repo_root / "tools" / "unmod_m107_cxx23.cpp"
    if unmod_m107_src.exists():
        unmod_m107_out = system32 / "unmod_m107_cxx23.exe"
        cmd_um107 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m107_src), "-laclui", "-lactiveds", "-lclusapi", "-ltraffic", "-luuid", "-o", str(unmod_m107_out)
        ]
        run_command(cmd_um107, "unmod_m107_cxx23.exe (Unmodified Retail C++23 ACLUI+ACTIVEDS+CLUSAPI+TRAFFIC)")
        print(f"      {GREEN}Compiled unmod_m107_cxx23.exe ({unmod_m107_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 ACLUI+ACTIVEDS+CLUSAPI+TRAFFIC){RESET}")

    aclui_implib    = repo_root / "build" / "libaclui.a"
    activeds_implib = repo_root / "build" / "libactiveds.a"
    clusapi_implib  = repo_root / "build" / "libclusapi.a"
    traffic_implib  = repo_root / "build" / "libtraffic.a"
    m107_src = repo_root / "tools" / "win32_m107_test.cpp"
    if (kernel32_implib.exists() and aclui_implib.exists() and activeds_implib.exists()
            and clusapi_implib.exists() and traffic_implib.exists() and m107_src.exists()):
        m107_out = system32 / "win32_m107_test.exe"
        cmd_m107 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m107_src),
            str(kernel32_implib), str(aclui_implib), str(activeds_implib),
            str(clusapi_implib), str(traffic_implib),
            "-o", str(m107_out)
        ]
        run_command(cmd_m107, "win32_m107_test.exe")
        print(f"      {GREEN}Compiled win32_m107_test.exe ({m107_out.stat().st_size:,} bytes, dynamic KERNEL32+ACLUI+ACTIVEDS+CLUSAPI+TRAFFIC IAT){RESET}")

    # Milestone 108: 146 Known DLLs (webservices/compstui/wsock32/mfreadwrite) + 161 API-Sets + LANDMARK 496 WDK!
    unmod_m108_src = repo_root / "tools" / "unmod_m108_cxx23.cpp"
    if unmod_m108_src.exists():
        unmod_m108_out = system32 / "unmod_m108_cxx23.exe"
        cmd_um108 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m108_src), "-lwebservices", "-lcompstui", "-lwsock32", "-lmfreadwrite", "-o", str(unmod_m108_out)
        ]
        run_command(cmd_um108, "unmod_m108_cxx23.exe (Unmodified Retail C++23 WEBSERVICES+COMPSTUI+WSOCK32+MFREADWRITE)")
        print(f"      {GREEN}Compiled unmod_m108_cxx23.exe ({unmod_m108_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 WEBSERVICES+COMPSTUI+WSOCK32+MFREADWRITE){RESET}")

    webservices_implib = repo_root / "build" / "libwebservices.a"
    compstui_implib    = repo_root / "build" / "libcompstui.a"
    wsock32_implib     = repo_root / "build" / "libwsock32.a"
    mfreadwrite_implib = repo_root / "build" / "libmfreadwrite.a"
    m108_src = repo_root / "tools" / "win32_m108_test.cpp"
    if (kernel32_implib.exists() and webservices_implib.exists() and compstui_implib.exists()
            and wsock32_implib.exists() and mfreadwrite_implib.exists() and m108_src.exists()):
        m108_out = system32 / "win32_m108_test.exe"
        cmd_m108 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m108_src),
            str(kernel32_implib), str(webservices_implib), str(compstui_implib),
            str(wsock32_implib), str(mfreadwrite_implib),
            "-o", str(m108_out)
        ]
        run_command(cmd_m108, "win32_m108_test.exe")
        print(f"      {GREEN}Compiled win32_m108_test.exe ({m108_out.stat().st_size:,} bytes, dynamic KERNEL32+WEBSERVICES+COMPSTUI+WSOCK32+MFREADWRITE IAT){RESET}")

    # Milestone 109 DOUBLE LANDMARK: 150 Known DLLs (wdsclientapi/evr/p2p/schannel#150!) + 165 API-Sets + LANDMARK 504 WDK (500+!)
    unmod_m109_src = repo_root / "tools" / "unmod_m109_cxx23.cpp"
    if unmod_m109_src.exists():
        unmod_m109_out = system32 / "unmod_m109_cxx23.exe"
        cmd_um109 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m109_src), "-lwdsclientapi", "-levr", "-lp2p", "-lschannel", "-luuid", "-o", str(unmod_m109_out)
        ]
        run_command(cmd_um109, "unmod_m109_cxx23.exe (Unmodified Retail C++23 WDSCLIENTAPI+EVR+P2P+SCHANNEL)")
        print(f"      {GREEN}Compiled unmod_m109_cxx23.exe ({unmod_m109_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 WDSCLIENTAPI+EVR+P2P+SCHANNEL){RESET}")

    wdsclientapi_implib = repo_root / "build" / "libwdsclientapi.a"
    evr_implib          = repo_root / "build" / "libevr.a"
    p2p_implib          = repo_root / "build" / "libp2p.a"
    schannel_implib     = repo_root / "build" / "libschannel.a"
    m109_src = repo_root / "tools" / "win32_m109_test.cpp"
    if (kernel32_implib.exists() and wdsclientapi_implib.exists() and evr_implib.exists()
            and p2p_implib.exists() and schannel_implib.exists() and m109_src.exists()):
        m109_out = system32 / "win32_m109_test.exe"
        cmd_m109 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m109_src),
            str(kernel32_implib), str(wdsclientapi_implib), str(evr_implib),
            str(p2p_implib), str(schannel_implib),
            "-o", str(m109_out)
        ]
        run_command(cmd_m109, "win32_m109_test.exe")
        print(f"      {GREEN}Compiled win32_m109_test.exe ({m109_out.stat().st_size:,} bytes, dynamic KERNEL32+WDSCLIENTAPI+EVR+P2P+SCHANNEL IAT){RESET}")

    # Milestone 110 LANDMARK 512 WDK (2^9!): 154 Known DLLs (mf/ntlanman/sti/samlib) + 169 API-Sets + LANDMARK 512 WDK
    unmod_m110_src = repo_root / "tools" / "unmod_m110_cxx23.cpp"
    if unmod_m110_src.exists():
        unmod_m110_out = system32 / "unmod_m110_cxx23.exe"
        cmd_um110 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m110_src), "-lmf", "-lntlanman", "-lsti", "-lsamlib", "-luuid", "-o", str(unmod_m110_out)
        ]
        run_command(cmd_um110, "unmod_m110_cxx23.exe (Unmodified Retail C++23 MF+NTLANMAN+STI+SAMLIB)")
        print(f"      {GREEN}Compiled unmod_m110_cxx23.exe ({unmod_m110_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 MF+NTLANMAN+STI+SAMLIB){RESET}")

    mf_implib       = repo_root / "build" / "libmf.a"
    ntlanman_implib = repo_root / "build" / "libntlanman.a"
    sti_implib      = repo_root / "build" / "libsti.a"
    samlib_implib   = repo_root / "build" / "libsamlib.a"
    m110_src = repo_root / "tools" / "win32_m110_test.cpp"
    if (kernel32_implib.exists() and mf_implib.exists() and ntlanman_implib.exists()
            and sti_implib.exists() and samlib_implib.exists() and m110_src.exists()):
        m110_out = system32 / "win32_m110_test.exe"
        cmd_m110 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m110_src),
            str(kernel32_implib), str(mf_implib), str(ntlanman_implib),
            str(sti_implib), str(samlib_implib),
            "-o", str(m110_out)
        ]
        run_command(cmd_m110, "win32_m110_test.exe")
        print(f"      {GREEN}Compiled win32_m110_test.exe ({m110_out.stat().st_size:,} bytes, dynamic KERNEL32+MF+NTLANMAN+STI+SAMLIB IAT){RESET}")

    # Milestone 111: 158 Known DLLs (p2pgraph/mprapi/dpapi/dhcpcsvc6) + 173 API-Sets + LANDMARK 520 WDK
    unmod_m111_src = repo_root / "tools" / "unmod_m111_cxx23.cpp"
    if unmod_m111_src.exists():
        unmod_m111_out = system32 / "unmod_m111_cxx23.exe"
        cmd_um111 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m111_src), "-lp2pgraph", "-lmprapi", "-ldpapi", "-ldhcpcsvc6", "-o", str(unmod_m111_out)
        ]
        run_command(cmd_um111, "unmod_m111_cxx23.exe (Unmodified Retail C++23 P2PGRAPH+MPRAPI+DPAPI+DHCPCSVC6)")
        print(f"      {GREEN}Compiled unmod_m111_cxx23.exe ({unmod_m111_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 P2PGRAPH+MPRAPI+DPAPI+DHCPCSVC6){RESET}")

    p2pgraph_implib  = repo_root / "build" / "libp2pgraph.a"
    mprapi_implib    = repo_root / "build" / "libmprapi.a"
    dpapi_implib     = repo_root / "build" / "libdpapi.a"
    dhcpcsvc6_implib = repo_root / "build" / "libdhcpcsvc6.a"
    m111_src = repo_root / "tools" / "win32_m111_test.cpp"
    if (kernel32_implib.exists() and p2pgraph_implib.exists() and mprapi_implib.exists()
            and dpapi_implib.exists() and dhcpcsvc6_implib.exists() and m111_src.exists()):
        m111_out = system32 / "win32_m111_test.exe"
        cmd_m111 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m111_src),
            str(kernel32_implib), str(p2pgraph_implib), str(mprapi_implib),
            str(dpapi_implib), str(dhcpcsvc6_implib),
            "-o", str(m111_out)
        ]
        run_command(cmd_m111, "win32_m111_test.exe")
        print(f"      {GREEN}Compiled win32_m111_test.exe ({m111_out.stat().st_size:,} bytes, dynamic KERNEL32+P2PGRAPH+MPRAPI+DPAPI+DHCPCSVC6 IAT){RESET}")

    # Milestone 112 LANDMARK 162 DLLs (160+!): ksuser/dbgeng#160!/avifil32/rpcns4 + 177 API-Sets + LANDMARK 528 WDK
    unmod_m112_src = repo_root / "tools" / "unmod_m112_cxx23.cpp"
    if unmod_m112_src.exists():
        unmod_m112_out = system32 / "unmod_m112_cxx23.exe"
        cmd_um112 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m112_src), "-lksuser", "-ldbgeng", "-lavifil32", "-lrpcns4", "-luuid", "-o", str(unmod_m112_out)
        ]
        run_command(cmd_um112, "unmod_m112_cxx23.exe (Unmodified Retail C++23 KSUSER+DBGENG#160+AVIFIL32+RPCNS4)")
        print(f"      {GREEN}Compiled unmod_m112_cxx23.exe ({unmod_m112_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 KSUSER+DBGENG#160+AVIFIL32+RPCNS4){RESET}")

    ksuser_implib   = repo_root / "build" / "libksuser.a"
    dbgeng_implib   = repo_root / "build" / "libdbgeng.a"
    avifil32_implib = repo_root / "build" / "libavifil32.a"
    rpcns4_implib   = repo_root / "build" / "librpcns4.a"
    m112_src = repo_root / "tools" / "win32_m112_test.cpp"
    if (kernel32_implib.exists() and ksuser_implib.exists() and dbgeng_implib.exists()
            and avifil32_implib.exists() and rpcns4_implib.exists() and m112_src.exists()):
        m112_out = system32 / "win32_m112_test.exe"
        cmd_m112 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m112_src),
            str(kernel32_implib), str(ksuser_implib), str(dbgeng_implib),
            str(avifil32_implib), str(rpcns4_implib),
            "-o", str(m112_out)
        ]
        run_command(cmd_m112, "win32_m112_test.exe")
        print(f"      {GREEN}Compiled win32_m112_test.exe ({m112_out.stat().st_size:,} bytes, dynamic KERNEL32+KSUSER+DBGENG+AVIFIL32+RPCNS4 IAT){RESET}")

    # Milestone 113: 166 Known DLLs (rtm/mspatcha/mapi32/xinput9_1_0) + 181 API-Sets + LANDMARK 536 WDK
    unmod_m113_src = repo_root / "tools" / "unmod_m113_cxx23.cpp"
    if unmod_m113_src.exists():
        unmod_m113_out = system32 / "unmod_m113_cxx23.exe"
        cmd_um113 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m113_src), "-lrtm", "-lmspatcha", "-lmapi32", "-lxinput9_1_0", "-o", str(unmod_m113_out)
        ]
        run_command(cmd_um113, "unmod_m113_cxx23.exe (Unmodified Retail C++23 RTM+MSPATCHA+MAPI32+XINPUT9_1_0)")
        print(f"      {GREEN}Compiled unmod_m113_cxx23.exe ({unmod_m113_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 RTM+MSPATCHA+MAPI32+XINPUT9_1_0){RESET}")

    rtm_implib         = repo_root / "build" / "librtm.a"
    mspatcha_implib    = repo_root / "build" / "libmspatcha.a"
    mapi32_implib      = repo_root / "build" / "libmapi32.a"
    xinput9_1_0_implib = repo_root / "build" / "libxinput9_1_0.a"
    m113_src = repo_root / "tools" / "win32_m113_test.cpp"
    if (kernel32_implib.exists() and rtm_implib.exists() and mspatcha_implib.exists()
            and mapi32_implib.exists() and xinput9_1_0_implib.exists() and m113_src.exists()):
        m113_out = system32 / "win32_m113_test.exe"
        cmd_m113 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m113_src),
            str(kernel32_implib), str(rtm_implib), str(mspatcha_implib),
            str(mapi32_implib), str(xinput9_1_0_implib),
            "-o", str(m113_out)
        ]
        run_command(cmd_m113, "win32_m113_test.exe")
        print(f"      {GREEN}Compiled win32_m113_test.exe ({m113_out.stat().st_size:,} bytes, dynamic KERNEL32+RTM+MSPATCHA+MAPI32+XINPUT9_1_0 IAT){RESET}")

    # Milestone 114 LANDMARK 170 DLLs: xaudio2_8/d3dcompiler_43/xinput1_3/sspicli#170! + 185 API-Sets + LANDMARK 544 WDK
    unmod_m114_src = repo_root / "tools" / "unmod_m114_cxx23.cpp"
    if unmod_m114_src.exists():
        unmod_m114_out = system32 / "unmod_m114_cxx23.exe"
        cmd_um114 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m114_src), "-lxaudio2_8", "-ld3dcompiler_43", "-lxinput1_3", "-lsspicli", "-luuid", "-o", str(unmod_m114_out)
        ]
        run_command(cmd_um114, "unmod_m114_cxx23.exe (Unmodified Retail C++23 XAUDIO2_8+D3DCOMPILER_43+XINPUT1_3+SSPICLI#170)")
        print(f"      {GREEN}Compiled unmod_m114_cxx23.exe ({unmod_m114_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 XAUDIO2_8+D3DCOMPILER_43+XINPUT1_3+SSPICLI#170){RESET}")

    xaudio2_8_implib      = repo_root / "build" / "libxaudio2_8.a"
    d3dcompiler_43_implib = repo_root / "build" / "libd3dcompiler_43.a"
    xinput1_3_implib      = repo_root / "build" / "libxinput1_3.a"
    sspicli_implib        = repo_root / "build" / "libsspicli.a"
    m114_src = repo_root / "tools" / "win32_m114_test.cpp"
    if (kernel32_implib.exists() and xaudio2_8_implib.exists() and d3dcompiler_43_implib.exists()
            and xinput1_3_implib.exists() and sspicli_implib.exists() and m114_src.exists()):
        m114_out = system32 / "win32_m114_test.exe"
        cmd_m114 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m114_src),
            str(kernel32_implib), str(xaudio2_8_implib), str(d3dcompiler_43_implib),
            str(xinput1_3_implib), str(sspicli_implib),
            "-o", str(m114_out)
        ]
        run_command(cmd_m114, "win32_m114_test.exe")
        print(f"      {GREEN}Compiled win32_m114_test.exe ({m114_out.stat().st_size:,} bytes, dynamic KERNEL32+XAUDIO2_8+D3DCOMPILER_43+XINPUT1_3+SSPICLI IAT){RESET}")

    # Milestone 115: mi/uiautomationcore/dinput/quartz (174 DLLs) + 189 API-Sets + LANDMARK 552 WDK
    unmod_m115_src = repo_root / "tools" / "unmod_m115_cxx23.cpp"
    if unmod_m115_src.exists():
        unmod_m115_out = system32 / "unmod_m115_cxx23.exe"
        cmd_um115 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m115_src), "-lmi", "-luiautomationcore", "-ldinput", "-lquartz", "-ldxguid", "-lole32", "-luuid", "-o", str(unmod_m115_out)
        ]
        run_command(cmd_um115, "unmod_m115_cxx23.exe (Unmodified Retail C++23 MI+UIAUTOMATIONCORE+DINPUT+QUARTZ)")
        print(f"      {GREEN}Compiled unmod_m115_cxx23.exe ({unmod_m115_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 MI+UIAUTOMATIONCORE+DINPUT+QUARTZ){RESET}")

    mi_implib     = repo_root / "build" / "libmi.a"
    uia_implib    = repo_root / "build" / "libuiautomationcore.a"
    dinput_implib = repo_root / "build" / "libdinput.a"
    quartz_implib = repo_root / "build" / "libquartz.a"
    m115_src = repo_root / "tools" / "win32_m115_test.cpp"
    if (kernel32_implib.exists() and mi_implib.exists() and uia_implib.exists()
            and dinput_implib.exists() and quartz_implib.exists() and m115_src.exists()):
        m115_out = system32 / "win32_m115_test.exe"
        cmd_m115 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m115_src),
            str(kernel32_implib), str(mi_implib), str(uia_implib),
            str(dinput_implib), str(quartz_implib),
            "-o", str(m115_out)
        ]
        run_command(cmd_m115, "win32_m115_test.exe")
        print(f"      {GREEN}Compiled win32_m115_test.exe ({m115_out.stat().st_size:,} bytes, dynamic KERNEL32+MI+UIAUTOMATIONCORE+DINPUT+QUARTZ IAT){RESET}")

    # Milestone 116: d3dxof/cryptsp/d3dcompiler_46/xinput1_2 (178 DLLs) + 193 API-Sets + LANDMARK 560 WDK
    unmod_m116_src = repo_root / "tools" / "unmod_m116_cxx23.cpp"
    if unmod_m116_src.exists():
        unmod_m116_out = system32 / "unmod_m116_cxx23.exe"
        cmd_um116 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m116_src), "-ld3dxof", "-lcryptsp", "-ld3dcompiler_46", "-lxinput1_2", "-lole32", "-luuid", "-o", str(unmod_m116_out)
        ]
        run_command(cmd_um116, "unmod_m116_cxx23.exe (Unmodified Retail C++23 D3DXOF+CRYPTSP+D3DCOMPILER_46+XINPUT1_2)")
        print(f"      {GREEN}Compiled unmod_m116_cxx23.exe ({unmod_m116_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DXOF+CRYPTSP+D3DCOMPILER_46+XINPUT1_2){RESET}")

    d3dxof_implib  = repo_root / "build" / "libd3dxof.a"
    cryptsp_implib = repo_root / "build" / "libcryptsp.a"
    d3dc46_implib  = repo_root / "build" / "libd3dcompiler_46.a"
    xi2_implib     = repo_root / "build" / "libxinput1_2.a"
    m116_src = repo_root / "tools" / "win32_m116_test.cpp"
    if (kernel32_implib.exists() and d3dxof_implib.exists() and cryptsp_implib.exists()
            and d3dc46_implib.exists() and xi2_implib.exists() and m116_src.exists()):
        m116_out = system32 / "win32_m116_test.exe"
        cmd_m116 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m116_src),
            str(kernel32_implib), str(d3dxof_implib), str(cryptsp_implib),
            str(d3dc46_implib), str(xi2_implib),
            "-o", str(m116_out)
        ]
        run_command(cmd_m116, "win32_m116_test.exe")
        print(f"      {GREEN}Compiled win32_m116_test.exe ({m116_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DXOF+CRYPTSP+D3DCOMPILER_46+XINPUT1_2 IAT){RESET}")

    # Milestone 117 DOUBLE LANDMARK: d3dcompiler_42/xinput1_1#180/sfc_os/mscat32 (182 DLLs) + 197 API-Sets + LANDMARK 568 WDK + 605/605 LIVE TESTS!
    unmod_m117_src = repo_root / "tools" / "unmod_m117_cxx23.cpp"
    if unmod_m117_src.exists():
        unmod_m117_out = system32 / "unmod_m117_cxx23.exe"
        cmd_um117 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m117_src), "-ld3dcompiler_42", "-lxinput1_1", "-lsfc_os", "-lmscat32", "-luuid", "-o", str(unmod_m117_out)
        ]
        run_command(cmd_um117, "unmod_m117_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_42+XINPUT1_1+SFC_OS+MSCAT32)")
        print(f"      {GREEN}Compiled unmod_m117_cxx23.exe ({unmod_m117_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_42+XINPUT1_1+SFC_OS+MSCAT32){RESET}")

    d3dc42_implib  = repo_root / "build" / "libd3dcompiler_42.a"
    xi1_implib     = repo_root / "build" / "libxinput1_1.a"
    sfcos_implib   = repo_root / "build" / "libsfc_os.a"
    mscat32_implib = repo_root / "build" / "libmscat32.a"
    m117_src = repo_root / "tools" / "win32_m117_test.cpp"
    if (kernel32_implib.exists() and d3dc42_implib.exists() and xi1_implib.exists()
            and sfcos_implib.exists() and mscat32_implib.exists() and m117_src.exists()):
        m117_out = system32 / "win32_m117_test.exe"
        cmd_m117 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m117_src),
            str(kernel32_implib), str(d3dc42_implib), str(xi1_implib),
            str(sfcos_implib), str(mscat32_implib),
            "-o", str(m117_out)
        ]
        run_command(cmd_m117, "win32_m117_test.exe")
        print(f"      {GREEN}Compiled win32_m117_test.exe ({m117_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_42+XINPUT1_1+SFC_OS+MSCAT32 IAT){RESET}")

    # Milestone 118 LANDMARK: 201 API-Sets (200+!) + 186 DLLs (d3dcompiler_41/dpnet/ntdsbcli/wmi) + LANDMARK 576 WDK + 613/613!
    unmod_m118_src = repo_root / "tools" / "unmod_m118_cxx23.cpp"
    if unmod_m118_src.exists():
        unmod_m118_out = system32 / "unmod_m118_cxx23.exe"
        cmd_um118 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m118_src), "-ld3dcompiler_41", "-ldpnet", "-lntdsbcli", "-lwmi", "-luuid", "-o", str(unmod_m118_out)
        ]
        run_command(cmd_um118, "unmod_m118_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_41+DPNET+NTDSBCLI+WMI)")
        print(f"      {GREEN}Compiled unmod_m118_cxx23.exe ({unmod_m118_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_41+DPNET+NTDSBCLI+WMI){RESET}")

    d3dc41_implib   = repo_root / "build" / "libd3dcompiler_41.a"
    dpnet_implib    = repo_root / "build" / "libdpnet.a"
    ntdsbcli_implib = repo_root / "build" / "libntdsbcli.a"
    wmi_implib      = repo_root / "build" / "libwmi.a"
    m118_src = repo_root / "tools" / "win32_m118_test.cpp"
    if (kernel32_implib.exists() and d3dc41_implib.exists() and dpnet_implib.exists()
            and ntdsbcli_implib.exists() and wmi_implib.exists() and m118_src.exists()):
        m118_out = system32 / "win32_m118_test.exe"
        cmd_m118 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m118_src),
            str(kernel32_implib), str(d3dc41_implib), str(dpnet_implib),
            str(ntdsbcli_implib), str(wmi_implib),
            "-o", str(m118_out)
        ]
        run_command(cmd_m118, "win32_m118_test.exe")
        print(f"      {GREEN}Compiled win32_m118_test.exe ({m118_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_41+DPNET+NTDSBCLI+WMI IAT){RESET}")

    # Milestone 119 LANDMARK: #190 Known DLLs (d3dcompiler_40/dsuiext/riched20/odbcbcp) + 205 API-Sets + LANDMARK 584 WDK + 621/621!
    unmod_m119_src = repo_root / "tools" / "unmod_m119_cxx23.cpp"
    if unmod_m119_src.exists():
        unmod_m119_out = system32 / "unmod_m119_cxx23.exe"
        cmd_um119 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m119_src), "-ld3dcompiler_40", "-ldsuiext", "-lriched20", "-lodbcbcp", "-luuid", "-o", str(unmod_m119_out)
        ]
        run_command(cmd_um119, "unmod_m119_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_40+DSUIEXT+RICHED20+ODBCBCP)")
        print(f"      {GREEN}Compiled unmod_m119_cxx23.exe ({unmod_m119_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_40+DSUIEXT+RICHED20+ODBCBCP){RESET}")

    d3dc40_implib   = repo_root / "build" / "libd3dcompiler_40.a"
    dsuiext_implib  = repo_root / "build" / "libdsuiext.a"
    riched20_implib = repo_root / "build" / "libriched20.a"
    odbcbcp_implib  = repo_root / "build" / "libodbcbcp.a"
    m119_src = repo_root / "tools" / "win32_m119_test.cpp"
    if (kernel32_implib.exists() and d3dc40_implib.exists() and dsuiext_implib.exists()
            and riched20_implib.exists() and odbcbcp_implib.exists() and m119_src.exists()):
        m119_out = system32 / "win32_m119_test.exe"
        cmd_m119 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m119_src),
            str(kernel32_implib), str(d3dc40_implib), str(dsuiext_implib),
            str(riched20_implib), str(odbcbcp_implib),
            "-o", str(m119_out)
        ]
        run_command(cmd_m119, "win32_m119_test.exe")
        print(f"      {GREEN}Compiled win32_m119_test.exe ({m119_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_40+DSUIEXT+RICHED20+ODBCBCP IAT){RESET}")

    # Milestone 120: 194 Known DLLs (d3dcompiler_39/icmp/vssapi/iprop) + 209 API-Sets + LANDMARK 592 WDK + 629/629!
    unmod_m120_src = repo_root / "tools" / "unmod_m120_cxx23.cpp"
    if unmod_m120_src.exists():
        unmod_m120_out = system32 / "unmod_m120_cxx23.exe"
        cmd_um120 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m120_src), "-ld3dcompiler_39", "-licmp", "-lvssapi", "-liprop", "-luuid", "-o", str(unmod_m120_out)
        ]
        run_command(cmd_um120, "unmod_m120_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_39+ICMP+VSSAPI+IPROP)")
        print(f"      {GREEN}Compiled unmod_m120_cxx23.exe ({unmod_m120_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_39+ICMP+VSSAPI+IPROP){RESET}")

    d3dc39_implib = repo_root / "build" / "libd3dcompiler_39.a"
    icmp_implib   = repo_root / "build" / "libicmp.a"
    vssapi_implib = repo_root / "build" / "libvssapi.a"
    iprop_implib  = repo_root / "build" / "libiprop.a"
    m120_src = repo_root / "tools" / "win32_m120_test.cpp"
    if (kernel32_implib.exists() and d3dc39_implib.exists() and icmp_implib.exists()
            and vssapi_implib.exists() and iprop_implib.exists() and m120_src.exists()):
        m120_out = system32 / "win32_m120_test.exe"
        cmd_m120 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m120_src),
            str(kernel32_implib), str(d3dc39_implib), str(icmp_implib),
            str(vssapi_implib), str(iprop_implib),
            "-o", str(m120_out)
        ]
        run_command(cmd_m120, "win32_m120_test.exe")
        print(f"      {GREEN}Compiled win32_m120_test.exe ({m120_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_39+ICMP+VSSAPI+IPROP IAT){RESET}")

    # Milestone 121 MEGA LANDMARK: #600 UNIQUE WDK EXPORTS!! | 198 Known DLLs (d3dcompiler_38/d3dx9_43/pstorec/msftedit) | 213 API-Sets | 637/637!
    unmod_m121_src = repo_root / "tools" / "unmod_m121_cxx23.cpp"
    if unmod_m121_src.exists():
        unmod_m121_out = system32 / "unmod_m121_cxx23.exe"
        cmd_um121 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m121_src), "-ld3dcompiler_38", "-ld3dx9_43", "-lpstorec", "-lmsftedit", "-luuid", "-o", str(unmod_m121_out)
        ]
        run_command(cmd_um121, "unmod_m121_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_38+D3DX9_43+PSTOREC+MSFTEDIT)")
        print(f"      {GREEN}Compiled unmod_m121_cxx23.exe ({unmod_m121_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_38+D3DX9_43+PSTOREC+MSFTEDIT){RESET}")

    d3dc38_implib   = repo_root / "build" / "libd3dcompiler_38.a"
    d3dx9_implib    = repo_root / "build" / "libd3dx9_43.a"
    pstorec_implib  = repo_root / "build" / "libpstorec.a"
    msftedit_implib = repo_root / "build" / "libmsftedit.a"
    m121_src = repo_root / "tools" / "win32_m121_test.cpp"
    if (kernel32_implib.exists() and d3dc38_implib.exists() and d3dx9_implib.exists()
            and pstorec_implib.exists() and msftedit_implib.exists() and m121_src.exists()):
        m121_out = system32 / "win32_m121_test.exe"
        cmd_m121 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m121_src),
            str(kernel32_implib), str(d3dc38_implib), str(d3dx9_implib),
            str(pstorec_implib), str(msftedit_implib),
            "-o", str(m121_out)
        ]
        run_command(cmd_m121, "win32_m121_test.exe")
        print(f"      {GREEN}Compiled win32_m121_test.exe ({m121_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_38+D3DX9_43+PSTOREC+MSFTEDIT IAT){RESET}")

    # Milestone 122 DOUBLE-CENTURY LANDMARK: #200+ Known DLLs -> 202 DLLs!! | 217 API-Sets | 608 WDK | 645/645!
    unmod_m122_src = repo_root / "tools" / "unmod_m122_cxx23.cpp"
    if unmod_m122_src.exists():
        unmod_m122_out = system32 / "unmod_m122_cxx23.exe"
        cmd_um122 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m122_src), "-ld3dcompiler_37", "-ld3dx9_42", "-lcomputecore", "-lcomputenetwork", "-luuid", "-o", str(unmod_m122_out)
        ]
        run_command(cmd_um122, "unmod_m122_cxx23.exe (Unmodified Retail C++23 D3DCOMPILER_37+D3DX9_42+COMPUTECORE+COMPUTENETWORK)")
        print(f"      {GREEN}Compiled unmod_m122_cxx23.exe ({unmod_m122_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DCOMPILER_37+D3DX9_42+COMPUTECORE+COMPUTENETWORK){RESET}")

    d3dc37_implib         = repo_root / "build" / "libd3dcompiler_37.a"
    d3dx942_implib        = repo_root / "build" / "libd3dx9_42.a"
    computecore_implib    = repo_root / "build" / "libcomputecore.a"
    computenetwork_implib = repo_root / "build" / "libcomputenetwork.a"
    m122_src = repo_root / "tools" / "win32_m122_test.cpp"
    if (kernel32_implib.exists() and d3dc37_implib.exists() and d3dx942_implib.exists()
            and computecore_implib.exists() and computenetwork_implib.exists() and m122_src.exists()):
        m122_out = system32 / "win32_m122_test.exe"
        cmd_m122 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m122_src),
            str(kernel32_implib), str(d3dc37_implib), str(d3dx942_implib),
            str(computecore_implib), str(computenetwork_implib),
            "-o", str(m122_out)
        ]
        run_command(cmd_m122, "win32_m122_test.exe")
        print(f"      {GREEN}Compiled win32_m122_test.exe ({m122_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DCOMPILER_37+D3DX9_42+COMPUTECORE+COMPUTENETWORK IAT){RESET}")

    # Milestone 123: 206 Known DLLs (d3dx9_41/computestorage/winhvplatform/webauthn) | 221 API-Sets | 616 WDK | 653/653!
    unmod_m123_src = repo_root / "tools" / "unmod_m123_cxx23.cpp"
    if unmod_m123_src.exists():
        unmod_m123_out = system32 / "unmod_m123_cxx23.exe"
        cmd_um123 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m123_src), "-ld3dx9_41", "-lcomputestorage", "-lwinhvplatform", "-lwebauthn", "-luuid", "-o", str(unmod_m123_out)
        ]
        run_command(cmd_um123, "unmod_m123_cxx23.exe (Unmodified Retail C++23 D3DX9_41+COMPUTESTORAGE+WINHVPLATFORM+WEBAUTHN)")
        print(f"      {GREEN}Compiled unmod_m123_cxx23.exe ({unmod_m123_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DX9_41+COMPUTESTORAGE+WINHVPLATFORM+WEBAUTHN){RESET}")

    d3dx941_implib        = repo_root / "build" / "libd3dx9_41.a"
    computestorage_implib = repo_root / "build" / "libcomputestorage.a"
    winhvplatform_implib  = repo_root / "build" / "libwinhvplatform.a"
    webauthn_implib       = repo_root / "build" / "libwebauthn.a"
    m123_src = repo_root / "tools" / "win32_m123_test.cpp"
    if (kernel32_implib.exists() and d3dx941_implib.exists() and computestorage_implib.exists()
            and winhvplatform_implib.exists() and webauthn_implib.exists() and m123_src.exists()):
        m123_out = system32 / "win32_m123_test.exe"
        cmd_m123 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m123_src),
            str(kernel32_implib), str(d3dx941_implib), str(computestorage_implib),
            str(winhvplatform_implib), str(webauthn_implib),
            "-o", str(m123_out)
        ]
        run_command(cmd_m123, "win32_m123_test.exe")
        print(f"      {GREEN}Compiled win32_m123_test.exe ({m123_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DX9_41+COMPUTESTORAGE+WINHVPLATFORM+WEBAUTHN IAT){RESET}")

    # Milestone 124 LANDMARK: #210 Known DLLs (d3dx9_40/winhvemulation/msdrm/dismapi) | 225 API-Sets | 624 WDK | 661/661!
    unmod_m124_src = repo_root / "tools" / "unmod_m124_cxx23.cpp"
    if unmod_m124_src.exists():
        unmod_m124_out = system32 / "unmod_m124_cxx23.exe"
        cmd_um124 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m124_src), "-ld3dx9_40", "-lwinhvemulation", "-lmsdrm", "-ldismapi", "-luuid", "-o", str(unmod_m124_out)
        ]
        run_command(cmd_um124, "unmod_m124_cxx23.exe (Unmodified Retail C++23 D3DX9_40+WINHVEMULATION+MSDRM+DISMAPI)")
        print(f"      {GREEN}Compiled unmod_m124_cxx23.exe ({unmod_m124_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DX9_40+WINHVEMULATION+MSDRM+DISMAPI){RESET}")

    d3dx940_implib        = repo_root / "build" / "libd3dx9_40.a"
    winhvemulation_implib = repo_root / "build" / "libwinhvemulation.a"
    msdrm_implib          = repo_root / "build" / "libmsdrm.a"
    dismapi_implib        = repo_root / "build" / "libdismapi.a"
    m124_src = repo_root / "tools" / "win32_m124_test.cpp"
    if (kernel32_implib.exists() and d3dx940_implib.exists() and winhvemulation_implib.exists()
            and msdrm_implib.exists() and dismapi_implib.exists() and m124_src.exists()):
        m124_out = system32 / "win32_m124_test.exe"
        cmd_m124 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m124_src),
            str(kernel32_implib), str(d3dx940_implib), str(winhvemulation_implib),
            str(msdrm_implib), str(dismapi_implib),
            "-o", str(m124_out)
        ]
        run_command(cmd_m124, "win32_m124_test.exe")
        print(f"      {GREEN}Compiled win32_m124_test.exe ({m124_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DX9_40+WINHVEMULATION+MSDRM+DISMAPI IAT){RESET}")

    # Milestone 125: 214 Known DLLs (d3dx9_39/wslapi/xapofx1_5/x3daudio1_7) | 229 API-Sets | 632 WDK | 669/669!
    unmod_m125_src = repo_root / "tools" / "unmod_m125_cxx23.cpp"
    if unmod_m125_src.exists():
        unmod_m125_out = system32 / "unmod_m125_cxx23.exe"
        cmd_um125 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m125_src), "-ld3dx9_39", "-lwslapi", "-lxapofx1_5", "-lx3daudio1_7", "-luuid", "-o", str(unmod_m125_out)
        ]
        run_command(cmd_um125, "unmod_m125_cxx23.exe (Unmodified Retail C++23 D3DX9_39+WSLAPI+XAPOFX1_5+X3DAUDIO1_7)")
        print(f"      {GREEN}Compiled unmod_m125_cxx23.exe ({unmod_m125_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DX9_39+WSLAPI+XAPOFX1_5+X3DAUDIO1_7){RESET}")

    d3dx939_implib    = repo_root / "build" / "libd3dx9_39.a"
    wslapi_implib     = repo_root / "build" / "libwslapi.a"
    xapofx15_implib   = repo_root / "build" / "libxapofx1_5.a"
    x3daudio17_implib = repo_root / "build" / "libx3daudio1_7.a"
    m125_src = repo_root / "tools" / "win32_m125_test.cpp"
    if (kernel32_implib.exists() and d3dx939_implib.exists() and wslapi_implib.exists()
            and xapofx15_implib.exists() and x3daudio17_implib.exists() and m125_src.exists()):
        m125_out = system32 / "win32_m125_test.exe"
        cmd_m125 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m125_src),
            str(kernel32_implib), str(d3dx939_implib), str(wslapi_implib),
            str(xapofx15_implib), str(x3daudio17_implib),
            "-o", str(m125_out)
        ]
        run_command(cmd_m125, "win32_m125_test.exe")
        print(f"      {GREEN}Compiled win32_m125_test.exe ({m125_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DX9_39+WSLAPI+XAPOFX1_5+X3DAUDIO1_7 IAT){RESET}")

    # Milestone 126: 218 Known DLLs (d3dx9_38/mfplay/bcryptprimitives/xinputuap) | 233 API-Sets | 640 WDK | 677/677!
    unmod_m126_src = repo_root / "tools" / "unmod_m126_cxx23.cpp"
    if unmod_m126_src.exists():
        unmod_m126_out = system32 / "unmod_m126_cxx23.exe"
        cmd_um126 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m126_src), "-ld3dx9_38", "-lmfplay", "-lbcryptprimitives", "-lxinputuap", "-luuid", "-o", str(unmod_m126_out)
        ]
        run_command(cmd_um126, "unmod_m126_cxx23.exe (Unmodified Retail C++23 D3DX9_38+MFPLAY+BCRYPTPRIMITIVES+XINPUTUAP)")
        print(f"      {GREEN}Compiled unmod_m126_cxx23.exe ({unmod_m126_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DX9_38+MFPLAY+BCRYPTPRIMITIVES+XINPUTUAP){RESET}")

    d3dx938_implib   = repo_root / "build" / "libd3dx9_38.a"
    mfplay_implib    = repo_root / "build" / "libmfplay.a"
    bcprim_implib    = repo_root / "build" / "libbcryptprimitives.a"
    xinputuap_implib = repo_root / "build" / "libxinputuap.a"
    m126_src = repo_root / "tools" / "win32_m126_test.cpp"
    if (kernel32_implib.exists() and d3dx938_implib.exists() and mfplay_implib.exists()
            and bcprim_implib.exists() and xinputuap_implib.exists() and m126_src.exists()):
        m126_out = system32 / "win32_m126_test.exe"
        cmd_m126 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m126_src),
            str(kernel32_implib), str(d3dx938_implib), str(mfplay_implib),
            str(bcprim_implib), str(xinputuap_implib),
            "-o", str(m126_out)
        ]
        run_command(cmd_m126, "win32_m126_test.exe")
        print(f"      {GREEN}Compiled win32_m126_test.exe ({m126_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DX9_38+MFPLAY+BCRYPTPRIMITIVES+XINPUTUAP IAT){RESET}")

    # Milestone 127 LANDMARK: #220+ -> 222 Known DLLs (d3dx11_43/directml #220!/d3dx10_43/cryptbase) | 237 API-Sets | 648 WDK | 685/685!
    unmod_m127_src = repo_root / "tools" / "unmod_m127_cxx23.cpp"
    if unmod_m127_src.exists():
        unmod_m127_out = system32 / "unmod_m127_cxx23.exe"
        cmd_um127 = [
            cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-O2", "-D_WIN32_WINNT=0x0A00", "-static-libstdc++", "-static-libgcc", "-Wl,-s",
            str(unmod_m127_src), "-ld3dx11_43", "-ldirectml", "-ld3dx10_43", "-lcryptbase", "-luuid", "-o", str(unmod_m127_out)
        ]
        run_command(cmd_um127, "unmod_m127_cxx23.exe (Unmodified Retail C++23 D3DX11_43+DIRECTML+D3DX10_43+CRYPTBASE)")
        print(f"      {GREEN}Compiled unmod_m127_cxx23.exe ({unmod_m127_out.stat().st_size:,} bytes, UNMODIFIED RETAIL C++23 D3DX11_43+DIRECTML+D3DX10_43+CRYPTBASE){RESET}")

    d3dx1143_implib  = repo_root / "build" / "libd3dx11_43.a"
    directml_implib  = repo_root / "build" / "libdirectml.a"
    d3dx1043_implib  = repo_root / "build" / "libd3dx10_43.a"
    cryptbase_implib = repo_root / "build" / "libcryptbase.a"
    m127_src = repo_root / "tools" / "win32_m127_test.cpp"
    if (kernel32_implib.exists() and d3dx1143_implib.exists() and directml_implib.exists()
            and d3dx1043_implib.exists() and cryptbase_implib.exists() and m127_src.exists()):
        m127_out = system32 / "win32_m127_test.exe"
        cmd_m127 = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m127_src),
            str(kernel32_implib), str(d3dx1143_implib), str(directml_implib),
            str(d3dx1043_implib), str(cryptbase_implib),
            "-o", str(m127_out)
        ]
        run_command(cmd_m127, "win32_m127_test.exe")
        print(f"      {GREEN}Compiled win32_m127_test.exe ({m127_out.stat().st_size:,} bytes, dynamic KERNEL32+D3DX11_43+DIRECTML+D3DX10_43+CRYPTBASE IAT){RESET}")

    # Milestone 128: Deep UEFI Boot, Post-Boot Runtime Services, PML4[502] MAT W^X, 4-Core IA32_PAT & 656 WDK Suite!
    m128_uefi_src = repo_root / "tools" / "win32_uefi100_test.cpp"
    if kernel32_implib.exists() and m128_uefi_src.exists():
        m128_uefi_out = system32 / "win32_uefi100_test.exe"
        cmd_m128_uefi = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m128_uefi_src), str(kernel32_implib), "-o", str(m128_uefi_out)
        ]
        run_command(cmd_m128_uefi, "win32_uefi100_test.exe")
        print(f"      {GREEN}Compiled win32_uefi100_test.exe ({m128_uefi_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — UEFI 100% Parity){RESET}")

    # Milestone 129: Deep Hardware HAL 100% Parity (Live VT-d IOMMU GSTS.TES=1 + FRCD Trap + MSI-X/AP-IRQ + Deep ACPI + 4-Core MCE/WHEA + 664 WDK!)
    m129_hal_src = repo_root / "tools" / "win32_hal100_test.cpp"
    if kernel32_implib.exists() and m129_hal_src.exists():
        m129_hal_out = system32 / "win32_hal100_test.exe"
        cmd_m129_hal = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m129_hal_src), str(kernel32_implib), "-o", str(m129_hal_out)
        ]
        run_command(cmd_m129_hal, "win32_hal100_test.exe")
        print(f"      {GREEN}Compiled win32_hal100_test.exe ({m129_hal_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — HAL 100% Parity){RESET}")

    # Milestone 130: Deep CPU Security 100% Parity (True Minimal .kvacode KVA Shadow + PKU #PF.PK + Live AMD-V SVM VMRUN/NPT HVCI + 672 WDK!)
    m130_sec_src = repo_root / "tools" / "win32_cpusec100_test.cpp"
    if kernel32_implib.exists() and m130_sec_src.exists():
        m130_sec_out = system32 / "win32_cpusec100_test.exe"
        cmd_m130_sec = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m130_sec_src), str(kernel32_implib), "-o", str(m130_sec_out)
        ]
        run_command(cmd_m130_sec, "win32_cpusec100_test.exe")
        print(f"      {GREEN}Compiled win32_cpusec100_test.exe ({m130_sec_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — CPU Security 100% Parity){RESET}")

    # Milestone 131: UEFI Boot 100% Parity Closure (Authenticode RSA-2048/PKCS#7 + db/dbx + TPM 2.0 CRB/TCG2 + hiberfil.sys S4 + GOP Multi-Mode + 680 WDK!)
    m131_uefi_src = repo_root / "tools" / "win32_uefi131_test.cpp"
    if kernel32_implib.exists() and m131_uefi_src.exists():
        m131_uefi_out = system32 / "win32_uefi131_test.exe"
        cmd_m131_uefi = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m131_uefi_src), str(kernel32_implib), "-o", str(m131_uefi_out)
        ]
        run_command(cmd_m131_uefi, "win32_uefi131_test.exe")
        print(f"      {GREEN}Compiled win32_uefi131_test.exe ({m131_uefi_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — UEFI Boot 100% Closure){RESET}")

    # Milestone 132: Hardware HAL 100% Parity Closure (Intel VT-d QI/IR/EIM/IRTE + AMD-Vi IVRS + ACPI _PRT/FACS + 6300ESB WDT + 688 WDK!)
    m132_hal_src = repo_root / "tools" / "win32_hal132_test.cpp"
    if kernel32_implib.exists() and m132_hal_src.exists():
        m132_hal_out = system32 / "win32_hal132_test.exe"
        cmd_m132_hal = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m132_hal_src), str(kernel32_implib), "-o", str(m132_hal_out)
        ]
        run_command(cmd_m132_hal, "win32_hal132_test.exe")
        print(f"      {GREEN}Compiled win32_hal132_test.exe ({m132_hal_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — Hardware HAL 100% Closure){RESET}")

    # Milestone 133: CPU Security 100% Parity Closure (4-Core CR4.PKS #PF.PK + 4-Core SVM VMRUN + 3 Live NPT #NPF HVCI Traps + CFG/PCID/VMX/CET + 696 WDK!)
    m133_sec_src = repo_root / "tools" / "win32_cpusec133_test.cpp"
    if kernel32_implib.exists() and m133_sec_src.exists():
        m133_sec_out = system32 / "win32_cpusec133_test.exe"
        cmd_m133_sec = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m133_sec_src), str(kernel32_implib), "-o", str(m133_sec_out)
        ]
        run_command(cmd_m133_sec, "win32_cpusec133_test.exe")
        print(f"      {GREEN}Compiled win32_cpusec133_test.exe ({m133_sec_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — CPU Security 100% Closure){RESET}")

    # Milestone 134: Pillar 4 Kernel Scheduler & SMP 100% Parity Closure (CPU Sets/NUMA + BalanceSet + WorkSteal + 4-Core MCS + Coalescable Timers + 4-Core RDTSC + 704 WDK!)
    m134_sched_src = repo_root / "tools" / "win32_sched134_test.cpp"
    if kernel32_implib.exists() and m134_sched_src.exists():
        m134_sched_out = system32 / "win32_sched134_test.exe"
        cmd_m134_sched = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m134_sched_src), str(kernel32_implib), "-o", str(m134_sched_out)
        ]
        run_command(cmd_m134_sched, "win32_sched134_test.exe")
        print(f"      {GREEN}Compiled win32_sched134_test.exe ({m134_sched_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — Scheduler & SMP 100% Closure){RESET}")

    # Milestone 135: Pillar 5 Memory Manager & HMB 100% Parity Closure (SMKM Compression + Partitions + Hardware MEM_WRITE_WATCH + AWE + PoolTag + 712 WDK!)
    m135_mm_src = repo_root / "tools" / "win32_mm135_test.cpp"
    if kernel32_implib.exists() and m135_mm_src.exists():
        m135_mm_out = system32 / "win32_mm135_test.exe"
        cmd_m135_mm = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m135_mm_src), str(kernel32_implib), "-o", str(m135_mm_out)
        ]
        run_command(cmd_m135_mm, "win32_mm135_test.exe")
        print(f"      {GREEN}Compiled win32_mm135_test.exe ({m135_mm_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — Memory Manager & HMB 100% Closure){RESET}")

    # Milestone 136: Pillar 6 Object Manager, Sync, IPC & SRM 100% Parity Closure (PrivateNS + 4-Core PushLock/Rundown + AppContainer/SACL + ALPC Zero-Copy + 720 WDK!)
    m136_ob_src = repo_root / "tools" / "win32_obsrm136_test.cpp"
    if kernel32_implib.exists() and m136_ob_src.exists():
        m136_ob_out = system32 / "win32_obsrm136_test.exe"
        cmd_m136_ob = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m136_ob_src), str(kernel32_implib), "-o", str(m136_ob_out)
        ]
        run_command(cmd_m136_ob, "win32_obsrm136_test.exe")
        print(f"      {GREEN}Compiled win32_obsrm136_test.exe ({m136_ob_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — Ob/Sync/IPC/SRM 100% Closure){RESET}")

    # Milestone 137: Pillar 7 I/O Manager, Storage Stack, Cache Manager & Filesystems 100% Parity Closure (BypassIO+Veto + IoCsq/3-Layer Unwind + NTFS ADS/Reparse + Sparse/USN + ByteLock + 728 WDK!)
    m137_io_src = repo_root / "tools" / "win32_iofs137_test.cpp"
    if kernel32_implib.exists() and m137_io_src.exists():
        m137_io_out = system32 / "win32_iofs137_test.exe"
        cmd_m137_io = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m137_io_src), str(kernel32_implib), "-o", str(m137_io_out)
        ]
        run_command(cmd_m137_io, "win32_iofs137_test.exe")
        print(f"      {GREEN}Compiled win32_iofs137_test.exe ({m137_io_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — I/O, Storage, Cache & FS 100% Closure){RESET}")

    # Milestone 138: Pillar 5 Memory Manager & HMB 2.0 True 100% Live Hot-Path Closure (LZ77 #PF + Win32 WriteWatch + Win32 AWE + Live Partition Quota + Live Pool Tags + 736 WDK!)
    m138_mm_src = repo_root / "tools" / "win32_mm_hotpath138_test.cpp"
    if kernel32_implib.exists() and m138_mm_src.exists():
        m138_mm_out = system32 / "win32_mm_hotpath138_test.exe"
        cmd_m138_mm = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m138_mm_src), str(kernel32_implib), "-o", str(m138_mm_out)
        ]
        run_command(cmd_m138_mm, "win32_mm_hotpath138_test.exe")
        print(f"      {GREEN}Compiled win32_mm_hotpath138_test.exe ({m138_mm_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — MM & HMB 2.0 Live Hot-Path 100%){RESET}")

    # Milestone 139: Pillar 7 I/O, Storage, Cache & Filesystems True 100% Live Hot-Path Closure (On-Disk NTFS ADS/Reparse/Sparse/$UsnJrnl + Cc/Mm Single-PFN + Live IoCsq CancelIoEx + 744 WDK!)
    m139_io_src = repo_root / "tools" / "win32_io_hotpath139_test.cpp"
    if kernel32_implib.exists() and m139_io_src.exists():
        m139_io_out = system32 / "win32_io_hotpath139_test.exe"
        cmd_m139_io = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m139_io_src), str(kernel32_implib), "-o", str(m139_io_out)
        ]
        run_command(cmd_m139_io, "win32_io_hotpath139_test.exe")
        print(f"      {GREEN}Compiled win32_io_hotpath139_test.exe ({m139_io_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — I/O, Storage, Cache & FS Live Hot-Path 100%){RESET}")

    # Milestone 140: Pillar 6 Object Manager, Sync, IPC & SRM True 100% Live Hot-Path Closure (Unified Ob NS + LowBox Child + Cross-CR3 Zero-Copy ALPC + SMP WaitOnAddress + 752 WDK!)
    m140_ob_src = repo_root / "tools" / "win32_ob_hotpath140_test.cpp"
    if kernel32_implib.exists() and advapi32_implib.exists() and m140_ob_src.exists():
        m140_ob_out = system32 / "win32_ob_hotpath140_test.exe"
        cmd_m140_ob = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m140_ob_src), str(kernel32_implib), str(advapi32_implib), "-o", str(m140_ob_out)
        ]
        run_command(cmd_m140_ob, "win32_ob_hotpath140_test.exe")
        print(f"      {GREEN}Compiled win32_ob_hotpath140_test.exe ({m140_ob_out.stat().st_size:,} bytes, dynamic KERNEL32+ADVAPI32 IAT — Ob/Sync/IPC/SRM Live Hot-Path 100%){RESET}")

    # Milestone 141: Pillar 4 Kernel Scheduler & SMP True 100% Live Hot-Path Closure (Live Per-Core MCS Lock + Live Mutex PIP + 4-Core CPU Sets + NUMA Work Stealing + 760 WDK!)
    m141_sched_src = repo_root / "tools" / "win32_sched_hotpath141_test.cpp"
    if kernel32_implib.exists() and m141_sched_src.exists():
        m141_sched_out = system32 / "win32_sched_hotpath141_test.exe"
        cmd_m141_sched = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m141_sched_src), str(kernel32_implib), "-o", str(m141_sched_out)
        ]
        run_command(cmd_m141_sched, "win32_sched_hotpath141_test.exe")
        print(f"      {GREEN}Compiled win32_sched_hotpath141_test.exe ({m141_sched_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — Scheduler & SMP Live Hot-Path 100%){RESET}")

    # Milestone 142: Pillar 3 CPU Security & VBS/HVCI True 100% Live Hot-Path Closure (Live VTL1 NPT-Isolated SHA-256 + Live Driver CFG + Hardware PKS-Sealed CFG Table + 768 WDK!)
    m142_sec_src = repo_root / "tools" / "win32_cpusec_hotpath142_test.cpp"
    if kernel32_implib.exists() and m142_sec_src.exists():
        m142_sec_out = system32 / "win32_cpusec_hotpath142_test.exe"
        cmd_m142_sec = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m142_sec_src), str(kernel32_implib), "-o", str(m142_sec_out)
        ]
        run_command(cmd_m142_sec, "win32_cpusec_hotpath142_test.exe")
        print(f"      {GREEN}Compiled win32_cpusec_hotpath142_test.exe ({m142_sec_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — CPU Security & VBS/HVCI Live Hot-Path 100%){RESET}")

    # Milestone 143: Pillar 2 Hardware HAL & IOMMU True 100% Live Hot-Path Closure (Strict Non-Identity Per-BDF VT-d IOVA Domains + Live Recursive ACPI AML Bytecode VM + 776 WDK!)
    m143_hal_src = repo_root / "tools" / "win32_hal_hotpath143_test.cpp"
    if kernel32_implib.exists() and m143_hal_src.exists():
        m143_hal_out = system32 / "win32_hal_hotpath143_test.exe"
        cmd_m143_hal = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m143_hal_src), str(kernel32_implib), "-o", str(m143_hal_out)
        ]
        run_command(cmd_m143_hal, "win32_hal_hotpath143_test.exe")
        print(f"      {GREEN}Compiled win32_hal_hotpath143_test.exe ({m143_hal_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — Hardware HAL & IOMMU Live Hot-Path 100%){RESET}")

    # Milestone 144: Pillar 1 UEFI Boot & Firmware True 100% Live Hot-Path Closure (Persistent SPI-Flash OVMF_VARS.fd NVRAM Across Cold Reboot + Real BOOTX64.EFI Cold S4 Resume off NVMe NTFS C:\hiberfil.sys + 784 WDK!)
    m144_uefi_src = repo_root / "tools" / "win32_uefi_hotpath144_test.cpp"
    if kernel32_implib.exists() and m144_uefi_src.exists():
        m144_uefi_out = system32 / "win32_uefi_hotpath144_test.exe"
        cmd_m144_uefi = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-nostdlib", str(m144_uefi_src), str(kernel32_implib), "-o", str(m144_uefi_out)
        ]
        run_command(cmd_m144_uefi, "win32_uefi_hotpath144_test.exe")
        print(f"      {GREEN}Compiled win32_uefi_hotpath144_test.exe ({m144_uefi_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT — UEFI Boot & Firmware Live Hot-Path 100%){RESET}")

    # Milestone 145: Track 1 Real Retail Win64 App Compatibility (1 MiB Stack, Canonical NT_TIB, OVERLAPPED NTFS R/W, 42 Win32 APIs for Unmodified sqlite3.exe!)
    m145_compat_src = repo_root / "tools" / "win32_compat145_test.cpp"
    if kernel32_implib.exists() and m145_compat_src.exists():
        m145_compat_out = system32 / "win32_compat145_test.exe"
        cmd_m145_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-Wl,--stack,1048576",
            "-nostdlib", str(m145_compat_src), str(kernel32_implib), "-o", str(m145_compat_out)
        ]
        run_command(cmd_m145_compat, "win32_compat145_test.exe")
        print(f"      {GREEN}Compiled win32_compat145_test.exe ({m145_compat_out.stat().st_size:,} bytes, dynamic KERNEL32 IAT, 1 MiB stack — Track 1 Retail Win64 Compat){RESET}")

    # Milestone 146: Track 1 Retail 7-Zip / Multi-DLL Compatibility (OLEAUT32 Ordinals, MSVCRT _beginthreadex/_iob, ADVAPI32, USER32, KERNEL32 & 256 KiB NTFS DMA!)
    m146_compat_src = repo_root / "tools" / "win32_compat146_test.cpp"
    msvcrt_implib   = repo_root / "build" / "libmsvcrt.a"
    advapi_implib   = repo_root / "build" / "libadvapi32.a"
    user32_implib   = repo_root / "build" / "libuser32.a"
    if kernel32_implib.exists() and msvcrt_implib.exists() and advapi_implib.exists() and user32_implib.exists() and m146_compat_src.exists():
        m146_compat_out = system32 / "win32_compat146_test.exe"
        cmd_m146_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-Wl,--stack,1048576",
            "-nostdlib", str(m146_compat_src),
            str(kernel32_implib), str(msvcrt_implib), str(advapi_implib), str(user32_implib),
            "-o", str(m146_compat_out)
        ]
        run_command(cmd_m146_compat, "win32_compat146_test.exe")
        print(f"      {GREEN}Compiled win32_compat146_test.exe ({m146_compat_out.stat().st_size:,} bytes, dynamic 4-DLL IAT — Track 1 7-Zip Multi-DLL Compat){RESET}")

    # Milestone 147: Track 1 Symmetric AP VM/Query Syscalls, 307-Forwarder kernelbase.dll, Canonical Winsock2 Ordinals & 100% Retail UCRT!
    m147_compat_src = repo_root / "tools" / "win32_compat147_test.cpp"
    ucrt_implib     = repo_root / "build" / "libucrtbase.a"
    if kernel32_implib.exists() and ucrt_implib.exists() and user32_implib.exists() and m147_compat_src.exists():
        m147_compat_out = system32 / "win32_compat147_test.exe"
        cmd_m147_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-Wl,--stack,1048576",
            "-nostdlib", str(m147_compat_src),
            str(kernel32_implib), str(ucrt_implib), str(user32_implib),
            "-o", str(m147_compat_out)
        ]
        run_command(cmd_m147_compat, "win32_compat147_test.exe")
        print(f"      {GREEN}Compiled win32_compat147_test.exe ({m147_compat_out.stat().st_size:,} bytes, dynamic 3-DLL IAT — Track 1 Symmetric AP/KernelBase/UCRT){RESET}")

    # Milestone 148: Track 1 Unmodified Retail CPython 3.14.11 (403/403 IAT) Parity Suite!
    m148_compat_src = repo_root / "tools" / "win32_compat148_test.cpp"
    advapi32_implib = repo_root / "build" / "libadvapi32.a"
    if kernel32_implib.exists() and ucrt_implib.exists() and advapi32_implib.exists() and m148_compat_src.exists():
        m148_compat_out = system32 / "win32_compat148_test.exe"
        cmd_m148_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup", "-Wl,--dynamicbase",
            "-Wl,--stack,1048576",
            "-nostdlib", str(m148_compat_src),
            str(kernel32_implib), str(ucrt_implib), str(advapi32_implib),
            "-o", str(m148_compat_out)
        ]
        run_command(cmd_m148_compat, "win32_compat148_test.exe")
        print(f"      {GREEN}Compiled win32_compat148_test.exe ({m148_compat_out.stat().st_size:,} bytes, dynamic 3-DLL IAT — Track 1 Retail CPython 3.14.11 Parity){RESET}")

    # Milestone 149: Track 1 Wave 5 Retail NASM + MinGW C++23 Ninja + Google Go Runtime Parity Suite!
    m149_compat_src = repo_root / "tools" / "win32_compat149_test.cpp"
    if kernel32_implib.exists() and ucrt_implib.exists() and m149_compat_src.exists():
        m149_compat_out = system32 / "win32_compat149_test.exe"
        cmd_m149_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-nostdlib", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup",
            "-Wl,--dynamicbase", "-Wl,--stack,1048576",
            str(m149_compat_src),
            str(kernel32_implib), str(ucrt_implib),
            "-o", str(m149_compat_out)
        ]
        run_command(cmd_m149_compat, "win32_compat149_test.exe")
        print(f"      {GREEN}Compiled win32_compat149_test.exe ({m149_compat_out.stat().st_size:,} bytes, dynamic 2-DLL IAT — Track 1 Retail NASM/Ninja/Go Runtime Parity){RESET}")

    # Milestone 150: Track 1 Wave 6 Retail GNU Toolchain (Make/as/ld/objdump) & Mixed WaitForMultipleObjects Parity Suite!
    m150_compat_src = repo_root / "tools" / "win32_compat150_test.cpp"
    if kernel32_implib.exists() and ucrt_implib.exists() and advapi32_implib.exists() and user32_implib.exists() and m150_compat_src.exists():
        m150_compat_out = system32 / "win32_compat150_test.exe"
        cmd_m150_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-nostdlib", "-Wl,--subsystem,console", "-Wl,-e,mainCRTStartup",
            "-Wl,--dynamicbase", "-Wl,--stack,1048576",
            str(m150_compat_src),
            str(kernel32_implib), str(ucrt_implib), str(advapi32_implib), str(user32_implib),
            "-o", str(m150_compat_out)
        ]
        run_command(cmd_m150_compat, "win32_compat150_test.exe")
        print(f"      {GREEN}Compiled win32_compat150_test.exe ({m150_compat_out.stat().st_size:,} bytes, dynamic 4-DLL IAT — Track 1 Retail GNU Toolchain & Self-Host Parity){RESET}")

    # Milestone 151: Track 1 Wave 7 Retail GNU GCC 16.2.0 Compiler Toolchain, 128 MiB PE32+ Loader, 4 MiB Stack & File-Handle NtDuplicateObject Suite!
    m151_compat_src = repo_root / "tools" / "win32_compat151_test.cpp"
    if kernel32_implib.exists() and ucrt_implib.exists() and m151_compat_src.exists():
        m151_compat_out = system32 / "win32_compat151_test.exe"
        cmd_m151_compat = [
            cxx, "-target", "x86_64-w64-mingw32", "-std=c++23", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-funwind-tables",
            "-fno-stack-protector", "-mno-stack-arg-probe", "-O2",
            f"-I{include_dir}", "-nostdlib", "-Wl,--subsystem,console", "-Wl,-e,WinMainEntry",
            "-Wl,--dynamicbase", "-Wl,--stack,4194304",
            str(m151_compat_src),
            str(kernel32_implib), str(ucrt_implib),
            "-o", str(m151_compat_out)
        ]
        run_command(cmd_m151_compat, "win32_compat151_test.exe")
        print(f"      {GREEN}Compiled win32_compat151_test.exe ({m151_compat_out.stat().st_size:,} bytes, dynamic 2-DLL IAT — Track 1 Retail GNU GCC 16.2.0 & 128 MiB Loader Parity){RESET}")

    cmd_exe = system32 / "cmd.exe"
    if cmd_exe.exists():
        shutil.copy2(cmd_exe, micant_efi_dir / "app.exe")
        print(f"      {GREEN}cmd.exe deployed to EFI/MicaNT/app.exe{RESET}")

    # 7. Generate Registry Hives & Network Configs
    print(f"{YELLOW}[6/6] Populating Registry Hives & Network Configs...{RESET}")
    gen_hives_script = repo_root / "tools" / "config" / "gen_hives.py"
    if gen_hives_script.exists():
        subprocess.run([sys.executable, str(gen_hives_script)], check=True, stdout=subprocess.PIPE)

    hives = ["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"]
    for h in hives:
        h_src = repo_root / "tools" / "config" / h
        if h_src.exists():
            shutil.copyfile(h_src, config_dir / h)
            print(f"      {GRAY}Installed hive: {h} ({h_src.stat().st_size:,} bytes){RESET}")

    net_files = ["hosts", "services", "networks", "protocol"]
    for nf in net_files:
        nf_src = repo_root / "tools" / "etc" / nf
        if nf_src.exists():
            shutil.copyfile(nf_src, etc_dir / nf)
            print(f"      {GRAY}Installed network database: {nf} ({nf_src.stat().st_size:,} bytes){RESET}")

    # Stage authentic NT winload.efi pre-boot assets on ESP (\EFI\MicaNT\)
    # so BOOTX64.EFI preloads BCD, SYSTEM regf hive, and boot-start .sys drivers BEFORE ExitBootServices()
    efi_boot_drivers_dir = micant_efi_dir / "drivers"
    efi_boot_drivers_dir.mkdir(parents=True, exist_ok=True)
    system_hive_src = config_dir / "SYSTEM"
    if system_hive_src.exists():
        shutil.copyfile(system_hive_src, micant_efi_dir / "SYSTEM")
        print(f"      {GREEN}Staged boot-start SYSTEM regf hive -> EFI/MicaNT/SYSTEM ({system_hive_src.stat().st_size:,} bytes){RESET}")

    boot_start_drivers = ["null.sys", "beep.sys", "micadiag.sys"]
    staged_drivers = []
    for drv_name in boot_start_drivers:
        drv_src = drivers_dir / drv_name
        if drv_src.exists():
            shutil.copyfile(drv_src, efi_boot_drivers_dir / drv_name)
            staged_drivers.append(drv_name)
    if staged_drivers:
        print(f"      {GREEN}Staged {len(staged_drivers)} boot-start .sys drivers -> EFI/MicaNT/drivers/ ({', '.join(staged_drivers)}){RESET}")

    bcd_ini_content = (
        "[MicaNT.BCD]\r\n"
        "Timeout=2\r\n"
        "DefaultEntry=0\r\n"
        "Kernel=\\EFI\\MicaNT\\ntoskrnl.exe\r\n"
        "Manifest=\\EFI\\MicaNT\\ntoskrnl.sig\r\n"
        "SystemHive=\\EFI\\MicaNT\\SYSTEM\r\n"
        "BootDrivers=null.sys,beep.sys,micadiag.sys\r\n"
        "LoadOptions=/NOEXECUTE=ALWAYSON /KASLR /HIGHHALF /SIGNEDBOOT /KPP\r\n"
        "\r\n"
        "[Entry.0]\r\n"
        "Description=MicaNT 10.0 Cutler Edition\r\n"
        "Kernel=\\EFI\\MicaNT\\ntoskrnl.exe\r\n"
        "LoadOptions=/NOEXECUTE=ALWAYSON /KASLR /HIGHHALF /SIGNEDBOOT /KPP\r\n"
        "\r\n"
        "[Entry.1]\r\n"
        "Description=MicaNT Safe Mode (Minimal)\r\n"
        "Kernel=\\EFI\\MicaNT\\ntoskrnl.exe\r\n"
        "LoadOptions=/SAFEBOOT:MINIMAL /NOEXECUTE=ALWAYSON /KASLR\r\n"
        "\r\n"
        "[Entry.2]\r\n"
        "Description=MicaNT Kernel Debugger (COM1)\r\n"
        "Kernel=\\EFI\\MicaNT\\ntoskrnl.exe\r\n"
        "LoadOptions=/DEBUG /DEBUGPORT=COM1 /NOEXECUTE=ALWAYSON /KASLR\r\n"
    )
    (micant_efi_dir / "BCD.ini").write_text(bcd_ini_content, encoding="ascii")
    print(f"      {GREEN}Generated Boot Configuration Data -> EFI/MicaNT/BCD.ini{RESET}")

    print(f"\n{GREEN}{BOLD}========================================================================{RESET}")
    print(f"{GREEN}{BOLD}       MicaNT Modular Sysroot Assembly Complete!                       {RESET}")
    print(f"{GREEN}{BOLD}========================================================================{RESET}")
    print(f"{CYAN}Sysroot Root: {sysroot}{RESET}")
    print(f"{CYAN}  ├── EFI/BOOT/BOOTX64.EFI ({efi_out.stat().st_size:,} bytes){RESET}")
    print(f"{CYAN}  └── Windows/System32/{RESET}")
    print(f"{CYAN}      ├── ntoskrnl.exe ({krnl_out.stat().st_size:,} bytes){RESET}")
    print(f"{CYAN}      ├── {len(dll_list)} Known DLLs{RESET}")
    print(f"{CYAN}      ├── drivers/ ({len(driver_list)} .sys kernel drivers + etc/){RESET}")
    print(f"{CYAN}      ├── {len(svc_list)} System Services & Console Executables{RESET}")
    print(f"{CYAN}      └── config/ ({len(hives)} Registry Hives: SYSTEM, SAM, etc.){RESET}")

if __name__ == "__main__":
    main()
