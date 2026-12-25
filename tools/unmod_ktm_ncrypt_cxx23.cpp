// Unmodified Retail Windows C++23 Kernel Transaction Manager (KTM) + CNG KSP (NCrypt) Utility
// Compiled with stock llvm-mingw clang++ (-std=c++23 -O2 -lktmw32 -lncrypt).
// ZERO MicaNT headers. Genuine Win64 API calls against System32\ktmw32.dll & ncrypt.dll.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ktmw32.h>
#include <ncrypt.h>
#include <cstdio>
#include <cstdint>
#include <cstring>

int main() {
    // 1. Kernel Transaction Manager (ktmw32.dll): Create, GetTransactionId, OpenTransaction,
    //    GetTransactionInformation, CommitTransaction, double-commit rejection, & RollbackTransaction!
    WCHAR txDesc[] = L"RetailKtmTx82";
    HANDLE hTx = CreateTransaction(nullptr, nullptr, 0, 0, 0, 5000, txDesc);
    if (hTx == INVALID_HANDLE_VALUE || !hTx) {
        std::printf("ERR_KTM_CREATE err=%lu\n", static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    GUID uow{};
    if (!GetTransactionId(hTx, &uow)) {
        std::printf("ERR_KTM_GETID\n");
        return 2;
    }

    HANDLE hTx2 = OpenTransaction(TRANSACTION_ALL_ACCESS, &uow);
    if (hTx2 == INVALID_HANDLE_VALUE || !hTx2) {
        std::printf("ERR_KTM_OPEN err=%lu\n", static_cast<unsigned long>(GetLastError()));
        return 3;
    }

    DWORD outcome = 0, isoLvl = 0, isoFlg = 0, timeout = 0;
    WCHAR gotDesc[64]{};
    if (!GetTransactionInformation(hTx2, &outcome, &isoLvl, &isoFlg, &timeout, sizeof(gotDesc), gotDesc) ||
        outcome != 1 || timeout != 5000) {
        std::printf("ERR_KTM_INFO out=%lu to=%lu\n", static_cast<unsigned long>(outcome), static_cast<unsigned long>(timeout));
        return 4;
    }

    if (!CommitTransaction(hTx)) {
        std::printf("ERR_KTM_COMMIT err=%lu\n", static_cast<unsigned long>(GetLastError()));
        return 5;
    }
    DWORD postOutcome = 0;
    (void)GetTransactionInformation(hTx2, &postOutcome, nullptr, nullptr, nullptr, 0, nullptr);
    BOOL dblCommit = CommitTransaction(hTx2); // Must fail (already committed)!
    CloseHandle(hTx2);
    CloseHandle(hTx);
    if (postOutcome != 2 || dblCommit != FALSE) {
        std::printf("ERR_KTM_POST out=%lu dbl=%d\n", static_cast<unsigned long>(postOutcome), dblCommit);
        return 6;
    }

    HANDLE hRb = CreateTransaction(nullptr, nullptr, 0, 0, 0, 0, nullptr);
    if (hRb == INVALID_HANDLE_VALUE || !RollbackTransaction(hRb)) {
        std::printf("ERR_KTM_ROLLBACK\n");
        return 7;
    }
    DWORD rbOutcome = 0;
    (void)GetTransactionInformation(hRb, &rbOutcome, nullptr, nullptr, nullptr, 0, nullptr);
    CloseHandle(hRb);
    if (rbOutcome != 3) {
        std::printf("ERR_KTM_RB_OUT out=%lu\n", static_cast<unsigned long>(rbOutcome));
        return 8;
    }

    // 2. CNG Key Storage Provider (ncrypt.dll): Provider open, Persisted AES-256-GCM key create/reopen/encrypt/decrypt,
    //    ECDSA_P256 sign/verify/tamper-reject & clean key deletion!
    NCRYPT_PROV_HANDLE hProv = 0;
    SECURITY_STATUS st = NCryptOpenStorageProvider(&hProv, MS_KEY_STORAGE_PROVIDER, 0);
    if (st != ERROR_SUCCESS || !hProv) {
        std::printf("ERR_KSP_PROV st=0x%08lX\n", static_cast<unsigned long>(st));
        return 9;
    }

    if (NCryptIsAlgSupported(hProv, BCRYPT_AES_ALGORITHM, 0) != ERROR_SUCCESS) {
        std::printf("ERR_KSP_ALG\n");
        return 10;
    }

    NCRYPT_KEY_HANDLE hAes = 0;
    st = NCryptCreatePersistedKey(hProv, &hAes, BCRYPT_AES_ALGORITHM, L"MicaRetailAesKey82", 0, NCRYPT_OVERWRITE_KEY_FLAG);
    if (st != ERROR_SUCCESS || !hAes) {
        std::printf("ERR_KSP_CREATE_AES st=0x%08lX\n", static_cast<unsigned long>(st));
        return 11;
    }
    st = NCryptFinalizeKey(hAes, 0);
    if (st != ERROR_SUCCESS) {
        std::printf("ERR_KSP_FINALIZE st=0x%08lX\n", static_cast<unsigned long>(st));
        return 12;
    }

    DWORD keyBits = 0, propBytes = 0;
    st = NCryptGetProperty(hAes, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&keyBits), sizeof(keyBits), &propBytes, 0);
    if (st != ERROR_SUCCESS || keyBits != 256) {
        std::printf("ERR_KSP_PROP st=0x%08lX bits=%lu\n", static_cast<unsigned long>(st), static_cast<unsigned long>(keyBits));
        return 13;
    }

    const char* msg = "MicaNT Sovereign Ring-0 AES-256-GCM Key Vault!";
    DWORD msgLen = static_cast<DWORD>(std::strlen(msg));
    DWORD ctLen = 0;
    st = NCryptEncrypt(hAes, reinterpret_cast<PBYTE>(const_cast<char*>(msg)), msgLen, nullptr, nullptr, 0, &ctLen, 0);
    if (st != ERROR_SUCCESS || ctLen <= msgLen) {
        std::printf("ERR_KSP_ENC_SZ st=0x%08lX len=%lu\n", static_cast<unsigned long>(st), static_cast<unsigned long>(ctLen));
        return 14;
    }
    BYTE ctBuf[128]{};
    st = NCryptEncrypt(hAes, reinterpret_cast<PBYTE>(const_cast<char*>(msg)), msgLen, nullptr, ctBuf, ctLen, &ctLen, 0);
    if (st != ERROR_SUCCESS) {
        std::printf("ERR_KSP_ENC st=0x%08lX\n", static_cast<unsigned long>(st));
        return 15;
    }
    NCryptFreeObject(hAes);

    // Reopen persisted key by name across fresh handle & decrypt!
    NCRYPT_KEY_HANDLE hAesReopen = 0;
    st = NCryptOpenKey(hProv, &hAesReopen, L"MicaRetailAesKey82", 0, 0);
    if (st != ERROR_SUCCESS || !hAesReopen) {
        std::printf("ERR_KSP_OPENKEY st=0x%08lX\n", static_cast<unsigned long>(st));
        return 16;
    }
    BYTE ptBuf[128]{};
    DWORD ptLen = 0;
    st = NCryptDecrypt(hAesReopen, ctBuf, ctLen, nullptr, ptBuf, sizeof(ptBuf), &ptLen, 0);
    if (st != ERROR_SUCCESS || ptLen != msgLen || std::memcmp(ptBuf, msg, msgLen) != 0) {
        std::printf("ERR_KSP_DEC st=0x%08lX len=%lu\n", static_cast<unsigned long>(st), static_cast<unsigned long>(ptLen));
        return 17;
    }
    NCryptDeleteKey(hAesReopen, 0);

    // ECDSA_P256 SignHash + VerifySignature + Tamper Rejection!
    NCRYPT_KEY_HANDLE hSign = 0;
    st = NCryptCreatePersistedKey(hProv, &hSign, NCRYPT_ECDSA_P256_ALGORITHM, L"MicaRetailSignKey82", 0, NCRYPT_OVERWRITE_KEY_FLAG);
    if (st != ERROR_SUCCESS || NCryptFinalizeKey(hSign, 0) != ERROR_SUCCESS) {
        std::printf("ERR_KSP_SIGNKEY st=0x%08lX\n", static_cast<unsigned long>(st));
        return 18;
    }
    BYTE fakeHash[32]{};
    for (int i = 0; i < 32; ++i) fakeHash[i] = static_cast<BYTE>(0xA0 + i);
    BYTE sig[96]{};
    DWORD sigLen = 0;
    st = NCryptSignHash(hSign, nullptr, fakeHash, 32, sig, sizeof(sig), &sigLen, 0);
    SECURITY_STATUS vOk = NCryptVerifySignature(hSign, nullptr, fakeHash, 32, sig, sigLen, 0);
    sig[0] ^= 0x01; // Flip 1 bit -> MUST reject with NTE_BAD_SIGNATURE!
    SECURITY_STATUS vBad = NCryptVerifySignature(hSign, nullptr, fakeHash, 32, sig, sigLen, 0);
    NCryptDeleteKey(hSign, 0);
    NCryptFreeObject(hProv);

    if (st != ERROR_SUCCESS || sigLen != 64 || vOk != ERROR_SUCCESS || vBad != NTE_BAD_SIGNATURE) {
        std::printf("ERR_KSP_VERIFY st=0x%08lX ok=0x%08lX bad=0x%08lX\n",
                    static_cast<unsigned long>(st), static_cast<unsigned long>(vOk), static_cast<unsigned long>(vBad));
        return 19;
    }

    std::printf("UNMOD_KTM_NCRYPT_OK txOut=%lu rbOut=%lu bits=%lu ct=%lu sig=%lu\n",
                static_cast<unsigned long>(postOutcome), static_cast<unsigned long>(rbOutcome),
                static_cast<unsigned long>(keyBits), static_cast<unsigned long>(ctLen), static_cast<unsigned long>(sigLen));
    return 0x82;
}
