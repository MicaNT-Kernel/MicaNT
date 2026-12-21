// Unmodified Retail C++23 Shell, UserEnv, Shlwapi & Suspended Subprocess App (Milestone 71)
// Compiled with stock clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc -Wl,-s
// -luserenv -lshlwapi -lshell32 -lole32 -luuid (ZERO MicaNT headers!)

#include <windows.h>
#include <userenv.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static int RunChildVerify() {
    const char* v = std::getenv("MICANT_M71_CUSTOM");
    wchar_t cwd[260]{};
    DWORD n = GetCurrentDirectoryW(260, cwd);
    bool envOk = (v != nullptr && std::strcmp(v, "SHELL_ENV_OK") == 0);
    bool cwdOk = (n > 0 && _wcsicmp(cwd, L"C:\\Windows\\System32") == 0);
    return (envOk && cwdOk) ? 0x55 : 0xEE;
}

int main(int argc, char** argv) {
    if (argc >= 2 && std::strcmp(argv[1], "--child-verify") == 0) {
        return RunChildVerify();
    }

    // 1. userenv.dll: Profile directories, CreateEnvironmentBlock, ExpandEnvironmentStringsForUserW
    HANDLE tok = nullptr;
    BOOL tokOk = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    wchar_t prof[260]{}, allU[260]{}, defU[260]{}, profs[260]{};
    DWORD profLen = 260, allLen = 260, defLen = 260, profsLen = 260, ptype = 99;
    BOOL p1 = tokOk && GetUserProfileDirectoryW(tok, prof, &profLen);
    BOOL p2 = GetAllUsersProfileDirectoryW(allU, &allLen);
    BOOL p3 = GetDefaultUserProfileDirectoryW(defU, &defLen);
    BOOL p4 = GetProfilesDirectoryW(profs, &profsLen);
    BOOL p5 = GetProfileType(&ptype) && ptype == 0;

    void* envBlk = nullptr;
    BOOL p6 = CreateEnvironmentBlock(&envBlk, tok, TRUE) && envBlk != nullptr;
    wchar_t expUser[260]{};
    BOOL p7 = ExpandEnvironmentStringsForUserW(tok, L"%SYSTEMROOT%\\System32\\cmd.exe", expUser, 260) &&
              _wcsicmp(expUser, L"C:\\Windows\\System32\\cmd.exe") == 0;
    BOOL p8 = envBlk ? DestroyEnvironmentBlock(envBlk) : FALSE;
    if (tok) CloseHandle(tok);
    bool userenvOk = (p1 && p2 && p3 && p4 && p5 && p6 && p7 && p8);

    // 2. shlwapi.dll: Real NTFS PathFileExistsW/PathIsDirectoryW + PathCombine/Canonicalize/MatchSpec
    wchar_t comb[260]{}, canon[260]{};
    PathCombineW(comb, L"C:\\Windows", L"System32\\..\\System32\\cmd.exe");
    PathCanonicalizeW(canon, comb);
    bool shlwOk = (_wcsicmp(canon, L"C:\\Windows\\System32\\cmd.exe") == 0) &&
                  (PathFileExistsW(canon) != 0) &&
                  (PathFileExistsW(L"C:\\Windows\\System32\\no_such_71.exe") == 0) &&
                  (PathIsDirectoryW(L"C:\\Windows\\System32") != 0) &&
                  (PathIsDirectoryW(canon) == 0) &&
                  (PathMatchSpecW(L"ntoskrnl.exe", L"*.dll;*.exe") != 0) &&
                  (PathIsRelativeW(L"sub\\file.txt") != 0) &&
                  (PathIsRelativeW(canon) == 0);
    PathRemoveFileSpecW(canon);
    PathAppendW(canon, L"kernel32.dll");
    PathRemoveExtensionW(canon);
    PathRenameExtensionW(canon, L".exe");
    PathStripPathW(canon);
    shlwOk = shlwOk && (_wcsicmp(canon, L"kernel32.exe") == 0);

    // 3. shell32.dll + ole32.dll + kernel32.dll SearchPath/Expand/TempFile
    PWSTR sysKnown = nullptr;
    HRESULT hrK = SHGetKnownFolderPath(FOLDERID_System, 0, nullptr, &sysKnown);
    bool knownOk = (hrK == S_OK && sysKnown && _wcsicmp(sysKnown, L"C:\\Windows\\System32") == 0);
    if (sysKnown) CoTaskMemFree(sysKnown);

    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(L"\"C:\\Windows\\System32\\unmod_shell_cxx23.exe\" --alpha \"two words\"", &wargc);
    bool argvOk = (wargv != nullptr && wargc == 3 &&
                   std::wcscmp(wargv[1], L"--alpha") == 0 &&
                   std::wcscmp(wargv[2], L"two words") == 0);
    if (wargv) LocalFree(wargv);

    wchar_t expW[260]{}, foundCmd[260]{};
    wchar_t* filePart = nullptr;
    DWORD eLen = ExpandEnvironmentStringsW(L"%WINDIR%\\System32", expW, 260);
    DWORD sLen = SearchPathW(nullptr, L"cmd", L".exe", 260, foundCmd, &filePart);
    wchar_t tmpDir[260]{}, tmpFile[260]{};
    DWORD tdLen = GetTempPathW(260, tmpDir);
    UINT tfId = (tdLen > 0) ? GetTempFileNameW(tmpDir, L"r71", 0, tmpFile) : 0;
    bool tmpOk = (tfId != 0 && PathFileExistsW(tmpFile) != 0);
    if (tfId != 0) DeleteFileW(tmpFile);
    bool shell32Ok = knownOk && argvOk &&
                     (eLen > 0 && _wcsicmp(expW, L"C:\\Windows\\System32") == 0) &&
                     (sLen > 0 && filePart && _wcsicmp(filePart, L"cmd.exe") == 0) &&
                     tmpOk;

    // 4. CREATE_SUSPENDED + lpApplicationName=nullptr + custom Unicode lpEnvironment + custom lpCurrentDirectory
    std::wstring customEnv;
    customEnv.append(L"MICANT_M71_CUSTOM=SHELL_ENV_OK");
    customEnv.push_back(L'\0');
    customEnv.append(L"SYSTEMROOT=C:\\Windows");
    customEnv.push_back(L'\0');
    customEnv.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    wchar_t childCmd[] = L"unmod_shell_cxx23.exe --child-verify";
    BOOL spawned = CreateProcessW(
        nullptr, childCmd, nullptr, nullptr, FALSE,
        CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
        const_cast<wchar_t*>(customEnv.data()),
        L"C:\\Windows\\System32",
        &si, &pi
    );
    bool suspOk = false;
    DWORD childExit = 0;
    if (spawned) {
        DWORD w0 = WaitForSingleObject(pi.hProcess, 35);
        DWORD st0 = 0;
        GetExitCodeProcess(pi.hProcess, &st0);
        DWORD prevSusp = ResumeThread(pi.hThread);
        DWORD w1 = WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &childExit);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        suspOk = (w0 == WAIT_TIMEOUT && st0 == STILL_ACTIVE && prevSusp == 1 && w1 == WAIT_OBJECT_0 && childExit == 0x55);
    }

    bool allOk = userenvOk && shlwOk && shell32Ok && suspOk;
    std::cout << "[UNMOD_SHELL_CXX23] " << (allOk ? "PASS" : "FAIL")
              << " userenv=" << (userenvOk ? "OK" : "NO")
              << " shlwapi=" << (shlwOk ? "OK" : "NO")
              << " shell32=" << (shell32Ok ? "OK" : "NO")
              << " susp=" << (suspOk ? "OK" : "NO")
              << " child=0x" << std::hex << childExit << std::dec << std::endl;
    return allOk ? 0x71 : 1;
}
