// Unmodified standard ISO C++23 retail application (ZERO MicaNT headers!)
// Exercises <filesystem>, <fstream>, <regex>, <chrono>, <iostream> across BOTH
// C:\ (NTFS 3.1) and E:\ (LSW 180 Linux Ext4) on MicaNT!

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

int main() {
    std::error_code ec;
    const fs::path root("C:\\M67Fs");
    fs::remove_all(root, ec);
    ec.clear();

    const fs::path deepDir = root / "alpha" / "beta";
    if (!fs::create_directories(deepDir, ec) && !fs::is_directory(deepDir, ec)) {
        std::cout << "[UNMOD_FS_CXX23] FAIL create_directories ec=" << ec.value() << "\n";
        return 1;
    }

    const fs::path cfgPath   = deepDir / "config.txt";
    const fs::path notesPath = root / "alpha" / "notes.txt";
    {
        std::ofstream out(cfgPath, std::ios::binary);
        if (!out) {
            std::cout << "[UNMOD_FS_CXX23] FAIL open cfgPath for write\n";
            return 2;
        }
        out << "MicaNT_M67=OK\nValue=67174\n";
    }
    {
        std::ofstream out(notesPath, std::ios::binary);
        if (!out) {
            std::cout << "[UNMOD_FS_CXX23] FAIL open notesPath for write\n";
            return 3;
        }
        out << "SovereignNT\n";
    }

    // Read back via std::ifstream + std::regex capture
    std::string cfgText;
    {
        std::ifstream in(cfgPath, std::ios::binary);
        if (!in) {
            std::cout << "[UNMOD_FS_CXX23] FAIL open cfgPath for read\n";
            return 4;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        cfgText = ss.str();
    }

    std::regex re("Value=([0-9]+)");
    std::smatch m;
    int regexVal = 0;
    if (std::regex_search(cfgText, m, re) && m.size() >= 2) {
        regexVal = std::stoi(m[1].str());
    }
    if (regexVal != 67174) {
        std::cout << "[UNMOD_FS_CXX23] FAIL regexVal=" << regexVal << " text='" << cfgText << "'\n";
        return 5;
    }

    if (!fs::is_regular_file(cfgPath, ec) || fs::file_size(cfgPath, ec) < 20) {
        std::cout << "[UNMOD_FS_CXX23] FAIL stat cfgPath ec=" << ec.value() << "\n";
        return 6;
    }

    // Recursive directory iteration across nested NTFS 3.1 tree
    int recEntries = 0;
    bool sawCfg = false;
    bool sawNotes = false;
    for (const auto& ent : fs::recursive_directory_iterator(root, ec)) {
        ++recEntries;
        const std::string fname = ent.path().filename().string();
        if (fname == "config.txt") sawCfg = true;
        if (fname == "notes.txt") sawNotes = true;
    }
    if (ec || recEntries < 4 || !sawCfg || !sawNotes) {
        std::cout << "[UNMOD_FS_CXX23] FAIL recIter ec=" << ec.value()
                  << " cnt=" << recEntries << " cfg=" << sawCfg << " notes=" << sawNotes << "\n";
        return 7;
    }

    // current_path + relative lookup + temp_directory_path
    const fs::path origCwd = fs::current_path(ec);
    fs::current_path(root / "alpha", ec);
    const bool relOk = !ec && fs::exists(fs::path("notes.txt"), ec);
    fs::current_path(origCwd.empty() ? fs::path("C:\\") : origCwd, ec);
    const fs::path tmpDir = fs::temp_directory_path(ec);
    if (!relOk || tmpDir.empty()) {
        std::cout << "[UNMOD_FS_CXX23] FAIL cwd/tmp relOk=" << relOk << " tmp='" << tmpDir.string() << "'\n";
        return 8;
    }

    // Rename + remove_all (0-leak NTFS cleanup)
    const fs::path movedNotes = root / "alpha" / "notes_moved.txt";
    fs::rename(notesPath, movedNotes, ec);
    if (ec || fs::exists(notesPath) || !fs::exists(movedNotes)) {
        std::cout << "[UNMOD_FS_CXX23] FAIL rename ec=" << ec.value() << "\n";
        return 9;
    }

    const auto removedCount = fs::remove_all(root, ec);
    const bool ntfsClean = !ec && removedCount >= 4 && !fs::exists(root);
    if (!ntfsClean) {
        std::cout << "[UNMOD_FS_CXX23] FAIL remove_all ec=" << ec.value()
                  << " removed=" << removedCount << "\n";
        return 10;
    }

    // LSW 180: std::filesystem + std::fstream directly on E:\ Linux Ext4!
    const fs::path extPath("E:\\m67_lsw_cxx23.txt");
    const std::string extExpected = "LSW180-Ext4-Cxx23-M67!";
    {
        std::ofstream extOut(extPath, std::ios::binary);
        if (!extOut) {
            std::cout << "[UNMOD_FS_CXX23] FAIL Ext4 open write\n";
            return 11;
        }
        extOut << extExpected;
    }
    const auto extSize = fs::file_size(extPath, ec);
    std::string extRead;
    {
        std::ifstream extIn(extPath, std::ios::binary);
        std::ostringstream ss;
        ss << extIn.rdbuf();
        extRead = ss.str();
    }
    const bool extRemoved = fs::remove(extPath, ec);
    const bool extClean = !ec && extRemoved && !fs::exists(extPath);
    if (extSize != extExpected.size() || extRead != extExpected || !extClean) {
        std::cout << "[UNMOD_FS_CXX23] FAIL Ext4 sz=" << extSize
                  << " read='" << extRead << "' clean=" << extClean << "\n";
        return 12;
    }

    // std::chrono system_clock + steady_clock
    const auto t0 = std::chrono::steady_clock::now();
    const auto sysNow = std::chrono::system_clock::now();
    const auto sysSec = std::chrono::duration_cast<std::chrono::seconds>(sysNow.time_since_epoch()).count();
    const auto t1 = std::chrono::steady_clock::now();
    const auto steadyOk = (t1 >= t0);
    if (sysSec < 1700000000LL || !steadyOk) {
        std::cout << "[UNMOD_FS_CXX23] FAIL chrono sysSec=" << sysSec << "\n";
        return 13;
    }

    std::cout << "[UNMOD_FS_CXX23] PASS regex=" << regexVal
              << " recEntries=" << recEntries
              << " ntfsClean=1 ext4Bytes=" << extSize
              << " ext4Clean=1 sysSec=" << sysSec << "\n";
    return 0x67;
}
