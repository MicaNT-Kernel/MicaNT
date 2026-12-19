/**
 * @file unmod_mt_cxx23.cpp
 * @brief Milestone 66 Unmodified Retail Multi-Threaded C++23 Application.
 *
 * ZERO MicaNT headers, ZERO custom syscalls, ZERO freestanding hacks!
 * Compiled with standard retail Windows C++23 toolchain:
 *   clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc -Wl,-s
 *
 * Exercises across all 4 physical x86_64 hardware cores on bare-metal MicaNT:
 *   - <iostream> (std::cout thread-safe output + locale/ctype facets)
 *   - 6 concurrent std::thread workers (3 active on AP Cores 1..3 + 3 ReadyQueued)
 *   - std::mutex + std::condition_variable producer-consumer dispatch
 *   - Per-thread C++23 thread_local scalar initialization + RAII destructor on exit
 *   - AP-core heap allocations (std::vector + std::string + std::sort)
 *   - std::async(std::launch::async) + std::future<int> value & cross-thread
 *     std::runtime_error exception propagation (std::exception_ptr across cores!)
 */

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <future>
#include <iostream>
#include <mutex>
#include <numeric>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

thread_local int g_tlsSeed = 1000;
std::atomic<int> g_tlsInitOk{0};
std::atomic<int> g_tlsDtorCount{0};
std::atomic<int> g_totalSum{0};
std::atomic<int> g_workersDone{0};

struct TlsRaiiGuard {
    int id;
    explicit TlsRaiiGuard(int i) : id(i) {}
    ~TlsRaiiGuard() {
        if (id >= 0) {
            g_tlsDtorCount.fetch_add(1, std::memory_order_relaxed);
        }
    }
};

std::mutex g_cvMtx;
std::condition_variable g_cv;
bool g_startFlag = false;

std::mutex g_ioMtx;

} // namespace

int main() {
    constexpr int kNumThreads = 6;
    std::vector<std::thread> threads;
    threads.reserve(kNumThreads);

    for (int id = 0; id < kNumThreads; ++id) {
        threads.emplace_back([id]() {
            // 1. Verify per-thread static .tls initial value & isolation
            bool seedOk = (g_tlsSeed == 1000);
            g_tlsSeed += (id + 1) * 77;
            thread_local TlsRaiiGuard guard(id);
            (void)guard;

            // 2. Synchronize via std::mutex + std::condition_variable
            {
                std::unique_lock<std::mutex> lk(g_cvMtx);
                g_cv.wait(lk, []() { return g_startFlag; });
            }

            // 3. AP-core dynamic heap containers (std::vector + std::string + std::sort)
            std::vector<int> vals;
            vals.reserve(64);
            for (int k = 0; k < 64; ++k) {
                vals.push_back((63 - k) + id);
            }
            std::sort(vals.begin(), vals.end());
            int localSum = std::accumulate(vals.begin(), vals.end(), 0);
            std::string tag = "W" + std::to_string(id) + "=" + std::to_string(g_tlsSeed);

            // Re-verify per-thread thread_local was untouched by sibling cores
            if (seedOk && g_tlsSeed == 1000 + (id + 1) * 77 && tag.size() >= 6) {
                g_tlsInitOk.fetch_add(1, std::memory_order_relaxed);
            }
            g_totalSum.fetch_add(localSum, std::memory_order_relaxed);
            g_workersDone.fetch_add(1, std::memory_order_relaxed);

            {
                std::lock_guard<std::mutex> iolk(g_ioMtx);
                std::cout << "[MT_WORKER] " << tag << " sum=" << localSum << "\n";
            }
        });
    }

    // Release all 6 workers (first 3 run immediately on AP 1..3; next 3 drain ReadyQueued!)
    {
        std::lock_guard<std::mutex> lk(g_cvMtx);
        g_startFlag = true;
    }
    g_cv.notify_all();

    for (auto& t : threads) {
        t.join();
    }

    // 4. std::async + std::future value return across cores
    auto futVal = std::async(std::launch::async, []() -> int {
        std::vector<int> v{10, 20, 30, 6};
        return 4200 + std::accumulate(v.begin(), v.end(), 0);
    });
    int asyncVal = futVal.get();

    // 5. Cross-thread C++23 exception propagation via std::future / std::exception_ptr!
    auto futErr = std::async(std::launch::async, []() -> int {
        throw std::runtime_error("MicaNT_CrossThread_Future_EH_OK");
    });
    bool futureEhOk = false;
    std::string caughtMsg;
    try {
        (void)futErr.get();
    } catch (const std::runtime_error& e) {
        caughtMsg = e.what();
        futureEhOk = (caughtMsg == "MicaNT_CrossThread_Future_EH_OK");
    }

    // Expected sum for id=0..5: each worker sums (0..63)+id = 2016 + 64*id -> total = 6*2016 + 64*15 = 13056
    constexpr int kExpectedSum = 6 * 2016 + 64 * 15;
    int gotDone  = g_workersDone.load();
    int gotSum   = g_totalSum.load();
    int gotTlsOk = g_tlsInitOk.load();
    int gotDtor  = g_tlsDtorCount.load();

    bool allOk = (gotDone == kNumThreads) &&
                 (gotSum == kExpectedSum) &&
                 (gotTlsOk == kNumThreads) &&
                 (gotDtor == kNumThreads) &&
                 (asyncVal == 4266) &&
                 futureEhOk;

    std::cout << "[UNMOD_MT_CXX23] " << (allOk ? "PASS" : "FAIL")
              << " threads=" << gotDone
              << " sum=" << gotSum
              << " tlsOk=" << gotTlsOk
              << " tlsDtor=" << gotDtor
              << " asyncVal=" << asyncVal
              << " futureEh=" << (futureEhOk ? "OK" : "BAD")
              << " msg=" << caughtMsg << std::endl;

    return allOk ? 0x66 : 1;
}
