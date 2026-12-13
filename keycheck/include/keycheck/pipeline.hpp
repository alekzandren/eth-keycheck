#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

#include "keycheck/balance_client.hpp"
#include "keycheck/config.hpp"
#include "keycheck/derive.hpp"
#include "keycheck/storage.hpp"

namespace keycheck {

    struct RunStats {
        std::atomic<std::uint64_t> checked{0};
        std::atomic<std::uint64_t> hits{0};
        std::atomic<std::uint64_t> skipped{0};
        std::atomic<std::uint64_t> invalid{0};
        std::atomic<std::uint64_t> errors{0};
        std::atomic<std::uint64_t> duplicates{0};
    };

    class Pipeline {
    public:
        Pipeline(const Config& config, const Deriver& deriver, BalanceClient& client,
                 ProcessedStore& processed, HitWriter& writer);

        void run(const std::vector<std::string>& keys);

        const RunStats& stats() const noexcept { return stats_; }

    private:
        void worker_loop();
        void process(const std::string& key);

        const Config& config_;
        const Deriver& deriver_;
        BalanceClient& client_;
        ProcessedStore& processed_;
        HitWriter& writer_;

        RunStats stats_;
        std::mutex queue_mutex_;
        std::condition_variable queue_cv_;
        std::deque<std::string> queue_;
        bool closed_ = false;

        std::mutex address_mutex_;
        std::unordered_set<std::string> seen_addresses_;

        std::mutex output_mutex_;
        std::mutex log_mutex_;
    };

} // namespace keycheck