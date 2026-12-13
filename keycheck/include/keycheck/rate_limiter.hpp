#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>

namespace keycheck {

    class RateLimiter {
    public:
        explicit RateLimiter(double requests_per_second);

        void acquire();

    private:
        const double rate_;
        const double capacity_;
        double tokens_;
        std::chrono::steady_clock::time_point last_refill_;
        std::mutex mutex_;
        std::condition_variable cv_;
    };

} // namespace keycheck