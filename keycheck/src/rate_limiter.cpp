#include "keycheck/rate_limiter.hpp"

#include <algorithm>
#include <stdexcept>

namespace keycheck {

    RateLimiter::RateLimiter(double requests_per_second)
        : rate_(requests_per_second),
          capacity_(std::max(1.0, requests_per_second)),
          tokens_(std::max(1.0, requests_per_second)),
          last_refill_(std::chrono::steady_clock::now()) {
        if (requests_per_second <= 0.0) {
            throw std::invalid_argument("requests_per_second must be positive");
        }
    }

    void RateLimiter::acquire() {
        std::unique_lock lock(mutex_);
        for (;;) {
            const auto now = std::chrono::steady_clock::now();
            const std::chrono::duration<double> elapsed = now - last_refill_;
            if (elapsed.count() > 0.0) {
                tokens_ = std::min(capacity_, tokens_ + elapsed.count() * rate_);
                last_refill_ = now;
            }
            if (tokens_ >= 1.0) {
                tokens_ -= 1.0;
                return;
            }
            const double missing = 1.0 - tokens_;
            const auto wait = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::duration<double>(missing / rate_));
            cv_.wait_for(lock, wait + std::chrono::microseconds(50));
        }
    }

} // namespace keycheck