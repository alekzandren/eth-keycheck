#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

#include "keycheck/config.hpp"
#include "keycheck/rate_limiter.hpp"

namespace keycheck {

    class CurlGlobal {
    public:
        CurlGlobal();
        ~CurlGlobal();
        CurlGlobal(const CurlGlobal&) = delete;
        CurlGlobal& operator=(const CurlGlobal&) = delete;
    };

    struct BalanceResponse {
        bool ok = false;
        long double eth = 0.0L;
        std::string wei_decimal;
        std::string error;
    };

    class BalanceClient {
    public:
        BalanceClient(const Config& config, RateLimiter& limiter);
        ~BalanceClient();

        BalanceClient(const BalanceClient&) = delete;
        BalanceClient& operator=(const BalanceClient&) = delete;

        BalanceResponse fetch(std::string_view lower_address);

        static std::string wei_hex_to_decimal(std::string_view hex);

    private:
        std::string build_url() const;

        const Config& config_;
        RateLimiter& limiter_;
        std::mutex mutex_;
        std::string cached_url_;
    };

    std::string format_eth(std::string_view wei_decimal);

} // namespace keycheck