#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace keycheck {

    struct Config {
        std::string api_key;
        std::string chain = "ethereum";
        std::string base_url;
        double rps = 5.0;
        long double min_balance_eth = 0.0L;
        unsigned threads = 4;
        unsigned max_retries = 5;
        std::string bip39_passphrase;
        std::string derivation_path = "m/44'/60'/0'/0/0";
        std::filesystem::path wordlist_path = "bip39-english.txt";
        std::filesystem::path processed_path = "processed.txt";
        std::filesystem::path hits_path = "hits.tsv";
    };

    Config load_config(const std::filesystem::path& path);
    std::string default_base_url(std::string_view chain);

} // namespace keycheck