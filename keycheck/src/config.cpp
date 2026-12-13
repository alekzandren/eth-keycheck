#include "keycheck/config.hpp"

#include "keycheck/util.hpp"

#include <fstream>
#include <stdexcept>

#include <nlohmann/json.hpp>

namespace keycheck {

std::string default_base_url(std::string_view chain) {
  if (chain == "ethereum") {
    return "https://ethereum-rpc.publicnode.com";
  }
  if (chain == "bsc") {
    return "https://bsc-rpc.publicnode.com";
  }
  if (chain == "polygon") {
    return "https://polygon-bor-rpc.publicnode.com";
  }
  return {};
}

Config load_config(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) {
    throw std::runtime_error("cannot open config file: " + path.string());
  }

  nlohmann::json document;
  try {
    document = nlohmann::json::parse(in, nullptr, true, true);
  } catch (const nlohmann::json::parse_error& error) {
    throw std::runtime_error(std::string("config parse error: ") + error.what());
  }
  if (!document.is_object()) {
    throw std::runtime_error("config root must be a JSON object");
  }

  Config config;
  config.api_key = document.value("api_key", std::string{});
  config.chain = to_lower(document.value("chain", std::string{"ethereum"}));
  config.base_url = document.value("base_url", std::string{});
  config.rps = document.value("rps", 5.0);
  config.min_balance_eth = static_cast<long double>(document.value("min_balance_eth", 0.0));
  config.threads = document.value("threads", 4U);
  config.max_retries = document.value("max_retries", 5U);
  config.bip39_passphrase = document.value("bip39_passphrase", std::string{});
  config.derivation_path = document.value("derivation_path", std::string{"m/44'/60'/0'/0/0"});
  config.wordlist_path = document.value("bip39_wordlist", std::string{"bip39-english.txt"});
  config.processed_path = document.value("processed_file", std::string{"processed.txt"});
  config.hits_path = document.value("hits_file", std::string{"hits.tsv"});

  if (default_base_url(config.chain).empty()) {
    throw std::runtime_error("unsupported chain: " + config.chain);
  }
  if (config.base_url.empty()) {
    config.base_url = default_base_url(config.chain);
  }
  if (config.rps <= 0.0) {
    throw std::runtime_error("rps must be positive");
  }
  if (config.threads == 0U) {
    config.threads = 1U;
  }
  return config;
}

} // namespace keycheck