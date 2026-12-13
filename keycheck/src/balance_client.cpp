#include "keycheck/balance_client.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>

namespace keycheck {

namespace {

constexpr unsigned kMaxBackoffSeconds = 8;

std::size_t write_callback(char* data, std::size_t size, std::size_t count, void* userdata) {
  const std::size_t total = size * count;
  static_cast<std::string*>(userdata)->append(data, total);
  return total;
}

struct EasyHandle {
  CURL* handle = curl_easy_init();
  ~EasyHandle() {
    if (handle != nullptr) {
      curl_easy_cleanup(handle);
    }
  }
};

struct HeaderList {
  curl_slist* list = nullptr;
  ~HeaderList() {
    if (list != nullptr) {
      curl_slist_free_all(list);
    }
  }
  void append(const std::string& value) {
    curl_slist* next = curl_slist_append(list, value.c_str());
    if (next != nullptr) {
      list = next;
    }
  }
};

std::string replace_all(std::string haystack, std::string_view needle, std::string_view value) {
  if (needle.empty()) {
    return haystack;
  }
  std::size_t pos = 0;
  while ((pos = haystack.find(needle, pos)) != std::string::npos) {
    haystack.replace(pos, needle.size(), value);
    pos += value.size();
  }
  return haystack;
}

} // namespace

CurlGlobal::CurlGlobal() {
  if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
    throw std::runtime_error("curl_global_init failed");
  }
}

CurlGlobal::~CurlGlobal() {
  curl_global_cleanup();
}

std::string format_eth(std::string_view wei_decimal) {
  std::string digits(wei_decimal);
  while (digits.size() > 1 && digits.front() == '0') {
    digits.erase(digits.begin());
  }
  if (digits.size() <= 18) {
    digits.insert(0, 19 - digits.size(), '0');
  }
  const std::size_t dot = digits.size() - 18;
  std::string out = digits.substr(0, dot) + "." + digits.substr(dot);
  while (out.size() > 1 && out.back() == '0') {
    out.pop_back();
  }
  if (!out.empty() && out.back() == '.') {
    out.pop_back();
  }
  return out;
}

std::string BalanceClient::wei_hex_to_decimal(std::string_view hex) {
  if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
    hex.remove_prefix(2);
  }

  std::vector<std::uint8_t> bytes;
  bytes.reserve(hex.size() / 2 + 1);
  if (hex.size() % 2 != 0) {
    bytes.push_back(0);
  }
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const std::size_t offset = (hex.size() % 2 != 0 && i == 0) ? 1 : 0;
    auto nibble = [](char c) -> std::uint8_t {
      if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
      if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
      if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
      return 0;
    };
    if (offset == 1 && i == 0) {
      bytes.push_back(nibble(hex[0]));
      continue;
    }
    bytes.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
  }

  std::vector<std::uint8_t> decimal{0};
  for (const std::uint8_t byte : bytes) {
    std::uint32_t carry = byte;
    for (auto& digit : decimal) {
      const std::uint32_t value = static_cast<std::uint32_t>(digit) * 256U + carry;
      digit = static_cast<std::uint8_t>(value % 10U);
      carry = value / 10U;
    }
    while (carry > 0) {
      decimal.push_back(static_cast<std::uint8_t>(carry % 10U));
      carry /= 10U;
    }
  }

  while (decimal.size() > 1 && decimal.back() == 0) {
    decimal.pop_back();
  }

  std::string out;
  out.reserve(decimal.size());
  for (auto it = decimal.rbegin(); it != decimal.rend(); ++it) {
    out.push_back(static_cast<char>('0' + *it));
  }
  return out;
}

BalanceClient::BalanceClient(const Config& config, RateLimiter& limiter)
    : config_(config), limiter_(limiter) {}

BalanceClient::~BalanceClient() = default;

std::string BalanceClient::build_url() const {
  std::string url = config_.base_url;
  if (!config_.api_key.empty()) {
    url = replace_all(std::move(url), "{api_key}", config_.api_key);
  }
  return url;
}

BalanceResponse BalanceClient::fetch(std::string_view lower_address) {
  const std::string url = build_url();
  const std::string body =
      nlohmann::json{{"jsonrpc", "2.0"},
                     {"id", 1},
                     {"method", "eth_getBalance"},
                     {"params", {std::string(lower_address), "latest"}}}
          .dump();

  std::chrono::milliseconds backoff{400};
  std::string last_error = "unknown error";

  for (unsigned attempt = 0; attempt <= config_.max_retries; ++attempt) {
    if (attempt > 0) {
      std::this_thread::sleep_for(backoff);
      backoff = std::min(backoff * 2, std::chrono::milliseconds(kMaxBackoffSeconds * 1000));
    }

    limiter_.acquire();

    EasyHandle easy;
    if (easy.handle == nullptr) {
      return {false, 0.0L, {}, "curl_easy_init failed"};
    }

    HeaderList headers;
    headers.append("Content-Type: application/json");
    headers.append("Accept: application/json");
    if (!config_.api_key.empty()) {
      headers.append("Authorization: Bearer " + config_.api_key);
    }

    std::string response;
    curl_easy_setopt(easy.handle, CURLOPT_URL, url.c_str());
    curl_easy_setopt(easy.handle, CURLOPT_POST, 1L);
    curl_easy_setopt(easy.handle, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(easy.handle, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    curl_easy_setopt(easy.handle, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(easy.handle, CURLOPT_WRITEFUNCTION, &write_callback);
    curl_easy_setopt(easy.handle, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(easy.handle, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy.handle, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(easy.handle, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(easy.handle, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(easy.handle, CURLOPT_USERAGENT, "keycheck/1.0");
    curl_easy_setopt(easy.handle, CURLOPT_ACCEPT_ENCODING, "");

    const CURLcode result = curl_easy_perform(easy.handle);
    if (result != CURLE_OK) {
      last_error = curl_easy_strerror(result);
      continue;
    }

    long status = 0;
    curl_easy_getinfo(easy.handle, CURLINFO_RESPONSE_CODE, &status);

    if (status == 429L || (status >= 500L && status <= 599L)) {
      last_error = "HTTP " + std::to_string(status);
      continue;
    }
    if (status != 200L) {
      return {false, 0.0L, {}, "HTTP " + std::to_string(status)};
    }

    nlohmann::json document = nlohmann::json::parse(response, nullptr, false);
    if (document.is_discarded() || !document.is_object()) {
      last_error = "invalid JSON response";
      continue;
    }
    if (document.contains("error")) {
      return {false, 0.0L, {}, "rpc error: " + document["error"].dump()};
    }
    if (!document.contains("result") || !document["result"].is_string()) {
      last_error = "missing result field";
      continue;
    }

    const std::string wei_decimal = wei_hex_to_decimal(document["result"].get<std::string>());
    BalanceResponse ok;
    ok.ok = true;
    ok.wei_decimal = wei_decimal;
    ok.eth = std::strtold(wei_decimal.c_str(), nullptr);
    return ok;
  }

  return {false, 0.0L, {}, last_error};
}

} // namespace keycheck