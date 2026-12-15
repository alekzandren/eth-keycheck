#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>

namespace keycheck {

class ProcessedStore {
public:
  explicit ProcessedStore(const std::filesystem::path& path);
  ProcessedStore(const ProcessedStore&) = delete;
  ProcessedStore& operator=(const ProcessedStore&) = delete;

  bool contains(std::string_view chain, std::string_view lower_address);
  void mark(std::string_view chain, std::string_view lower_address);
  std::size_t size() const;

private:
  static std::string compose(std::string_view chain, std::string_view lower_address);

  mutable std::mutex mutex_;
  std::unordered_set<std::string> seen_;
  std::ofstream sink_;
};

class HitWriter {
public:
  explicit HitWriter(const std::filesystem::path& path);
  HitWriter(const HitWriter&) = delete;
  HitWriter& operator=(const HitWriter&) = delete;

  void write(std::string_view address, std::string_view balance_eth, std::string_view key);

private:
  std::mutex mutex_;
  std::ofstream sink_;
};

} // namespace keycheck
