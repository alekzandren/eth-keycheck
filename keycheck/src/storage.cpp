#include "keycheck/storage.hpp"

#include "keycheck/util.hpp"

#include <stdexcept>

namespace keycheck {

namespace {
constexpr std::string_view kLegacyChain = "ethereum";
}

std::string ProcessedStore::compose(std::string_view chain, std::string_view lower_address) {
  std::string key;
  key.reserve(chain.size() + lower_address.size() + 1);
  key.append(chain);
  key.push_back('\t');
  key.append(lower_address);
  return key;
}

ProcessedStore::ProcessedStore(const std::filesystem::path& path) {
  std::ifstream input(path);
  if (input) {
    std::string line;
    while (std::getline(input, line)) {
      const std::string normalized = to_lower(trim(line));
      if (normalized.empty()) {
        continue;
      }
      const std::size_t tab = normalized.find('\t');
      if (tab == std::string::npos) {
        seen_.insert(compose(kLegacyChain, normalized));
      } else {
        seen_.insert(normalized);
      }
    }
  }

  sink_.open(path, std::ios::app);
  if (!sink_) {
    throw std::runtime_error("cannot open processed file for append: " + path.string());
  }
}

bool ProcessedStore::contains(std::string_view chain, std::string_view lower_address) {
  const std::string key = compose(chain, lower_address);
  const std::lock_guard lock(mutex_);
  return seen_.find(key) != seen_.end();
}

void ProcessedStore::mark(std::string_view chain, std::string_view lower_address) {
  const std::string key = compose(chain, lower_address);
  const std::lock_guard lock(mutex_);
  if (!seen_.insert(key).second) {
    return;
  }
  sink_ << key << '\n';
  sink_.flush();
}

std::size_t ProcessedStore::size() const {
  const std::lock_guard lock(mutex_);
  return seen_.size();
}

HitWriter::HitWriter(const std::filesystem::path& path) {
  bool needs_header = true;
  if (std::filesystem::exists(path)) {
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    needs_header = static_cast<bool>(error) || size == 0;
  }

  sink_.open(path, std::ios::app);
  if (!sink_) {
    throw std::runtime_error("cannot open hits file for append: " + path.string());
  }
  if (needs_header) {
    sink_ << "address\tbalance_eth\tprivate_key\n";
    sink_.flush();
  }
}

void HitWriter::write(std::string_view address, std::string_view balance_eth, std::string_view key) {
  const std::lock_guard lock(mutex_);
  sink_ << address << '\t' << balance_eth << '\t' << key << '\n';
  sink_.flush();
}

} // namespace keycheck
