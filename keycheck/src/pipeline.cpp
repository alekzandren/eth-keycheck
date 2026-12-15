#include "keycheck/pipeline.hpp"

#include "keycheck/hex.hpp"

#include <algorithm>
#include <condition_variable>
#include <iostream>
#include <thread>
#include <unordered_set>

namespace keycheck {

Pipeline::Pipeline(const Config& config, const Deriver& deriver, BalanceClient& client,
                   ProcessedStore& processed, HitWriter& writer)
    : config_(config), deriver_(deriver), client_(client), processed_(processed), writer_(writer) {}

void Pipeline::run(const std::vector<std::string>& keys) {
  {
    std::unordered_set<std::string> unique;
    unique.reserve(keys.size());
    std::size_t duplicates = 0;
    {
      const std::lock_guard lock(queue_mutex_);
      for (const auto& key : keys) {
        if (unique.insert(key).second) {
          queue_.push_back(key);
        } else {
          ++duplicates;
        }
      }
    }
    stats_.duplicates.store(duplicates);
  }

  const unsigned worker_count = std::max(1U, config_.threads);
  std::vector<std::thread> workers;
  workers.reserve(worker_count);
  for (unsigned i = 0; i < worker_count; ++i) {
    workers.emplace_back([this] { worker_loop(); });
  }

  {
    const std::lock_guard lock(queue_mutex_);
    closed_ = true;
  }
  queue_cv_.notify_all();

  for (auto& worker : workers) {
    worker.join();
  }
}

void Pipeline::worker_loop() {
  for (;;) {
    std::string key;
    {
      std::unique_lock lock(queue_mutex_);
      queue_cv_.wait(lock, [this] { return closed_ || !queue_.empty(); });
      if (queue_.empty()) {
        return;
      }
      key = std::move(queue_.front());
      queue_.pop_front();
    }

    process(key);

    const std::uint64_t done = stats_.checked.fetch_add(1, std::memory_order_relaxed) + 1;
    if (done % 500 == 0) {
      const std::lock_guard lock(log_mutex_);
      std::cerr << "[progress] checked=" << done
                << " hits=" << stats_.hits.load(std::memory_order_relaxed)
                << " skipped=" << stats_.skipped.load(std::memory_order_relaxed)
                << " errors=" << stats_.errors.load(std::memory_order_relaxed)
                << " invalid=" << stats_.invalid.load(std::memory_order_relaxed) << '\n';
    }
  }
}

void Pipeline::process(const std::string& key) {
  const auto private_key = parse_private_key(key);
  if (!private_key) {
    stats_.invalid.fetch_add(1, std::memory_order_relaxed);
    return;
  }

  const auto address = deriver_.derive(*private_key);
  if (!address) {
    stats_.invalid.fetch_add(1, std::memory_order_relaxed);
    return;
  }

  {
    const std::lock_guard lock(address_mutex_);
    if (!seen_addresses_.insert(address->lower).second) {
      return;
    }
  }

  if (processed_.contains(config_.chain, address->lower)) {
    stats_.skipped.fetch_add(1, std::memory_order_relaxed);
    return;
  }

  const BalanceResponse response = client_.fetch(address->lower);
  if (!response.ok) {
    stats_.errors.fetch_add(1, std::memory_order_relaxed);
    const std::lock_guard lock(log_mutex_);
    std::cerr << "[error] " << address->checksummed << ": " << response.error << '\n';
    return;
  }

  processed_.mark(config_.chain, address->lower);

  if (response.eth > 0.0L && response.eth >= config_.min_balance_eth) {
    stats_.hits.fetch_add(1, std::memory_order_relaxed);
    const std::string balance = format_eth(response.wei_decimal);
    writer_.write(address->checksummed, balance, key);

    const std::lock_guard lock(output_mutex_);
    std::cout << address->checksummed << '\t' << balance << '\t' << key << '\n' << std::flush;
  }
}

} // namespace keycheck
