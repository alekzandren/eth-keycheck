#include "keycheck/storage.hpp"

#include "keycheck/util.hpp"

#include <stdexcept>

namespace keycheck {

    ProcessedStore::ProcessedStore(const std::filesystem::path& path) {
        std::ifstream input(path);
        if (input) {
            std::string line;
            while (std::getline(input, line)) {
                const std::string normalized = to_lower(trim(line));
                if (!normalized.empty()) {
                    seen_.insert(normalized);
                }
            }
        }

        sink_.open(path, std::ios::app);
        if (!sink_) {
            throw std::runtime_error("cannot open processed file for append: " + path.string());
        }
    }

    bool ProcessedStore::contains(std::string_view lower_address) {
        const std::lock_guard lock(mutex_);
        return seen_.find(std::string(lower_address)) != seen_.end();
    }

    void ProcessedStore::mark(std::string_view lower_address) {
        const std::lock_guard lock(mutex_);
        const std::string address(lower_address);
        if (!seen_.insert(address).second) {
            return;
        }
        sink_ << address << '\n';
        sink_.flush();
    }

    std::size_t ProcessedStore::size() const {
        const std::lock_guard lock(mutex_);
        return seen_.size();
    }

    HitWriter::HitWriter(const std::filesystem::path& path) {
        const bool needs_header = !std::filesystem::exists(path) ||
                                  std::filesystem::file_size(path) == 0;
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