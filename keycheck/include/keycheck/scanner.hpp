#pragma once

#include <cstddef>
#include <istream>
#include <string>
#include <string_view>
#include <vector>

namespace keycheck {

struct Extraction {
  std::vector<std::string> keys;
  std::vector<std::string> mnemonics;
};

struct ScanLimits {
  std::size_t context_bytes = 96;
  std::size_t chunk_bytes = 1U << 20;
  std::size_t max_line_bytes = 8U << 10;
};

Extraction scan_stream(std::istream& input, const ScanLimits& limits = {});
Extraction scan_text(std::string_view text, const ScanLimits& limits = {});

} // namespace keycheck
