#include "keycheck/scanner.hpp"

#include "keycheck/util.hpp"

#include <cctype>
#include <optional>
#include <sstream>
#include <unordered_set>

namespace keycheck {

namespace {

constexpr std::size_t kKeyLength = 64;
constexpr std::size_t kMaxRun = 66;
constexpr std::size_t kMaxWords = 24;
constexpr std::size_t kMinWords = 12;

bool is_hex(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_word_char(char c) noexcept {
  const auto value = static_cast<unsigned char>(c);
  return std::isalnum(value) != 0 || c == '_';
}

struct Marker {
  std::string_view text;
  bool needs_boundary;
};

constexpr Marker kKeyMarkers[] = {
    {"private_key", false}, {"privatekey", false}, {"private key", false},
    {"privkey", false},     {"priv_key", false},   {"secret", false},
    {"mnemonic", false},    {"seed_phrase", false}, {"seed", true},
    {"phrase", true},       {"pk", true},
};

constexpr Marker kMnemonicMarkers[] = {
    {"mnemonic", false},      {"seed_phrase", false},  {"seed phrase", false},
    {"secret_phrase", false}, {"recovery_phrase", false}, {"phrase", true},
};

bool boundary_ok(std::string_view text, std::size_t pos) noexcept {
  return pos == 0 || !is_word_char(text[pos - 1]);
}

template <std::size_t N>
bool has_separator_after(std::string_view lower, const Marker (&markers)[N]) {
  for (const Marker& marker : markers) {
    std::size_t pos = lower.find(marker.text);
    while (pos != std::string_view::npos) {
      if (!marker.needs_boundary || boundary_ok(lower, pos)) {
        std::size_t after = pos + marker.text.size();
        while (after < lower.size() && (lower[after] == ' ' || lower[after] == '\t')) {
          ++after;
        }
        if (after < lower.size() && (lower[after] == '=' || lower[after] == ':')) {
          return true;
        }
      }
      pos = lower.find(marker.text, pos + 1);
    }
  }
  return false;
}

std::optional<std::string> mnemonic_value(std::string_view lower_line) {
  std::size_t value_begin = std::string_view::npos;

  for (const Marker& marker : kMnemonicMarkers) {
    std::size_t pos = lower_line.find(marker.text);
    while (pos != std::string_view::npos) {
      if (!marker.needs_boundary || boundary_ok(lower_line, pos)) {
        std::size_t after = pos + marker.text.size();
        while (after < lower_line.size() && (lower_line[after] == ' ' || lower_line[after] == '\t')) {
          ++after;
        }
        if (after < lower_line.size() && (lower_line[after] == '=' || lower_line[after] == ':')) {
          value_begin = after + 1;
          break;
        }
      }
      pos = lower_line.find(marker.text, pos + 1);
    }
    if (value_begin != std::string_view::npos) {
      break;
    }
  }

  if (value_begin == std::string_view::npos) {
    return std::nullopt;
  }

  std::string words;
  std::size_t count = 0;
  std::size_t i = value_begin;
  while (i < lower_line.size() && count < kMaxWords) {
    while (i < lower_line.size() && !(lower_line[i] >= 'a' && lower_line[i] <= 'z')) {
      ++i;
    }
    const std::size_t start = i;
    while (i < lower_line.size() && lower_line[i] >= 'a' && lower_line[i] <= 'z') {
      ++i;
    }
    if (i > start) {
      if (count > 0) {
        words.push_back(' ');
      }
      words.append(lower_line.substr(start, i - start));
      ++count;
    }
  }

  if (count < kMinWords) {
    return std::nullopt;
  }
  return words;
}

void handle_line(std::string_view line, std::unordered_set<std::string>& seen,
                 std::vector<std::string>& out) {
  if (line.size() < kMinWords * 4) {
    return;
  }
  const auto value = mnemonic_value(to_lower(line));
  if (!value) {
    return;
  }
  if (seen.insert(*value).second) {
    out.push_back(*value);
  }
}

} // namespace

Extraction scan_stream(std::istream& input, const ScanLimits& limits) {
  Extraction result;
  std::unordered_set<std::string> seen_keys;
  std::unordered_set<std::string> seen_mnemonics;

  const std::size_t chunk_bytes = limits.chunk_bytes == 0 ? 1 : limits.chunk_bytes;
  const std::size_t carry_limit = limits.context_bytes + kMaxRun + 1;

  std::string carry;
  std::string chunk(chunk_bytes, '\0');
  std::string line;

  std::size_t run_start = 0;
  std::size_t run_length = 0;
  bool prefixed = false;

  auto emit_run = [&](std::size_t window_start) {
    const bool crossing = run_start + run_length > window_start;
    if (!crossing) {
      return;
    }
    const std::size_t value_offset = prefixed ? run_start + 2 : run_start;
    const std::size_t value_length = prefixed ? run_length - 2 : run_length;
    if (value_length != kKeyLength) {
      return;
    }
    const std::size_t context_begin =
        run_start > limits.context_bytes ? run_start - limits.context_bytes : 0;
    const std::string_view window_view(carry.data(), carry.size());
    const std::string_view context =
        window_view.substr(context_begin, run_start - context_begin);
    if (!has_separator_after(to_lower(context), kKeyMarkers)) {
      return;
    }
    std::string key = to_lower(window_view.substr(value_offset, value_length));
    if (seen_keys.insert(key).second) {
      result.keys.push_back(std::move(key));
    }
  };

  for (;;) {
    input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
    const auto got = static_cast<std::size_t>(input.gcount());
    if (got == 0) {
      break;
    }

    carry.append(chunk.data(), got);
    const std::size_t window_start = carry.size() - got;

    for (std::size_t i = 0; i < carry.size(); ++i) {
      const char c = carry[i];

      bool continues = is_hex(c);
      if (!continues && run_length == 1 && (c == 'x' || c == 'X') &&
          carry[run_start] == '0') {
        continues = true;
        prefixed = true;
      }

      if (continues) {
        if (run_length == 0) {
          run_start = i;
        }
        ++run_length;
      } else {
        emit_run(window_start);
        run_length = 0;
        prefixed = false;
      }

      if (c == '\n') {
        handle_line(line, seen_mnemonics, result.mnemonics);
        line.clear();
      } else if (line.size() < limits.max_line_bytes) {
        line.push_back(c);
      }
    }

    if (carry.size() > carry_limit) {
      carry.erase(0, carry.size() - carry_limit);
    }
  }

  emit_run(0);
  if (!line.empty()) {
    handle_line(line, seen_mnemonics, result.mnemonics);
  }

  return result;
}

Extraction scan_text(std::string_view text, const ScanLimits& limits) {
  std::istringstream stream{std::string(text)};
  return scan_stream(stream, limits);
}

} // namespace keycheck
